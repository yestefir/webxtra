use super::*;
use futures_util::StreamExt;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use std::time::Duration;

const UPSTREAM: &str = "http://app:3000";

fn client(n: u32) -> IpAddr {
    IpAddr::from(std::net::Ipv4Addr::from(n))
}

fn registry() -> Arc<Registry> {
    let registry = Registry::open(None);
    registry.register("shop", UPSTREAM, None);
    registry
}

fn state(registry: &Registry) -> State {
    registry.status()[0].state
}

fn pages(registry: &Registry, count: u32) {
    for n in 0..count {
        registry.clean("shop", UPSTREAM, client(n / CLEAN_PER_CLIENT));
    }
}

#[test]
fn the_pack_stays_on_until_enough_clean_pages() {
    let registry = registry();
    pages(&registry, CLEAN_REQUIRED - 1);
    assert_eq!(state(&registry), State::Learning);
    assert_eq!(registry.packs("shop", None), [Pack::Nextjs]);
    registry.clean("shop", UPSTREAM, client(1000));
    assert_eq!(state(&registry), State::General);
    assert!(registry.packs("shop", None).is_empty());
}

#[test]
fn one_client_cannot_turn_the_pack_off() {
    let registry = registry();
    for _ in 0..CLEAN_REQUIRED * 2 {
        registry.clean("shop", UPSTREAM, client(1));
    }
    assert_eq!(registry.status()[0].clean, CLEAN_PER_CLIENT);
    assert_eq!(state(&registry), State::Learning);
}

#[test]
fn a_late_trace_turns_the_pack_on_again_and_then_settles() {
    let registry = registry();
    pages(&registry, CLEAN_REQUIRED);
    registry.signal("shop", UPSTREAM, "x-nextjs-cache");
    assert_eq!(state(&registry), State::Learning);
    assert_eq!(registry.packs("shop", None), [Pack::Nextjs]);
    for _ in 1..SIGNALS_REQUIRED {
        registry.signal("shop", UPSTREAM, "x-nextjs-cache");
    }
    assert_eq!(state(&registry), State::Nextjs);
    pages(&registry, CLEAN_REQUIRED);
    assert_eq!(state(&registry), State::Nextjs);
}

#[test]
fn explicit_settings_win_and_a_new_upstream_starts_over() {
    let registry = registry();
    pages(&registry, CLEAN_REQUIRED);
    assert_eq!(
        registry.packs("shop", Some(&[Pack::Nextjs])),
        [Pack::Nextjs]
    );
    assert!(registry.packs("shop", Some(&[])).is_empty());
    registry.register("shop", "http://other:3000", None);
    assert_eq!(state(&registry), State::Learning);
    // A response of the previous upstream that arrives late is ignored.
    registry.signal("shop", UPSTREAM, "x-nextjs-cache");
    assert_eq!(registry.status()[0].signals, 0);
}

#[test]
fn what_was_learned_survives_a_restart_until_reset() {
    let file = std::env::temp_dir().join(format!("waf-detection-{}.json", std::process::id()));
    let first = Registry::open(Some(file.clone()));
    first.register("shop", UPSTREAM, None);
    pages(&first, CLEAN_REQUIRED);
    let second = Registry::open(Some(file.clone()));
    second.register("shop", UPSTREAM, None);
    assert_eq!(state(&second), State::General);
    assert!(second.reset("shop"));
    assert!(!second.reset("missing"));
    let third = Registry::open(Some(file.clone()));
    third.register("shop", UPSTREAM, None);
    assert_eq!(state(&third), State::Learning);
    let _ = std::fs::remove_file(file);
}

async fn respond(
    registry: &Arc<Registry>,
    status: StatusCode,
    extra: &[(header::HeaderName, &'static str)],
    body: Vec<u8>,
) {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
    for (name, value) in extra {
        headers.insert(name.clone(), HeaderValue::from_static(value));
    }
    let observer = Observer::start(
        registry,
        "shop",
        UPSTREAM,
        client(1),
        &Method::GET,
        status,
        &headers,
    );
    let chunks = body
        .chunks(7)
        .map(|chunk| Ok::<_, std::io::Error>(bytes::Bytes::copy_from_slice(chunk)))
        .collect::<Vec<_>>();
    let mut stream = observed(futures_util::stream::iter(chunks), observer);
    let mut passed = Vec::new();
    while let Some(chunk) = stream.next().await {
        passed.extend_from_slice(&chunk.unwrap());
    }
    // The proxy polls an ended body once more.
    assert!(stream.next().await.is_none());
    assert_eq!(passed, body);
    tokio::time::sleep(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn traces_are_read_from_headers_and_compressed_html() {
    use tokio::io::AsyncReadExt;
    let registry = registry();
    let html = br#"<script src="/_next/static/chunks/main.js"></script>"#;
    let mut gzipped = Vec::new();
    async_compression::tokio::bufread::GzipEncoder::new(html.as_slice())
        .read_to_end(&mut gzipped)
        .await
        .unwrap();
    respond(
        &registry,
        StatusCode::OK,
        &[(header::CONTENT_ENCODING, "gzip")],
        gzipped,
    )
    .await;
    assert_eq!(registry.status()[0].signals, 1);
    respond(
        &registry,
        StatusCode::TEMPORARY_REDIRECT,
        &[(header::VARY, "RSC, Next-Router-State-Tree")],
        Vec::new(),
    )
    .await;
    assert_eq!(registry.status()[0].signals, 2);
}

#[tokio::test]
async fn only_successful_readable_pages_count_as_clean() {
    let registry = registry();
    respond(&registry, StatusCode::NOT_FOUND, &[], b"<p>no</p>".to_vec()).await;
    respond(
        &registry,
        StatusCode::OK,
        &[(header::CONTENT_ENCODING, "unknown")],
        b"<p>?</p>".to_vec(),
    )
    .await;
    assert_eq!(registry.status()[0].clean, 0);
    respond(&registry, StatusCode::OK, &[], b"<p>yes</p>".to_vec()).await;
    assert_eq!(registry.status()[0].clean, 1);
}
