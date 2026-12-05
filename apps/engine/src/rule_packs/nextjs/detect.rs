//! Traces a Next.js application leaves in its responses.

use http::{HeaderMap, header};

pub(in crate::rule_packs) fn header_evidence(headers: &HeaderMap) -> Option<&'static str> {
    let any = |name: header::HeaderName, needle: &str| {
        headers.get_all(name).iter().any(|value| {
            value
                .to_str()
                .is_ok_and(|value| value.to_ascii_lowercase().contains(needle))
        })
    };
    if any(header::HeaderName::from_static("x-powered-by"), "next.js") {
        return Some("x-powered-by: Next.js");
    }
    if let Some(name) = [
        "x-nextjs-cache",
        "x-nextjs-prerender",
        "x-nextjs-stale-time",
    ]
    .into_iter()
    .find(|name| headers.contains_key(*name))
    {
        return Some(name);
    }
    if any(header::VARY, "next-router-state-tree") {
        return Some("vary: next-router-state-tree");
    }
    any(header::LINK, "/_next/static/").then_some("link: /_next/static")
}

pub(in crate::rule_packs) fn references_assets(html: &[u8]) -> bool {
    [
        b"src=\"/_next/static/".as_slice(),
        b"src='/_next/static/",
        b"href=\"/_next/static/",
        b"href='/_next/static/",
    ]
    .into_iter()
    .any(|marker| memchr::memmem::find(html, marker).is_some())
}
