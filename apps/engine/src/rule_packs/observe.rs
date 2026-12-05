//! Looking for framework traces in upstream responses, without delaying them.

use std::{net::IpAddr, pin::Pin, sync::Arc};

use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt, stream};
use http::{HeaderMap, Method, StatusCode, header};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{OwnedSemaphorePermit, Semaphore},
};

use super::{Registry, nextjs};

const SAMPLE_BYTES: usize = 64 * 1024;
/// Bounds the memory held by samples; responses beyond it are not counted.
const MAX_SAMPLES: usize = 8;
static SAMPLES: std::sync::LazyLock<Arc<Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(Semaphore::new(MAX_SAMPLES)));

/// Watches one response of an automatically configured site.
pub struct Observer {
    registry: Arc<Registry>,
    site: String,
    upstream: String,
    client: IpAddr,
    encoding: String,
    sample: BytesMut,
    /// Declared body length, which may end the body before the stream does.
    length: Option<usize>,
    _permit: OwnedSemaphorePermit,
}

impl Observer {
    /// Reads the head. Returns an observer when the body has to be looked at.
    pub fn start(
        registry: &Arc<Registry>,
        site: &str,
        upstream: &str,
        client: IpAddr,
        method: &Method,
        status: StatusCode,
        headers: &HeaderMap,
    ) -> Option<Self> {
        if !registry.wants(site, upstream) {
            return None;
        }
        if let Some(evidence) = nextjs::header_evidence(headers) {
            registry.signal(site, upstream, evidence);
            return None;
        }
        let html = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<mime::Mime>().ok())
            .is_some_and(|value| value.essence_str() == "text/html");
        if *method != Method::GET || status != StatusCode::OK || !html {
            return None;
        }
        let permit = SAMPLES.clone().try_acquire_owned().ok()?;
        Some(Self {
            registry: registry.clone(),
            site: site.to_owned(),
            upstream: upstream.to_owned(),
            client,
            encoding: headers
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase(),
            sample: BytesMut::new(),
            length: headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse().ok()),
            _permit: permit,
        })
    }

    /// Returns `true` once the sample is complete.
    fn push(&mut self, chunk: &[u8]) -> bool {
        let take = chunk.len().min(SAMPLE_BYTES - self.sample.len());
        self.sample.extend_from_slice(&chunk[..take]);
        self.sample.len() >= SAMPLE_BYTES
            || self
                .length
                .is_some_and(|length| self.sample.len() >= length)
    }

    async fn finish(self) {
        let Some(text) = decode(&self.encoding, &self.sample).await else {
            return;
        };
        if nextjs::references_assets(&text) {
            self.registry
                .signal(&self.site, &self.upstream, "/_next/static asset in HTML");
        } else if !text.is_empty() {
            self.registry.clean(&self.site, &self.upstream, self.client);
        }
    }
}

/// Decodes the start of a body; a cut-off sample yields what it can.
async fn decode(encoding: &str, sample: &[u8]) -> Option<Vec<u8>> {
    use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, ZlibDecoder, ZstdDecoder};

    async fn read(mut reader: impl AsyncRead + Unpin) -> Option<Vec<u8>> {
        let mut output = Vec::new();
        let mut buffer = [0; 4096];
        while output.len() < SAMPLE_BYTES {
            match reader.read(&mut buffer).await {
                Ok(0) => break,
                Ok(count) => output.extend_from_slice(&buffer[..count]),
                Err(_) if output.is_empty() => return None,
                Err(_) => break,
            }
        }
        Some(output)
    }

    match encoding {
        "" | "identity" => Some(sample.to_vec()),
        "gzip" => read(GzipDecoder::new(sample)).await,
        "deflate" => read(ZlibDecoder::new(sample)).await,
        "br" => read(BrotliDecoder::new(sample)).await,
        "zstd" => read(ZstdDecoder::new(sample)).await,
        _ => None,
    }
}

/// Passes a body through unchanged while the observer collects its sample.
/// A body that fails or is abandoned early is not counted.
pub fn observed<S, E>(
    body: S,
    observer: Option<Observer>,
) -> Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Send + 'static,
{
    let Some(observer) = observer else {
        return Box::pin(body);
    };
    // Fused: the body may be polled again after it has ended.
    let watched = stream::unfold(
        (Box::pin(body), Some(observer)),
        |(mut body, mut observer)| async move {
            let item = body.next().await;
            let complete = match (&item, observer.as_mut()) {
                (Some(Ok(chunk)), Some(observer)) => observer.push(chunk),
                (Some(Err(_)), _) => {
                    observer = None;
                    false
                }
                (None, Some(_)) => true,
                _ => false,
            };
            if complete && let Some(observer) = observer.take() {
                tokio::spawn(observer.finish());
            }
            item.map(|item| (item, (body, observer)))
        },
    );
    Box::pin(watched.fuse())
}
