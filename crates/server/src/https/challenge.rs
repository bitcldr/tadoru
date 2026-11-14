//! The HTTP side of the ACME HTTP-01 responder, on a plain HTTP address of `acme_http_listen`
//! (RFC 8555 section 8.3, `11-console-parity/07-web-service.md`, "One port for plain DoH and
//! HTTP-01").
//!
//! The table of the pending tokens lives in `acme`, which this crate does not depend on. The
//! binary hands this module a lookup over it ([`Tokens`]). This module knows the path of the
//! challenge, the form of a token and the bounds of a connection, and nothing else of ACME.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::OwnedSemaphorePermit;

use crate::tcp::Admission;

/// The path that every challenge lives under (RFC 8555 section 8.3).
pub const PREFIX: &str = "/.well-known/acme-challenge/";

/// How many connections of the responder one address holds at once. The authority sends one small
/// request for each check, from a few networks.
pub(crate) const CONNECTIONS: usize = 64;

/// The largest request head that the responder reads. hyper takes 8 KiB at the least, and lets a
/// head grow to about 400 KiB by default.
const HEAD: usize = 16 * 1024;

/// The lookup of the pending tokens: the key authorization of a token, where an order waits on
/// it. Cheap to clone.
#[derive(Clone)]
pub struct Tokens(Arc<Lookup>);

/// A lookup of the key authorization of a token.
type Lookup = dyn Fn(&str) -> Option<String> + Send + Sync;

impl Tokens {
    /// The lookup `lookup`, such as a closure over the table of the ACME task.
    pub fn new(lookup: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        Self(Arc::new(lookup))
    }

    /// The key authorization of `token`, where it is pending.
    fn get(&self, token: &str) -> Option<String> {
        (self.0)(token)
    }
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tokens")
    }
}

/// The bounds of one connection of the responder: how long its head and then its body have to
/// arrive, and the largest body it reads.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    pub(crate) read: Duration,
    pub(crate) body: usize,
}

impl Bounds {
    /// The bounds of the responder: 10 seconds and 1 KiB. A GET carries no body.
    pub(crate) const RESPONDER: Self = Self {
        read: Duration::from_secs(10),
        body: 1024,
    };
}

/// What the responder answers to a path outside the challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Other {
    /// 404, on an address of `acme_http_listen` alone, as the responder answered before.
    NotFound,
    /// 403, on an address that `http_listen` names too: the sender is not a proxy of `http_trust`.
    Forbidden,
}

/// Marks a response of the responder, which `dns_https_responses_total` does not count: it is
/// no answer of DNS over HTTPS.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Uncounted;

/// Whether `path` is under the path of the challenge, as written. The path of a request is
/// compared as it arrives, so an escaped form is another path.
#[must_use]
pub fn is_challenge(path: &str) -> bool {
    path.starts_with(PREFIX)
}

/// The token of `path`: what follows [`PREFIX`], where it is not empty and holds base64url
/// characters alone (RFC 8555 section 8.3). Any other path is no challenge, and gets no lookup.
#[must_use]
pub fn token(path: &str) -> Option<&str> {
    path.strip_prefix(PREFIX).filter(|token| {
        !token.is_empty()
            && token
                .bytes()
                .all(|octet| octet.is_ascii_alphanumeric() || octet == b'-' || octet == b'_')
    })
}

/// The answer to a request of the challenge path: 200 and the key authorization for a GET of a
/// pending token, and 404 for any other. `None` tokens hold no token.
#[must_use]
pub fn answer(method: &Method, path: &str, tokens: Option<&Tokens>) -> Response<Full<Bytes>> {
    let found = match (method, token(path), tokens) {
        (&Method::GET, Some(token), Some(tokens)) => tokens.get(token),
        _ => None,
    };
    let mut response = match found {
        Some(key_authorization) => Response::new(Full::new(Bytes::from(key_authorization))),
        // No `Connection: close`: a proxy on a kept-alive connection asks again.
        None => crate::https::status(StatusCode::NOT_FOUND),
    };
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response.extensions_mut().insert(Uncounted);
    response
}

/// A response with `code`, no body, and `Connection: close`.
fn closing(code: StatusCode) -> Response<Full<Bytes>> {
    let mut response = crate::https::status(code);
    response
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    response.extensions_mut().insert(Uncounted);
    response
}

/// Serve one connection of the responder: HTTP/1.1 alone, one request, its head inside the read
/// bound, a body of the challenge inside the read bound and the body bound, and `other` for any
/// other path, before its body is read. `slot` is the place of the connection among the
/// [`CONNECTIONS`] of its address, and the admission its place in the listener, both held until
/// the connection ends.
pub(crate) async fn serve<S>(
    stream: S,
    admission: Admission,
    slot: OwnedSemaphorePermit,
    tokens: Option<Tokens>,
    other: Other,
    bounds: Bounds,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let service = hyper::service::service_fn(move |request: Request<Incoming>| {
        let tokens = tokens.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                respond(request, tokens.as_ref(), other, bounds).await,
            )
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(bounds.read)
        .keep_alive(false)
        .max_buf_size(HEAD)
        .serve_connection(TokioIo::new(stream), service)
        .await;
    drop(slot);
    drop(admission);
}

/// The answer to one request of the responder.
async fn respond(
    request: Request<Incoming>,
    tokens: Option<&Tokens>,
    other: Other,
    bounds: Bounds,
) -> Response<Full<Bytes>> {
    let (head, body) = request.into_parts();
    // The authority speaks HTTP/1.1. An older request gets no lookup and no read of its body.
    if head.version != Version::HTTP_11 {
        return closing(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    }
    if !is_challenge(head.uri.path()) {
        return match other {
            Other::NotFound => closing(StatusCode::NOT_FOUND),
            Other::Forbidden => {
                tracing::debug!(
                    "refused a request on a shared address: the sender is not in http_trust, and the path is not the challenge"
                );
                crate::https::count(StatusCode::FORBIDDEN, Version::HTTP_11);
                closing(StatusCode::FORBIDDEN)
            }
        };
    }
    match tokio::time::timeout(bounds.read, Limited::new(body, bounds.body).collect()).await {
        Ok(Ok(_)) => answer(&head.method, head.uri.path(), tokens),
        Ok(Err(error)) if error.downcast_ref::<LengthLimitError>().is_some() => {
            closing(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Ok(Err(_)) => closing(StatusCode::BAD_REQUEST),
        Err(_) => closing(StatusCode::REQUEST_TIMEOUT),
    }
}
