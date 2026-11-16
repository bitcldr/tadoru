//! Why a check fails, and what the head of an answer of the feed means.
//!
//! A message of failure holds a status, a count or a kind of failure. It never holds a byte of
//! the body, the text of a header of the feed, or a byte of the credential of the proxy. The one
//! number that comes from a header is the wait of a failure of `limit`, in seconds
//! (`09-update-check.md`, "The reasons").

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hyper::StatusCode;
use hyper::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, RETRY_AFTER};

/// The most bytes of the body of one page.
pub(crate) const BODY_MAX: u64 = 4 * 1024 * 1024;

/// Why a check failed, as `GET /api/info` will name it (task 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    /// Direct: the lookup failed, gave no address, or no address accepted a connection.
    Connect,
    /// Through a proxy: the proxy refused, or its credential could not go. Also a route that the
    /// selector refuses.
    Proxy,
    /// The TLS handshake failed, or the certificate does not name the feed.
    Tls,
    /// The 30 seconds of a page, or the 2 minutes of the check, ran out.
    Timeout,
    /// A 404 or a 3xx: a repository that moved, that is private, or that does not exist.
    Unavailable,
    /// A 429, or a 403 with `x-ratelimit-remaining: 0` or `Retry-After`. `named` is the wait that
    /// the answer named, unclamped: the schedule clamps it (`tadoru_core::Checked`).
    Limit { named: Option<Duration> },
    /// Any other status, or an answer that does not read as HTTP.
    Status,
    /// A 200 whose body is not JSON, is past 4 MiB, is not an array of at most 30 elements, or
    /// breaks or fails to read after the head.
    Body,
    /// The epoch of the task moved before a step: the check was turned off or replaced. No report
    /// shows it, because the task that meets it ends (`task.rs`).
    Stopped,
}

impl Reason {
    /// The word of the reason: `connect`, `proxy`, `tls`, `timeout`, `unavailable`, `limit`,
    /// `status` or `body`.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Proxy => "proxy",
            Self::Tls => "tls",
            Self::Timeout => "timeout",
            Self::Unavailable => "unavailable",
            Self::Limit { .. } => "limit",
            Self::Status => "status",
            Self::Body => "body",
            Self::Stopped => "stopped",
        }
    }
}

/// A check that failed: its reason, and a message for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    reason: Reason,
    message: String,
}

impl Failure {
    pub(super) fn new(reason: Reason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }

    /// Why it failed.
    pub(crate) fn reason(&self) -> Reason {
        self.reason
    }

    /// What failed, in words.
    pub(crate) fn message(&self) -> &str {
        &self.message
    }
}

/// `body: the page holds 31 elements, ...`.
impl fmt::Display for Failure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}: {}", self.reason.name(), self.message)
    }
}

/// Whether the head of an answer lets its body be read: a 200 of JSON, with no encoding and no
/// length past [`BODY_MAX`]. This runs before the body is polled, so a length past the bound reads
/// no byte of the body. `wall` is read once, and only for a failure of `limit`.
pub(super) fn head(
    status: StatusCode,
    headers: &HeaderMap,
    wall: &impl Fn() -> SystemTime,
) -> Result<(), Failure> {
    let code = status.as_u16();
    match code {
        200 => {}
        300..=399 | 404 => {
            return Err(Failure::new(
                Reason::Unavailable,
                format!(
                    "the feed answered {code}, which it gives for a repository that moved, that \
                     is private, or that does not exist. The check follows no redirect"
                ),
            ));
        }
        429 => return Err(limit(code, headers, wall)),
        // A `Retry-After` counts where it is present, whether or not its value reads.
        403 if headers.contains_key(RETRY_AFTER)
            || text(headers, "x-ratelimit-remaining").map(str::trim) == Some("0") =>
        {
            return Err(limit(code, headers, wall));
        }
        _ => {
            return Err(Failure::new(
                Reason::Status,
                format!("the feed answered {code}"),
            ));
        }
    }
    if !text(headers, CONTENT_TYPE).is_some_and(json) {
        return Err(Failure::new(
            Reason::Body,
            "the feed answered 200 with a content type that is not JSON",
        ));
    }
    // Every value of every field, and each coding of a list, so a second field or a second coding
    // cannot hide behind a first `identity` (review UF-002).
    let identity = |value: &hyper::header::HeaderValue| {
        value.to_str().is_ok_and(|value| {
            value
                .split(',')
                .map(str::trim)
                .all(|coding| coding.is_empty() || coding.eq_ignore_ascii_case("identity"))
        })
    };
    if !headers.get_all(CONTENT_ENCODING).iter().all(identity) {
        return Err(Failure::new(
            Reason::Body,
            "the feed answered 200 with an encoding of its body, and the check asks for none",
        ));
    }
    // Every value of every field, and each length of a list such as `5000000, 5000000`, which
    // hyper takes where they agree (review UF-001). A length that does not read is refused too:
    // hyper refuses one before the head comes here, so that fails safe.
    let fits = |value: &hyper::header::HeaderValue| {
        value.to_str().is_ok_and(|value| {
            value.split(',').map(str::trim).all(|length| {
                !length.is_empty()
                    && length.bytes().all(|byte| byte.is_ascii_digit())
                    && length.parse::<u64>().is_ok_and(|length| length <= BODY_MAX)
            })
        })
    };
    if !headers.get_all(CONTENT_LENGTH).iter().all(fits) {
        return Err(too_large());
    }
    Ok(())
}

/// The failure of a body past [`BODY_MAX`].
pub(super) fn too_large() -> Failure {
    Failure::new(
        Reason::Body,
        "the body is longer than 4 MiB, which is the bound of a page",
    )
}

/// The failure of `limit`, with the wait that the answer names: `Retry-After` first, as seconds or
/// a date of HTTP, then `x-ratelimit-reset`, as seconds since 1970. A value that does not read
/// falls to the next. A date in the past is no wait.
fn limit(code: u16, headers: &HeaderMap, wall: &impl Fn() -> SystemTime) -> Failure {
    let now = wall();
    let after =
        text(headers, RETRY_AFTER).and_then(|value| tadoru_core::retry::retry_after(value, now));
    let reset = || {
        let value = text(headers, "x-ratelimit-reset")?.trim();
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        // Digits alone fail to parse only past the bound.
        let at = value.parse::<u64>().unwrap_or(u64::MAX);
        let now = now.duration_since(UNIX_EPOCH).ok()?.as_secs();
        Some(Duration::from_secs(at.saturating_sub(now)))
    };
    let named = after.or_else(reset);
    let message = match named {
        Some(wait) => format!(
            "the feed answered {code}: this address reached its limit of requests, and the \
             answer names a wait of {} seconds",
            wait.as_secs()
        ),
        None => format!("the feed answered {code}: this address reached its limit of requests"),
    };
    Failure::new(Reason::Limit { named }, message)
}

/// A header as text, where it is one value of visible ASCII. Any other value is absent.
fn text(headers: &HeaderMap, name: impl hyper::header::AsHeaderName) -> Option<&str> {
    headers.get(name)?.to_str().ok()
}

/// Whether a media type is JSON: `application/json`, or `application/` and a type that ends in
/// `+json`, before any parameter and in any case of letters.
fn json(value: &str) -> bool {
    let essence = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    essence == "application/json"
        || essence
            .strip_prefix("application/")
            .is_some_and(|subtype| subtype.len() > "+json".len() && subtype.ends_with("+json"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
