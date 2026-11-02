//! The door of `console_listen`: the API under `/api`, and the files of the console on every
//! other path (`10-web-console/01-console-listener.md`, "Serving a console file").
//!
//! A console path reads no credential and no body, and counts no failed attempt, so it needs no
//! guard and no address. Its answers carry the headers of a console file and none of the headers
//! of an API answer, because they come from a router of their own, outside the router of the API.

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::Response;
use console_files::{File, Lookup};

/// The table of console files, so the binary can name the one it embeds.
pub use console_files::Files;

use crate::{ApiState, Door};

/// The router of a door of `console_listen`. `/api` and every path under `/api/` go to
/// `crate::router(state, Door::Console)`, with its guards and its headers, so they answer as on
/// `api_listen`. Every other path, `/apix` among them, is a file of `files`.
pub fn router(state: ApiState, files: &'static Files) -> axum::Router {
    let api = crate::router(state, Door::Console);
    // Checked once here rather than on each answer. A policy that is no header value fails closed,
    // to the policy of the API, which runs no script, rather than to no policy at all.
    let policy = HeaderValue::from_str(files.policy())
        .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"));
    axum::Router::new().fallback(move |request: Request| {
        let (api, policy) = (api.clone(), policy.clone());
        async move {
            use tower::ServiceExt as _;
            match under_api(request.uri().path()) {
                true => api
                    .oneshot(request)
                    .await
                    .unwrap_or_else(|never| match never {}),
                false => answer(files, &policy, &request),
            }
        }
    })
}

/// Whether `path` is the API's: `/api` itself, or a path that starts with `/api/`.
fn under_api(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/")
}

/// The answer of a console path.
fn answer(files: &Files, policy: &HeaderValue, request: &Request) -> Response {
    let head = match *request.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => {
            let mut answer = plain(policy, StatusCode::METHOD_NOT_ALLOWED, WRONG_METHOD, false);
            answer
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return answer;
        }
    };
    let (status, file) = match files.lookup(request.uri().path()) {
        Lookup::Found(file) | Lookup::Page(file) => (StatusCode::OK, file),
        Lookup::Missing(file) => (StatusCode::NOT_FOUND, file),
        Lookup::AddSlash => return add_slash(policy, request.uri(), head),
        Lookup::Refused => return plain(policy, StatusCode::BAD_REQUEST, REFUSED, head),
    };
    // A precondition counts only where the answer would be 2xx (RFC 9110 section 13.2.1), so a
    // 404 ignores it.
    let unchanged = status == StatusCode::OK && names_tag(request.headers(), file.etag);
    let mut answer = Response::new(match (unchanged, head) {
        (true, _) => Body::new(Unsized),
        (false, true) => Body::empty(),
        (false, false) => Body::from(file.body),
    });
    *answer.status_mut() = match unchanged {
        true => StatusCode::NOT_MODIFIED,
        false => status,
    };
    let headers = answer.headers_mut();
    console_headers(headers, policy, cache_control(file));
    if let Ok(etag) = HeaderValue::from_str(file.etag) {
        headers.insert(header::ETAG, etag);
    }
    // A 304 carries no length (RFC 9110 section 8.6 lets it leave one out). The HTTP/1 encoder of
    // hyper drops a length other than 0 there anyway, and HTTP/2 would keep it.
    if !unchanged {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(file.body.len()));
        let kind = HeaderValue::from_str(file.content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
        headers.insert(header::CONTENT_TYPE, kind);
    }
    answer
}

/// The empty body of a 304. Its size is not exact, so axum writes no `Content-Length` of 0 for it,
/// which would not be the length of the 200 that the 304 stands for (RFC 9110 section 8.6).
struct Unsized;

impl axum::body::HttpBody for Unsized {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }
}

/// The body of a 400. Plain text rather than a problem document: a console path is read by a
/// browser, which shows text, and the problem documents are the API's.
const REFUSED: &str = "This path names no file of the console.\n";

/// The body of a 405.
const WRONG_METHOD: &str = "A file of the console takes GET and HEAD alone.\n";

/// A short answer of plain text, with the headers of a console file.
fn plain(policy: &HeaderValue, status: StatusCode, text: &'static str, head: bool) -> Response {
    let mut answer = Response::new(match head {
        true => Body::empty(),
        false => Body::from(text),
    });
    *answer.status_mut() = status;
    let headers = answer.headers_mut();
    console_headers(headers, policy, NO_CACHE);
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(text.len()));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    answer
}

/// The 308 to the path with a last `/`, which keeps the query.
fn add_slash(policy: &HeaderValue, uri: &Uri, head: bool) -> Response {
    let Some(location) = location(uri) else {
        return plain(policy, StatusCode::BAD_REQUEST, REFUSED, head);
    };
    let mut answer = Response::new(Body::empty());
    *answer.status_mut() = StatusCode::PERMANENT_REDIRECT;
    let headers = answer.headers_mut();
    console_headers(headers, policy, NO_CACHE);
    headers.insert(header::LOCATION, location);
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(0));
    answer
}

/// The `Location` of a 308: the path of the request as it was sent, a `/`, and its query.
///
/// A path and never a URL, so it repeats no `Host` that a client sent. `lookup` refused every
/// path that starts with `//` or holds `\`, so the browser reads it as a path on this origin. A
/// valid `%HH` stays as it was sent. Every other byte that RFC 3986 does not let a path or a query
/// hold goes out as its escape, such as raw UTF-8, which `http` lets a path hold, or `{` in a query.
/// So the value is a URI reference, and it holds no CR, no LF and nothing else that a header value
/// cannot hold. `from_str` cannot fail, and it is still checked.
fn location(uri: &Uri) -> Option<HeaderValue> {
    let mut out = String::new();
    escape_into(&mut out, uri.path(), b"/");
    out.push('/');
    if let Some(query) = uri.query() {
        out.push('?');
        escape_into(&mut out, query, b"/?");
    }
    HeaderValue::from_str(&out).ok()
}

/// Write `text` with each byte that is not a `pchar` of RFC 3986, nor one of `extra`, escaped.
fn escape_into(out: &mut String, text: &str, extra: &[u8]) {
    use std::fmt::Write as _;
    let bytes = text.as_bytes();
    for (at, &byte) in bytes.iter().enumerate() {
        let escape = byte == b'%'
            && bytes
                .get(at + 1..at + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit));
        if escape || pchar(byte) || extra.contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

/// A byte of `pchar` in RFC 3986 section 3.3, other than the `%` of an escape: `unreserved`,
/// `sub-delims`, `:` and `@`.
fn pchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte)
}

/// A file under `/assets/` carries a digest in its name, so a new console is a new name. The console
/// is a Vite build, which writes each file that it names by its digest there. Every other answer,
/// the fallbacks and the redirect included, is asked for again.
fn cache_control(file: &File) -> &'static str {
    match file.path.starts_with("assets/") {
        true => "public, max-age=31536000, immutable",
        false => NO_CACHE,
    }
}

const NO_CACHE: &str = "no-cache";

/// The headers of every console answer ("What an answer carries"). No `Strict-Transport-Security`
/// and no `Server`.
fn console_headers(headers: &mut HeaderMap, policy: &HeaderValue, cache: &'static str) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    headers.insert(header::CONTENT_SECURITY_POLICY, policy.clone());
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    for name in ["cross-origin-opener-policy", "cross-origin-resource-policy"] {
        headers.insert(
            axum::http::HeaderName::from_static(name),
            HeaderValue::from_static("same-origin"),
        );
    }
}

/// Whether `If-None-Match` names `etag`, by the weak comparison (RFC 9110 sections 8.8.3.2 and
/// 13.1.2): `*`, or a list of tags in which one has the same opaque tag, `W/` or not. A list that
/// stops parsing names nothing past that point.
fn names_tag(headers: &HeaderMap, etag: &str) -> bool {
    let ours = weak(etag.as_bytes());
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .any(|field| field_names(field.as_bytes(), ours))
}

fn weak(tag: &[u8]) -> &[u8] {
    tag.strip_prefix(b"W/").unwrap_or(tag)
}

fn field_names(field: &[u8], ours: &[u8]) -> bool {
    let spaces = |text: &[u8]| -> usize {
        text.iter()
            .position(|byte| !matches!(byte, b' ' | b'\t'))
            .unwrap_or(text.len())
    };
    let mut rest = field.trim_ascii();
    if rest == b"*" {
        return true;
    }
    loop {
        // A list may hold empty members, so commas and spaces before a tag are skipped.
        let skipped = rest
            .iter()
            .position(|byte| !matches!(byte, b' ' | b'\t' | b','))
            .unwrap_or(rest.len());
        rest = &rest[skipped..];
        if rest.is_empty() {
            return false;
        }
        let tag = weak(rest);
        // An opaque tag is a quote, bytes of `etagc`, and a quote (RFC 9110 section 8.8.3).
        let Some(inside) = tag.strip_prefix(b"\"") else {
            return false;
        };
        let end = inside
            .iter()
            .position(|byte| !etagc(*byte))
            .unwrap_or(inside.len());
        if inside.get(end) != Some(&b'"') {
            return false;
        }
        let (opaque, after) = tag.split_at(end + 2);
        // Spaces, then a comma or the end, or the member is broken and the list ends here.
        let after = &after[spaces(after)..];
        if !matches!(after.first(), None | Some(b',')) {
            return false;
        }
        if opaque == ours {
            return true;
        }
        rest = after;
    }
}

/// A byte that an opaque tag can hold: `%x21 / %x23-7E / obs-text`.
fn etagc(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x7E | 0x80..=0xFF)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const fn file(path: &'static str, content_type: &'static str, etag: &'static str) -> File {
        File {
            path,
            body: path.as_bytes(),
            content_type,
            etag,
        }
    }

    const HTML: &str = "text/html; charset=utf-8";
    const SCRIPT: &str = "text/javascript; charset=utf-8";
    const POLICY: &str =
        "default-src 'self'; script-src 'self' 'sha256-AAAA'; frame-ancestors 'none'";

    /// Sorted by bytes, as `build.rs` writes it.
    static TABLE: [File; 6] = [
        file("404.html", HTML, "\"t404\""),
        file(
            "_next/static/chunks/app/(dashboard)/page-1a2b.js",
            SCRIPT,
            "\"tjs\"",
        ),
        file("assets/x-hash.js", SCRIPT, "\"tasset\""),
        file("index.html", HTML, "\"tindex\""),
        file("ja/ページ/index.html", HTML, "\"tja\""),
        file("settings/dns/index.html", HTML, "\"tdns\""),
    ];

    static FILES: Files = match Files::new(&TABLE, POLICY) {
        Some(files) => files,
        None => panic!("the table of the tests is out of order"),
    };

    const SCRIPT_PATH: &str = "/_next/static/chunks/app/(dashboard)/page-1a2b.js";

    struct Answer {
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl Answer {
        fn header(&self, name: header::HeaderName) -> Option<&str> {
            self.headers.get(name).map(|value| value.to_str().unwrap())
        }
    }

    async fn send(
        router: &axum::Router,
        method: &str,
        uri: &str,
        fields: &[(&str, &str)],
    ) -> Answer {
        use tower::ServiceExt as _;
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in fields {
            request = request.header(*name, *value);
        }
        let answer = router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (parts, body) = answer.into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        Answer {
            status: parts.status,
            headers: parts.headers,
            body: body.to_vec(),
        }
    }

    fn console() -> (tempfile::TempDir, axum::Router) {
        let (dir, state, _manager, _token) = crate::testing::served();
        (dir, crate::testing::with_peer(router(state, &FILES)))
    }

    /// The headers of a console answer, and none of the API's.
    fn console_headers_on(answer: &Answer, cache: &str) {
        assert_eq!(answer.header(header::CACHE_CONTROL), Some(cache));
        assert_eq!(answer.header(header::CONTENT_SECURITY_POLICY), Some(POLICY));
        assert_eq!(
            answer.header(header::X_CONTENT_TYPE_OPTIONS),
            Some("nosniff")
        );
        assert_eq!(answer.header(header::REFERRER_POLICY), Some("no-referrer"));
        assert_eq!(answer.header(header::X_FRAME_OPTIONS), Some("DENY"));
        for name in ["cross-origin-opener-policy", "cross-origin-resource-policy"] {
            assert_eq!(
                answer
                    .headers
                    .get(name)
                    .map(|value| value.to_str().unwrap()),
                Some("same-origin"),
                "{name}"
            );
        }
        assert!(
            answer
                .headers
                .get(header::STRICT_TRANSPORT_SECURITY)
                .is_none()
        );
        assert!(answer.headers.get(header::SERVER).is_none());
    }

    #[tokio::test]
    async fn each_row_of_the_serving_table_answers_through_the_router() {
        let (_dir, router) = console();
        let no_cache = "no-cache";
        let immutable = "public, max-age=31536000, immutable";
        // (path, status, the file of the body, Cache-Control)
        for (path, status, body, cache) in [
            ("/", StatusCode::OK, "index.html", no_cache),
            ("/index.html", StatusCode::OK, "index.html", no_cache),
            // The folder of a Next.js export is a folder like any other now.
            (SCRIPT_PATH, StatusCode::OK, &SCRIPT_PATH[1..], no_cache),
            (
                "/_next/static/chunks/app/%28dashboard%29/page-1a2b.js",
                StatusCode::OK,
                &SCRIPT_PATH[1..],
                no_cache,
            ),
            (
                "/assets/x-hash.js",
                StatusCode::OK,
                "assets/x-hash.js",
                immutable,
            ),
            ("/assets/x.js", StatusCode::NOT_FOUND, "404.html", no_cache),
            (
                "/settings/dns/",
                StatusCode::OK,
                "settings/dns/index.html",
                no_cache,
            ),
            ("/x.js", StatusCode::NOT_FOUND, "404.html", no_cache),
            (
                "/_next/static/x.js",
                StatusCode::NOT_FOUND,
                "404.html",
                no_cache,
            ),
            ("/deep/route", StatusCode::OK, "index.html", no_cache),
            ("/apix", StatusCode::OK, "index.html", no_cache),
            ("/apix/server", StatusCode::OK, "index.html", no_cache),
        ] {
            let answer = send(&router, "GET", path, &[]).await;
            let file = TABLE.iter().find(|file| file.path == body).unwrap();
            assert_eq!(answer.status, status, "{path}");
            assert_eq!(answer.body, file.body, "{path}");
            console_headers_on(&answer, cache);
            assert_eq!(answer.header(header::ETAG), Some(file.etag), "{path}");
            assert_eq!(
                answer.header(header::CONTENT_TYPE),
                Some(file.content_type),
                "{path}"
            );
            let length = file.body.len().to_string();
            assert_eq!(
                answer.header(header::CONTENT_LENGTH),
                Some(&*length),
                "{path}"
            );

            // HEAD: the same status and headers, and no body.
            let head = send(&router, "HEAD", path, &[]).await;
            assert_eq!(head.status, status, "{path}");
            assert!(head.body.is_empty(), "{path}");
            assert_eq!(head.headers, answer.headers, "{path}");
        }
    }

    #[tokio::test]
    async fn a_method_that_is_not_get_or_head_is_405_with_allow() {
        let (_dir, router) = console();
        for method in ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
            for path in ["/", "/x.js", "/settings/dns", "/a%2Fb", "//evil.example/x"] {
                let answer = send(&router, method, path, &[]).await;
                assert_eq!(
                    answer.status,
                    StatusCode::METHOD_NOT_ALLOWED,
                    "{method} {path}"
                );
                assert_eq!(answer.header(header::ALLOW), Some("GET, HEAD"));
                assert_eq!(answer.body, WRONG_METHOD.as_bytes());
                assert!(answer.headers.get(header::ETAG).is_none());
                console_headers_on(&answer, "no-cache");
            }
        }
    }

    #[tokio::test]
    async fn if_none_match_that_names_the_tag_is_304_with_no_body() {
        let (_dir, router) = console();
        for named in [
            "\"tindex\"",
            "W/\"tindex\"",
            "\"other\", \"tindex\"",
            "\"other\",W/\"tindex\"",
            "  \"a,b\" ,, \"tindex\"",
            "*",
        ] {
            for method in ["GET", "HEAD"] {
                let answer = send(&router, method, "/", &[("if-none-match", named)]).await;
                assert_eq!(answer.status, StatusCode::NOT_MODIFIED, "{named}");
                assert!(answer.body.is_empty(), "{named}");
                assert_eq!(answer.header(header::ETAG), Some("\"tindex\""));
                // No length, and no type: the 304 stands for a body that it does not carry.
                assert!(
                    answer.headers.get(header::CONTENT_LENGTH).is_none(),
                    "{named}"
                );
                assert!(
                    answer.headers.get(header::CONTENT_TYPE).is_none(),
                    "{named}"
                );
                console_headers_on(&answer, "no-cache");
            }
        }
        // Two fields, the second one naming it.
        let answer = send(
            &router,
            "GET",
            "/",
            &[
                ("if-none-match", "\"other\""),
                ("if-none-match", "\"tindex\""),
            ],
        )
        .await;
        assert_eq!(answer.status, StatusCode::NOT_MODIFIED);
        // The page fallback stands for index.html, and so does its tag.
        let answer = send(
            &router,
            "GET",
            "/deep/route",
            &[("if-none-match", "\"tindex\"")],
        )
        .await;
        assert_eq!(answer.status, StatusCode::NOT_MODIFIED);
        // An immutable file keeps its Cache-Control on a 304.
        let answer = send(
            &router,
            "GET",
            "/assets/x-hash.js",
            &[("if-none-match", "\"tasset\"")],
        )
        .await;
        assert_eq!(answer.status, StatusCode::NOT_MODIFIED);
        console_headers_on(&answer, "public, max-age=31536000, immutable");

        // The controls: a tag that is not the file's, a tag that runs past a broken one, a
        // `*` inside a list, and a 404, where no precondition counts.
        for (path, named, status) in [
            ("/", "\"other\"", StatusCode::OK),
            ("/", "\"tindex", StatusCode::OK),
            ("/", "tindex", StatusCode::OK),
            ("/", "\"tindex\"x", StatusCode::OK),
            ("/", "bad, \"tindex\"", StatusCode::OK),
            ("/", "\"other\", *", StatusCode::OK),
            // Two tags with no comma between them, and a space inside a tag.
            ("/", "\"other\" \"tindex\"", StatusCode::OK),
            ("/", "\"bad tag\", \"tindex\"", StatusCode::OK),
            ("/", "\"tin dex\"", StatusCode::OK),
            ("/x.js", "\"t404\"", StatusCode::NOT_FOUND),
            ("/x.js", "*", StatusCode::NOT_FOUND),
        ] {
            for method in ["GET", "HEAD"] {
                let answer = send(&router, method, path, &[("if-none-match", named)]).await;
                assert_eq!(answer.status, status, "{method} {path} {named}");
                assert_eq!(answer.body.is_empty(), method == "HEAD", "{path} {named}");
            }
        }
    }

    #[tokio::test]
    async fn a_range_is_ignored() {
        let (_dir, router) = console();
        let answer = send(&router, "GET", "/index.html", &[("range", "bytes=0-1")]).await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.body, b"index.html");
        assert!(answer.headers.get(header::CONTENT_RANGE).is_none());
    }

    #[tokio::test]
    async fn a_directory_without_its_slash_is_308_to_a_path_with_the_query() {
        let (_dir, router) = console();
        for (uri, location) in [
            ("/settings/dns", "/settings/dns/"),
            ("/settings/dns?tab=a&b=%2F", "/settings/dns/?tab=a&b=%2F"),
            ("/settings/dns?", "/settings/dns/?"),
            ("/settings/dns?x={a}", "/settings/dns/?x=%7Ba%7D"),
            ("/settings/dns?a=%zz&b=%41", "/settings/dns/?a=%25zz&b=%41"),
            ("/settings/dn%73", "/settings/dn%73/"),
            (
                "/ja/%E3%83%9A%E3%83%BC%E3%82%B8",
                "/ja/%E3%83%9A%E3%83%BC%E3%82%B8/",
            ),
            // A path that `http` takes as raw UTF-8 goes out as its escapes.
            ("/ja/ページ", "/ja/%E3%83%9A%E3%83%BC%E3%82%B8/"),
            ("https://evil.example/settings/dns", "/settings/dns/"),
        ] {
            for method in ["GET", "HEAD"] {
                let answer = send(&router, method, uri, &[("host", "evil.example")]).await;
                assert_eq!(answer.status, StatusCode::PERMANENT_REDIRECT, "{uri}");
                assert_eq!(answer.header(header::LOCATION), Some(location), "{uri}");
                assert!(answer.headers.get(header::ETAG).is_none(), "{uri}");
                assert!(answer.body.is_empty());
                console_headers_on(&answer, "no-cache");
            }
        }
    }

    /// For any path that redirects, the `Location` is a URI reference of a path on this origin,
    /// of the bytes that RFC 3986 lets a path and a query hold, that ends in the `/` and the query.
    #[test]
    fn every_location_of_the_sweep_is_a_uri_reference_on_this_origin() {
        // Each path starts with one that redirects, or with none, and a query of pieces follows.
        let bases = [
            "/settings/dns",
            "/settings/dn%73",
            "/ja/ページ",
            "/ja/%E3%83%9A%E3%83%BC%E3%82%B8",
            "/x",
            "",
        ];
        let pieces = [
            "/",
            "settings",
            "dns",
            "ja",
            "ページ",
            "%E3%83%9A",
            "%73",
            "?",
            "&",
            "=",
            "%0D%0A",
            "é",
            "%2F",
            "x",
            "\"",
            "{",
            "}",
            "|",
            "^",
            "`",
            "%",
            "%G1",
            "@:!$'()*+,;~",
        ];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % 1024).unwrap_or(0)
        };
        let mut redirects = 0;
        for _ in 0..50_000 {
            let mut text = String::from(bases[next() % bases.len()]);
            for _ in 0..next() % 8 {
                text.push_str(pieces[next() % pieces.len()]);
            }
            let Ok(uri) = text.parse::<Uri>() else {
                continue;
            };
            if !matches!(FILES.lookup(uri.path()), Lookup::AddSlash) {
                continue;
            }
            redirects += 1;
            let location = location(&uri).expect("a location");
            let bytes = location.as_bytes();
            // Each byte is a `pchar`, `/`, `?`, or the `%` of an escape of two hexadecimal digits.
            for (at, byte) in bytes.iter().enumerate() {
                let escape = *byte == b'%'
                    && bytes
                        .get(at + 1..at + 3)
                        .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit));
                let plain = byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(byte);
                assert!(escape || plain, "{text:?} gave {location:?}");
            }
            assert!(
                bytes.starts_with(b"/") && !bytes.starts_with(b"//"),
                "{text:?}"
            );
            let value = location.to_str().unwrap();
            let (path, query) = value
                .split_once('?')
                .map_or((value, None), |(p, q)| (p, Some(q)));
            assert!(path.ends_with('/'), "{text:?}");
            assert_eq!(query.is_some(), uri.query().is_some(), "{text:?}");
        }
        assert!(redirects > 100, "the sweep redirected {redirects} times");
    }

    #[tokio::test]
    async fn a_path_that_does_not_decode_is_400() {
        let (_dir, router) = console();
        for path in [
            "/a%2Fb",
            "/a%zz",
            "//evil.example/settings/dns",
            "/settings/../index.html",
            "/a%5Cb",
        ] {
            for method in ["GET", "HEAD"] {
                let answer = send(&router, method, path, &[]).await;
                assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{path}");
                assert!(answer.header(header::LOCATION).is_none(), "{path}");
                assert!(answer.headers.get(header::ETAG).is_none(), "{path}");
                assert_eq!(
                    answer.header(header::CONTENT_TYPE),
                    Some("text/plain; charset=utf-8")
                );
                let body: &[u8] = if method == "GET" {
                    REFUSED.as_bytes()
                } else {
                    b""
                };
                assert_eq!(answer.body, body, "{path}");
                console_headers_on(&answer, "no-cache");
            }
        }
    }

    /// `/api` and every path under `/api/` answer as on `api_listen`, with the headers of the API.
    /// No console answer carries them.
    #[tokio::test]
    async fn the_api_answers_under_api_with_its_own_headers() {
        let (_dir, state, _manager, token) = crate::testing::served();
        let console = crate::testing::with_peer(router(state.clone(), &FILES));
        let api = crate::testing::router(state, Door::Api);
        let bearer = format!("Bearer {token}");
        for (method, path, fields) in [
            ("GET", "/api", &[][..]),
            ("GET", "/api/", &[]),
            ("GET", "/api/health", &[]),
            ("GET", "/api/server", &[]),
            ("GET", "/api/server", &[("authorization", bearer.as_str())]),
            ("GET", "/api/nothing.js", &[]),
            ("POST", "/api/health", &[]),
        ] {
            let ours = send(&console, method, path, fields).await;
            let theirs = send(&api, method, path, fields).await;
            assert_eq!(ours.status, theirs.status, "{method} {path}");
            assert_eq!(ours.body, theirs.body, "{method} {path}");
            assert_eq!(
                ours.header(header::CACHE_CONTROL),
                Some("no-store"),
                "{path}"
            );
            assert_eq!(
                ours.header(header::CONTENT_SECURITY_POLICY),
                Some("default-src 'none'; frame-ancestors 'none'"),
                "{path}"
            );
        }
        // The guard is on: a protected route with no credential, and the open one.
        assert_eq!(
            send(&console, "GET", "/api/server", &[]).await.status,
            StatusCode::UNAUTHORIZED
        );
        let open = send(&console, "GET", "/api/health", &[]).await;
        assert_eq!(open.status, StatusCode::OK);
        assert_eq!(open.body, br#"{"live":true}"#);
        // And a console path keeps none of them, with a credential or without.
        for fields in [&[][..], &[("authorization", bearer.as_str())]] {
            let answer = send(&console, "GET", "/apix", fields).await;
            assert_eq!(answer.status, StatusCode::OK);
            assert_ne!(answer.header(header::CACHE_CONTROL), Some("no-store"));
            assert_eq!(answer.header(header::CONTENT_SECURITY_POLICY), Some(POLICY));
        }
    }
}
