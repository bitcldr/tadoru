//! The help page of DNS over HTTPS: what a browser gets at the path of DoH.
//!
//! A person who pastes the URL of DoH into a browser gets this page rather than a bare 400 or 406
//! (`11-console-parity/07-web-service.md`, "The help page of DoH"). The binary builds the pages of
//! each revision from its settings, so a page holds nothing of the request that it answers: no
//! `Host`, no path, no header. It names what the settings name, which is the host name of
//! `tls_server_name`, the path, and the ports of DoT and DoQ.

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderValue, Response};
use http_body_util::Full;

/// The one inline style of the page.
const STYLE: &str = "body{font:1rem/1.5 system-ui,sans-serif;max-width:40rem;margin:2rem auto;\
padding:0 1rem}code{overflow-wrap:anywhere}";

/// The policy of the page: nothing loads, but the one style whose SHA-256 it names. No frame, no
/// base and no form, which `default-src` does not cover. A test holds the hash to [`STYLE`].
const POLICY: &str = "default-src 'none'; style-src 'sha256-gNfnczNl8Rgsy/Z7/EXX8dU5tdgLpYI5EYPRo3cSGHE='; \
frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// What every page of one revision says.
#[derive(Debug, Clone, Copy)]
pub struct Site<'a> {
    /// `tls_server_name`, with no final dot, or `None` where it is not set.
    pub name: Option<&'a str>,
    /// `http_path`.
    pub path: &'a str,
    /// The ports of `tls_listen`, in any order and with repeats.
    pub tls_ports: &'a [u16],
    /// The ports of `quic_listen`, the same way.
    pub quic_ports: &'a [u16],
}

/// Which kind of door a request came through, which decides the port that its page names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// A TLS listener of this server that the client reached itself, on this port.
    Direct(u16),
    /// A door that something in front of this server serves: the plain listener of a proxy,
    /// `doh.sock`, a connection that a PROXY header opened, or a request from a trusted proxy.
    /// The public port is not known there.
    Proxy,
}

/// The page of one door, built once in a revision. A clone shares the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    body: Bytes,
    door: Door,
}

/// Marks the response of a page that no `Alt-Svc` goes on. The page of a proxy door names a port
/// of the proxy, so this server's own HTTP/3 port would mislead the client there.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Unadvertised;

impl Page {
    /// The page of `door`.
    #[must_use]
    pub fn new(site: &Site<'_>, door: Door) -> Self {
        Self {
            body: Bytes::from(body(site, door)),
            door,
        }
    }

    /// The text of the page.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The response: 200, the page, and its four headers.
    pub(crate) fn response(&self) -> Response<Full<Bytes>> {
        let mut response = Response::new(Full::new(self.body.clone()));
        let headers = response.headers_mut();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(POLICY));
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if self.door == Door::Proxy {
            response.extensions_mut().insert(Unadvertised);
        }
        response
    }
}

/// The pages of one revision: one for each port of a TLS listener, and one for the proxy doors.
#[derive(Debug, Clone)]
pub struct Pages {
    direct: Vec<(u16, Page)>,
    proxy: Page,
}

impl Pages {
    /// The pages of `site`, for the TLS listeners on `ports`, which can repeat.
    #[must_use]
    pub fn new(site: &Site<'_>, ports: impl IntoIterator<Item = u16>) -> Self {
        let mut ports: Vec<u16> = ports.into_iter().collect();
        ports.sort_unstable();
        ports.dedup();
        Self {
            direct: ports
                .into_iter()
                .map(|port| (port, Page::new(site, Door::Direct(port))))
                .collect(),
            proxy: Page::new(site, Door::Proxy),
        }
    }

    /// The page of `door`. `None` for a port with no TLS listener in the revision, so such a
    /// request gets the answer of a reader with no page rather than a page with a wrong port.
    #[must_use]
    pub fn of(&self, door: Door) -> Option<&Page> {
        match door {
            Door::Proxy => Some(&self.proxy),
            Door::Direct(port) => self
                .direct
                .iter()
                .find(|(held, _)| *held == port)
                .map(|(_, page)| page),
        }
    }
}

/// The HTML of the page of `door`.
fn body(site: &Site<'_>, door: Door) -> String {
    let path = escape(site.path);
    let mut out = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>DNS over HTTPS</title>\n<style>{STYLE}</style>\n</head>\n<body>\n\
         <h1>DNS over HTTPS</h1>\n\
         <p>This address is a DNS over HTTPS endpoint of this server. A browser or a device sends \
         its DNS queries here. A browser that opens it gets this page, and asks no query.</p>\n"
    );
    let Some(name) = site.name else {
        out.push_str(
            "<p>To use it, set the DNS over HTTPS server of your browser or device to \
             https://, then the host in the address bar of this browser, then this path:</p>\n",
        );
        out.push_str(&format!("<p><code>{path}</code></p>\n</body>\n</html>\n"));
        return out;
    };
    let name = escape(name);
    let port = match door {
        Door::Direct(port) if port != 443 => format!(":{port}"),
        Door::Direct(_) | Door::Proxy => String::new(),
    };
    out.push_str(
        "<p>To use it, set this URL as the DNS over HTTPS server of your browser or device:</p>\n",
    );
    out.push_str(&format!("<p><code>https://{name}{port}{path}</code></p>\n"));
    if door == Door::Proxy {
        out.push_str(
            "<p>This server is behind a proxy, so the URL assumes that the proxy serves port \
             443.</p>\n",
        );
    }
    for (protocol, ports) in [("TLS", site.tls_ports), ("QUIC", site.quic_ports)] {
        if let Some(ports) = listed(ports) {
            out.push_str(&format!(
                "<p>This server also answers DNS over {protocol} at <code>{name}</code>, \
                 {ports}.</p>\n"
            ));
        }
    }
    out.push_str("</body>\n</html>\n");
    out
}

/// `port 853`, `ports 853 and 8853`, or `ports 853, 854 and 8853`, in order and without repeats.
/// `None` for no port.
fn listed(ports: &[u16]) -> Option<String> {
    let mut ports = ports.to_vec();
    ports.sort_unstable();
    ports.dedup();
    let words: Vec<String> = ports.iter().map(u16::to_string).collect();
    match words.as_slice() {
        [] => None,
        [one] => Some(format!("port {one}")),
        [rest @ .., last] => Some(format!("ports {} and {last}", rest.join(", "))),
    }
}

/// `text` with the five characters that HTML reads escaped.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use base64::Engine;
    use sha2::Digest;

    fn site<'a>(name: Option<&'a str>, tls: &'a [u16], quic: &'a [u16]) -> Site<'a> {
        Site {
            name,
            path: "/dns-query",
            tls_ports: tls,
            quic_ports: quic,
        }
    }

    fn text(page: &Page) -> String {
        String::from_utf8(page.body().to_vec()).unwrap()
    }

    /// A TLS door names its port where it is not 443, and the lines of DoT and DoQ name their
    /// ports in order with no repeat. Break: the port left out, or 443 written.
    #[test]
    fn a_direct_page_names_its_port_where_it_is_not_443() {
        let site = site(Some("dns.example.net"), &[8853, 853, 853], &[853]);
        let other = text(&Page::new(&site, Door::Direct(8443)));
        assert!(other.contains("<code>https://dns.example.net:8443/dns-query</code>"));
        let standard = text(&Page::new(&site, Door::Direct(443)));
        assert!(standard.contains("<code>https://dns.example.net/dns-query</code>"));
        assert!(!standard.contains(":443"));
        assert!(
            standard
                .contains("DNS over TLS at <code>dns.example.net</code>, ports 853 and 8853.</p>")
        );
        assert!(standard.contains("DNS over QUIC at <code>dns.example.net</code>, port 853.</p>"));
        assert!(!standard.contains("behind a proxy"));
        let alone = text(&Page::new(
            &self::site(Some("dns.example.net"), &[], &[]),
            Door::Direct(443),
        ));
        assert!(!alone.contains("DNS over TLS at"));
        assert!(!alone.contains("DNS over QUIC at"));
    }

    /// A proxy door names no port, and says that it assumes 443. Break: the port of a direct door
    /// on the proxy page.
    #[test]
    fn a_proxy_page_names_no_port() {
        let page = text(&Page::new(
            &site(Some("dns.example.net"), &[], &[]),
            Door::Proxy,
        ));
        assert!(page.contains("<code>https://dns.example.net/dns-query</code>"));
        assert!(page.contains("the URL assumes that the proxy serves port 443"));
    }

    /// With no name, a page names no host and no port, on either door, and no line of DoT.
    #[test]
    fn with_no_name_a_page_gives_the_path_alone() {
        for door in [Door::Direct(8443), Door::Proxy] {
            let page = text(&Page::new(&site(None, &[853], &[853]), door));
            assert!(page.contains("<p><code>/dns-query</code></p>"), "{door:?}");
            assert!(
                !page.contains("<code>https://") && !page.contains("8443"),
                "{door:?}"
            );
            assert!(!page.contains("DNS over TLS at"), "{door:?}");
            assert!(page.contains("the host in the address bar"), "{door:?}");
        }
    }

    /// The path and the name reach the page escaped alone. Break: `escape` skipping a character.
    #[test]
    fn the_name_and_the_path_are_escaped() {
        let site = Site {
            name: Some("dns.example.net"),
            path: "/q<b>&\"x'",
            tls_ports: &[],
            quic_ports: &[],
        };
        let page = text(&Page::new(&site, Door::Direct(443)));
        assert!(page.contains("https://dns.example.net/q&lt;b&gt;&amp;&quot;x&#39;</code>"));
        assert!(!page.contains("<b>"));
        assert_eq!(escape("a&<>\"'b"), "a&amp;&lt;&gt;&quot;&#39;b");
    }

    /// The policy names the SHA-256 of the one style that each page holds, and the whole header is
    /// the one of the design. Each page holds one style, and no script, form or link. Break: a
    /// change of the style with the old hash.
    #[test]
    fn the_policy_holds_the_hash_of_the_one_style() {
        let site = site(Some("dns.example.net"), &[853], &[853]);
        for door in [Door::Direct(443), Door::Direct(8443), Door::Proxy] {
            let page = Page::new(&site, door);
            let response = page.response();
            let policy = response.headers()["content-security-policy"]
                .to_str()
                .unwrap();
            let body = text(&page);
            let (_, after) = body.split_once("<style>").unwrap();
            let (style, _) = after.split_once("</style>").unwrap();
            let hash = base64::engine::general_purpose::STANDARD
                .encode(sha2::Sha256::digest(style.as_bytes()));
            assert_eq!(
                policy,
                format!(
                    "default-src 'none'; style-src 'sha256-{hash}'; frame-ancestors 'none'; \
                     base-uri 'none'; form-action 'none'"
                )
            );
            assert_eq!(body.matches("<style").count(), 1);
            for absent in ["<script", "<form", "<link", "<img", "<iframe"] {
                assert!(!body.contains(absent), "{absent}");
            }
        }
    }

    /// The four headers, with their values, and no `Alt-Svc` mark but on a proxy door.
    #[test]
    fn a_page_answers_with_its_headers() {
        let site = site(Some("dns.example.net"), &[], &[]);
        let direct = Page::new(&site, Door::Direct(443)).response();
        assert_eq!(direct.status(), http::StatusCode::OK);
        let headers = direct.headers();
        assert_eq!(headers["content-type"], "text/html; charset=utf-8");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers.len(), 4);
        assert!(direct.extensions().get::<Unadvertised>().is_none());
        let proxy = Page::new(&site, Door::Proxy).response();
        assert!(proxy.extensions().get::<Unadvertised>().is_some());
    }

    /// One page for each port, whatever the repeats, and none for a port with no listener.
    #[test]
    fn the_pages_hold_one_page_for_each_port() {
        let site = site(Some("dns.example.net"), &[], &[]);
        let pages = Pages::new(&site, [8443, 443, 8443]);
        assert!(text(pages.of(Door::Direct(8443)).unwrap()).contains(":8443/dns-query"));
        assert!(text(pages.of(Door::Direct(443)).unwrap()).contains("net/dns-query"));
        assert_eq!(pages.of(Door::Direct(9443)), None);
        assert!(text(pages.of(Door::Proxy).unwrap()).contains("behind a proxy"));
        assert_eq!(pages.direct.len(), 2);
    }
}
