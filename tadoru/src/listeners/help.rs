//! The help pages of DoH that each revision builds (`11-console-parity/07-web-service.md`, "The
//! help page of DoH"): one for each port of `https_listen` and `http3_listen`, and one for the
//! doors of a proxy. Each commit stores them with the other settings of the HTTP listeners.

use server::https::help::{Pages, Site};

/// The pages of `node`, or `None` where `http_help_page` is off.
pub(super) fn pages(node: &config::Node) -> Option<Pages> {
    if !node.http_help_page() {
        return None;
    }
    // The name as a host name, with no final dot, as the designation writes it.
    let name = node
        .tls_server_name()
        .map(|name| name.to_string().trim_end_matches('.').to_owned());
    let tls_ports = ports(node.tls_listen());
    let quic_ports = ports(node.quic_listen());
    let site = Site {
        name: name.as_deref(),
        path: node.http_path(),
        tls_ports: &tls_ports,
        quic_ports: &quic_ports,
    };
    let doors = node.https_listen().iter().chain(node.http3_listen());
    Some(Pages::new(&site, doors.map(|entry| entry.address().port())))
}

/// The ports of the listeners of `list`.
fn ports(list: &[tadoru_core::ListenEntry]) -> Vec<u16> {
    list.iter().map(|entry| entry.address().port()).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use server::https::help::Door;

    const CERTIFICATE: &str = "tls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\n\
                               tls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n";

    fn node(text: &str) -> config::Node {
        let raw: config::raw::Node = toml::from_str(&format!("{text}\n{CERTIFICATE}")).unwrap();
        config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
    }

    fn text(pages: &Pages, door: Door) -> String {
        String::from_utf8(pages.of(door).expect("a page").body().to_vec()).unwrap()
    }

    /// The pages follow the revision: a page for each port of `https_listen` and `http3_listen`
    /// with its own URL, the ports of DoT and DoQ, the path, and none for another port. Break: the
    /// ports of `http3_listen` left out.
    #[test]
    fn a_revision_builds_a_page_for_each_port() {
        let node = node(
            "tls_server_name = \"dns.example.net\"\n\
             tls_listen = [\"192.0.2.1\", \"192.0.2.1:8853\"]\n\
             quic_listen = [\"192.0.2.1\"]\n\
             https_listen = [\"192.0.2.1:443\", \"192.0.2.1:8443\"]\n\
             http3_listen = [\"192.0.2.1:9443\"]\n\
             http_path = \"/resolve\"",
        );
        let pages = pages(&node).expect("on by default");
        assert!(
            text(&pages, Door::Direct(443))
                .contains("<code>https://dns.example.net/resolve</code>")
        );
        assert!(text(&pages, Door::Direct(8443)).contains("https://dns.example.net:8443/resolve"));
        assert!(text(&pages, Door::Direct(9443)).contains("https://dns.example.net:9443/resolve"));
        assert!(pages.of(Door::Direct(853)).is_none());
        let proxy = text(&pages, Door::Proxy);
        assert!(proxy.contains("<code>https://dns.example.net/resolve</code>"));
        assert!(
            proxy.contains("DNS over TLS at <code>dns.example.net</code>, ports 853 and 8853.")
        );
        assert!(proxy.contains("DNS over QUIC at <code>dns.example.net</code>, port 853."));
    }

    /// With no `tls_server_name`, the pages name no host. With `http_help_page = false`, there
    /// are none. Break: a default of off, or the name of another setting.
    #[test]
    fn no_name_gives_no_host_and_off_gives_no_page() {
        let unnamed = pages(&node("https_listen = [\"192.0.2.1\"]")).expect("a page");
        let page = text(&unnamed, Door::Direct(443));
        assert!(page.contains("<p><code>/dns-query</code></p>"));
        assert!(!page.contains("<code>https://"));
        assert!(
            pages(&node(
                "https_listen = [\"192.0.2.1\"]\nhttp_help_page = false"
            ))
            .is_none()
        );
    }
}
