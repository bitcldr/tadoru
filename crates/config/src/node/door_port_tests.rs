//! The UDP port of a door of the console is its own: no DNS listener of UDP takes it, in any
//! spelling of the address (ADR-345 point 6, task 20 of `11-console-parity/07-web-service.md`,
//! review HD-P-004).

use std::path::Path;

use super::Node;
use crate::{ConfigError, raw};

const CERTIFICATE: &str = "tls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\n\
                           tls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n";

fn parse(text: &str) -> Result<Node, ConfigError> {
    let raw: raw::Node = toml::from_str(text).expect("the test wrote valid TOML");
    Node::validate(raw, Path::new("node.toml"))
}

/// `console_listen = [door]` beside `list = [dns]`, and what the reader says of it: `None` where
/// it loads, and the setting and the words of its refusal otherwise. It says the same with
/// `console_http3` on and off, which this asserts (ADR-345 point 6).
fn read(door: &str, list: &str, dns: &str) -> Option<(Option<String>, String)> {
    let [off, on] = ["", "console_http3 = true\n"].map(|http3| {
        let text =
            format!("{http3}console_listen = [\"{door}\"]\n{list} = [\"{dns}\"]\n{CERTIFICATE}");
        parse(&text)
            .err()
            .map(|refused| (refused.setting, refused.problem))
    });
    assert_eq!(
        off, on,
        "console_http3 changed the rule for {door} and {list} {dns}"
    );
    off
}

/// The words of the refusal of `door` for `list`, where the DNS entry reads as `theirs`.
fn kept(door: &str, list: &str, theirs: Option<&str>) -> Option<(Option<String>, String)> {
    let named = theirs
        .map(|theirs| format!(" as {theirs}"))
        .unwrap_or_default();
    Some((
        Some("console_listen".to_owned()),
        format!(
            "{door} is also in {list}{named}. A door of the console keeps its UDP port for \
             HTTP/3, so no DNS listener can take it"
        ),
    ))
}

/// Each UDP list of DNS meets the doors, in each spelling of one socket. Break: compare the
/// `SocketAddr` of each entry as it reads, and the scoped aliases load; drop the check, and every
/// case of `quic_listen` and `http3_listen` loads.
#[test]
fn a_dns_listener_of_udp_cannot_take_the_port_of_a_door() {
    for list in ["quic_listen", "http3_listen"] {
        assert_eq!(
            read("192.0.2.1:5343", list, "192.0.2.1:5343"),
            kept("192.0.2.1:5343", list, None),
            "{list}"
        );
        assert_eq!(
            read("[2001:db8::1]:5343", list, "[2001:db8::1]:5343"),
            kept("[2001:db8::1]:5343", list, None),
            "{list}"
        );
        // A scope on an address that is not link-local binds no other socket.
        assert_eq!(
            read("[2001:db8::1%7]:5343", list, "[2001:db8::1]:5343"),
            kept("[2001:db8::1%7]:5343", list, Some("[2001:db8::1]:5343")),
            "{list}"
        );
        assert_eq!(
            read("[2001:db8::1]:5343", list, "[2001:db8::1%3]:5343"),
            kept("[2001:db8::1]:5343", list, Some("[2001:db8::1%3]:5343")),
            "{list}"
        );
        assert_eq!(
            read("[fe80::1%2]:5343", list, "[fe80::1%2]:5343"),
            kept("[fe80::1%2]:5343", list, None),
            "{list}"
        );
        // The control: two scopes of a link-local address are two sockets, and another port is
        // another socket.
        assert_eq!(
            read("[fe80::1%2]:5343", list, "[fe80::1%3]:5343"),
            None,
            "{list}"
        );
        assert_eq!(
            read("192.0.2.1:5343", list, "192.0.2.1:5344"),
            None,
            "{list}"
        );
        assert_eq!(
            read("192.0.2.1:5343", list, "192.0.2.2:5343"),
            None,
            "{list}"
        );
    }
}

/// `listen` binds UDP as well, and it meets a door over TCP already. A scoped alias passes that
/// rule, and the rule of the UDP port refuses it. Break: leave `listen` out of the UDP rule.
#[test]
fn listen_meets_a_door_in_each_spelling() {
    assert_eq!(
        read("192.0.2.1:5343", "listen", "192.0.2.1:5343"),
        Some((
            Some("console_listen".to_owned()),
            "192.0.2.1:5343 is also in listen, and one TCP port serves one protocol".to_owned()
        ))
    );
    assert_eq!(
        read("[2001:db8::1]:5343", "listen", "[2001:db8::1%7]:5343"),
        kept("[2001:db8::1]:5343", "listen", Some("[2001:db8::1%7]:5343"))
    );
}

/// A link-local DNS entry with a device and no scope names a link that the reader cannot see, so
/// it meets every scope of the same address and port: the rule fails closed. Another link-local
/// address is the control. Break: compare the scopes alone, and the entry with a device loads
/// (review HD-X-101).
#[cfg(target_os = "linux")]
#[test]
fn a_link_local_entry_with_a_device_meets_every_scope_of_a_door() {
    for list in ["listen", "quic_listen", "http3_listen"] {
        assert_eq!(
            read("[fe80::1%2]:5343", list, "[fe80::1]:5343@eth0"),
            kept("[fe80::1%2]:5343", list, Some("[fe80::1]:5343")),
            "{list}"
        );
        assert_eq!(
            read("[fe80::1%2]:5343", list, "[fe80::2]:5343@eth0"),
            None,
            "{list}"
        );
    }
}

/// A DNS entry with a device binds the same address and port, so it meets the door too. Break:
/// count the device in the key.
#[cfg(target_os = "linux")]
#[test]
fn a_dns_entry_with_a_device_meets_a_door() {
    for list in ["quic_listen", "http3_listen"] {
        assert_eq!(
            read("192.0.2.1:5343", list, "192.0.2.1:5343@eth0"),
            kept("192.0.2.1:5343", list, None),
            "{list}"
        );
    }
}

/// `console_http3` is off by default, reads `true`, and the writer of a generation keeps it.
/// With no address in `console_listen`, it loads and binds nothing (decision 814, Q8).
#[test]
fn console_http3_reads_and_writes_back() {
    let default = parse("").unwrap();
    assert!(!default.console_http3());
    assert!(!Node::default().console_http3());
    let on = parse(&format!(
        "console_http3 = true\nconsole_listen = [\"192.0.2.1:5343\"]\n{CERTIFICATE}"
    ))
    .unwrap();
    assert!(on.console_http3());
    let written = toml::to_string(&raw::Node::from(&on)).unwrap();
    assert!(written.contains("console_http3 = true"), "{written}");
    assert!(parse(&written).unwrap().console_http3());
    assert!(parse("console_http3 = true").unwrap().console_http3());
}
