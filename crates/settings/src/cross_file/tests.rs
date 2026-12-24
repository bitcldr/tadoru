#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn root() -> &'static Path {
    Path::new("/etc/tadoru")
}

fn blocking(text: &str) -> Blocking {
    Blocking::from_text(text, Path::new(crate::blocking::FILE)).expect("valid blocking.toml")
}

fn clients(text: &str) -> Checked {
    crate::clients::from_text(text, Path::new(crate::clients::FILE)).expect("valid clients.toml")
}

/// One source, so a group has something real to name.
fn one_source() -> Blocking {
    blocking("[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n")
}

/// A `node.toml` from `text`.
fn node(text: &str) -> Node {
    let raw: crate::raw::Node = toml::from_str(text).expect("the test wrote valid TOML");
    Node::validate(raw, Path::new("node.toml")).expect("a node.toml this test wrote")
}

/// A node that resolves for every client, so no check of a route behind a forward or a stub
/// refuses an owner zone of any `query_from`.
fn open_node() -> Node {
    node("allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\n")
}

/// A `server.toml` holding the forwards this text writes. Where the text names no `query_from`,
/// `[zones]` gets every address, as the default was before it narrowed, so a test of another
/// rule meets the lists it writes alone. [`server_as_written`] keeps the default.
fn server(text: &str) -> Server {
    let open = "query_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    let text = match (text.contains("query_from"), text.find("[zones]\n")) {
        (true, _) => text.to_owned(),
        (false, Some(at)) => {
            let (before, after) = text.split_at(at + "[zones]\n".len());
            format!("{before}{open}{after}")
        }
        (false, None) => format!("{text}\n[zones]\n{open}"),
    };
    server_as_written(&text)
}

/// A `server.toml` of this text alone.
fn server_as_written(text: &str) -> Server {
    let raw: crate::raw::Server = toml::from_str(text).expect("valid TOML");
    Server::validate(raw, Path::new(crate::server::FILE)).expect("valid server.toml")
}

/// Since the default narrowed, a zone that writes no `query_from` answers the private ranges
/// alone, so dns-01 into it is refused with the words that name the fix, and so is an ANAME
/// whose own zone writes every address while the zone of its target takes the default. Every
/// address in `[zones]` or in the `zone.toml` of the zone passes. Break: the world as the
/// default.
#[test]
fn the_default_of_query_from_refuses_dns01_and_a_wider_aname_owner() {
    let world: &[&str] = &["0.0.0.0/0", "::/0"];
    let zones = |list: Option<&[&str]>| {
        Zones::new(
            vec![listed_zone("example.net", "", list)],
            zone::Served::Upstream,
        )
        .expect("the zone this test wrote")
    };
    let dns01 = |server: &Server, zones: &Zones| {
        acme_dns01(root(), server, &dns01_node(r#""example.net""#), zones)
    };
    let refused = dns01(&server_as_written(""), &zones(None))
        .expect_err("the default answers the private ranges")
        .to_string();
    assert!(
        refused.contains("answers only the networks of its query_from")
            && refused.contains("query_from = [\"0.0.0.0/0\", \"::/0\"]"),
        "{refused}"
    );
    assert!(dns01(&server_as_written(""), &zones(Some(world))).is_ok());
    let open = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    assert!(dns01(&server_as_written(open), &zones(None)).is_ok());

    let set = |target: Option<&[&str]>| {
        Zones::new(
            vec![
                listed_zone("home.arpa", "@ IN ANAME web.lab.example.\n", Some(world)),
                listed_zone("lab.example", "web IN A 192.0.2.20\n", target),
            ],
            zone::Served::Upstream,
        )
        .expect("the zones this test wrote")
    };
    let checked = |zones: &Zones| {
        check_zones(
            root(),
            Some(&open_node()),
            &server_as_written(""),
            zones,
            &zone::Stubs::default(),
        )
    };
    let said = checked(&set(None))
        .expect_err("a target of the default under an owner of every address")
        .to_string();
    assert!(
        said.contains("reaches the zone lab-example") && said.contains("query_from"),
        "{said}"
    );
    assert!(checked(&set(Some(world))).is_ok());
}

/// A zone set with one zone of an operator's own at `apex`, and the built-in zones beside it.
///
/// The built-in ones are there on purpose. A forward for one of them has to pass, and a check
/// that read every zone rather than the operator's own would refuse it.
fn with_zone(apex: &str) -> Zones {
    let name = dns_proto::Name::from_text(apex).expect("a name this test wrote");
    let id = zone::ZoneId::new(&apex.replace('.', "-")).expect("an id this test wrote");
    let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                @ IN A 192.168.1.5\n";
    let one = zone::Zone::read(id, name, text).expect("the zone this test wrote");
    Zones::new(vec![one], zone::Served::Locally).expect("one zone and the built-in ones")
}

/// A `node.toml` holding the listeners this text writes.
fn node_from(text: &str) -> crate::node::Node {
    let raw: crate::raw::Node = toml::from_str(text).expect("valid TOML");
    crate::node::Node::validate(raw, Path::new(crate::node::FILE)).expect("valid node.toml")
}

/// A forward pointing at one of this node's own listeners is refused, address and port.
///
/// The refusal is not from `check`, because `server.toml` is shared and `listen` is node-local.
/// It runs in the preflight instead, so this test calls the function that preflight calls.
#[test]
fn a_forward_pointing_at_this_node_is_refused() {
    let node = node_from("listen = [\"127.0.0.1:5300\", \"192.168.1.5:53\"]\n");

    for mine in ["127.0.0.1:5300", "192.168.1.5:53"] {
        let server = server(&format!(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"{mine}\"]\n"
        ));
        let error = no_forward_points_here(root(), &server, &node)
            .expect_err("that destination is this server");
        assert_eq!(error.setting.as_deref(), Some("forward[0].to"));
        assert_eq!(error.file, root().join(crate::server::FILE));
        let said = error.to_string();
        assert!(said.contains(mine), "{said}");
        assert!(said.contains("home.lan"), "{said} names the suffix");
    }

    // Two spellings of one endpoint. An IPv4 address written as an IPv6 one reaches the same
    // socket, and a scope id is not part of which socket a value names. Review found a forward
    // written either way walking past this.
    let six = node_from("listen = [\"[::1]:5300\"]\n");
    for alias in ["[::ffff:127.0.0.1]:5300", "[::1%7]:5300"] {
        let against = match alias.contains("ffff") {
            true => &node,
            false => &six,
        };
        let server = server(&format!(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"{alias}\"]\n"
        ));
        assert!(
            no_forward_points_here(root(), &server, against).is_err(),
            "{alias} is another way to write a listener of this node"
        );
    }

    // The port is part of the comparison, and an address this machine does not listen on is
    // nobody's business here.
    for elsewhere in ["127.0.0.1:53", "192.168.1.1:53"] {
        let other = server(&format!(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"{elsewhere}\"]\n"
        ));
        assert!(
            no_forward_points_here(root(), &other, &node).is_ok(),
            "{elsewhere} is not a listener of this node"
        );
    }
}

/// `forwarders` is the same loop with every unanswerable name in it, and the check read
/// `[[forward]]` alone. Found by review.
/// A root hint that is this node's own listener on port 53 is the same loop as a forwarder
/// that is. Found by review.
#[test]
fn a_root_hint_pointing_at_this_node_is_refused() {
    let node = node_from("listen = [\"192.168.1.5:53\"]\n");

    let mine = server("resolution = \"recurse\"\nroot_hints = [\"192.0.2.1\", \"192.168.1.5\"]\n");
    let error = no_forward_points_here(root(), &mine, &node).expect_err("that hint is this server");
    assert_eq!(error.setting.as_deref(), Some("root_hints[1]"));

    let other = server("resolution = \"recurse\"\nroot_hints = [\"192.0.2.1\"]\n");
    assert!(no_forward_points_here(root(), &other, &node).is_ok());
}

#[test]
fn a_forwarder_pointing_at_this_node_is_refused() {
    let node = node_from("listen = [\"127.0.0.1:5300\", \"192.168.1.5:53\"]\n");

    for mine in [
        "127.0.0.1:5300",
        "192.168.1.5:53",
        "[::ffff:192.168.1.5]:53",
    ] {
        let server = server(&format!("forwarders = [\"{mine}\"]\n"));
        let error = no_forward_points_here(root(), &server, &node)
            .expect_err("that destination is this server");
        assert_eq!(error.setting.as_deref(), Some("forwarders[0]"));
        assert_eq!(error.file, root().join(crate::server::FILE));
        assert!(error.to_string().contains(mine), "{error}");
    }

    // The entry is named, so a list of several says which one.
    let second = server("forwarders = [\"192.168.1.1\", \"127.0.0.1:5300\"]\n");
    let error = no_forward_points_here(root(), &second, &node)
        .expect_err("the second entry names this server");
    assert_eq!(error.setting.as_deref(), Some("forwarders[1]"));

    // And an upstream this machine does not listen on is nobody's business here.
    let other = server("forwarders = [\"192.168.1.1\", \"127.0.0.1:53\"]\n");
    assert!(no_forward_points_here(root(), &other, &node).is_ok());

    // An encrypted entry is held to the rule at each of its addresses, on its own port.
    let encrypted = server(
        "forwarders = [\"https://dns.example.net:53/dns-query (192.168.1.9, 192.168.1.5)\"]\n",
    );
    assert!(encrypted.forwarders().len() == 1);
    let error = no_forward_points_here(root(), &encrypted, &node)
        .expect_err("the second address of the entry is this server");
    assert!(error.to_string().contains("192.168.1.5:53"), "{error}");
}

/// An encrypted forwarder that names the listener of its own transport on this node is the
/// same loop, so it is refused: an `h3://` entry at an `http3_listen` among them. Break: match
/// `h3` against `https_listen`. One that names the listener of another transport gets no
/// answer there rather than a loop, so it stays. A plain forwarder on the port of an encrypted
/// listener stays for the same reason.
#[test]
fn an_encrypted_forwarder_pointing_at_its_own_listener_is_refused() {
    let node = node_from(
        "listen = [\"127.0.0.1:5300\"]\ntls_listen = [\"192.168.1.5:853\"]\n\
         https_listen = [\"192.168.1.5:443\"]\nquic_listen = [\"192.168.1.5:8853\"]\n\
         http3_listen = [\"192.168.1.5:8443\"]\n\
         tls_certificate_file = \"/c.pem\"\ntls_private_key_file = \"/k.pem\"\n",
    );
    for entry in [
        "tls://dns.example.net (192.168.1.5)",
        "https://dns.example.net/dns-query (192.168.1.5)",
        "quic://dns.example.net:8853 (192.168.1.5)",
        "h3://dns.example.net:8443/dns-query (192.168.1.5)",
        "tls://dns.example.net:5300 (127.0.0.1)",
        "h3://dns.example.net:5300/dns-query (127.0.0.1)",
    ] {
        let server = server(&format!("forwarders = [{entry:?}]\n"));
        let error = no_forward_points_here(root(), &server, &node).expect_err(entry);
        assert_eq!(error.setting.as_deref(), Some("forwarders[0]"), "{entry}");
    }
    // Another transport's listener: TLS at the QUIC port, QUIC at the TLS port, HTTPS over
    // TCP at the UDP port of HTTP/3, HTTP/3 over UDP at the TCP port of HTTPS, and HTTP/3 at
    // the port of DoQ, whose ALPN is `doq`.
    for entry in [
        "tls://dns.example.net:8853 (192.168.1.5)",
        "quic://dns.example.net:853 (192.168.1.5)",
        "https://dns.example.net:8443/dns-query (192.168.1.5)",
        "h3://dns.example.net/dns-query (192.168.1.5)",
        "h3://dns.example.net:8853/dns-query (192.168.1.5)",
    ] {
        let server = server(&format!("forwarders = [{entry:?}]\n"));
        assert!(
            no_forward_points_here(root(), &server, &node).is_ok(),
            "{entry}"
        );
    }
    let plain = server("forwarders = [\"192.168.1.5:853\"]\n");
    assert!(no_forward_points_here(root(), &plain, &node).is_ok());

    // The `to` of a `[[forward]]` meets the same listeners, for each of its destinations.
    let forward = |to: &str| {
        server(&format!(
            "[[forward]]\nsuffix = \"corp.example\"\nto = [\"tls://dns.example.net (192.168.1.9)\", {to:?}]\n"
        ))
    };
    let error = no_forward_points_here(
        root(),
        &forward("tls://dns.example.net (192.168.1.5)"),
        &node,
    )
    .expect_err("the second destination is this server's TLS listener");
    assert_eq!(error.setting.as_deref(), Some("forward[0].to"));
    assert!(error.to_string().contains("192.168.1.5:853"), "{error}");
    let error = no_forward_points_here(
        root(),
        &forward("h3://dns.example.net:8443/dns-query (192.168.1.5)"),
        &node,
    )
    .expect_err("the second destination is this server's HTTP/3 listener");
    assert_eq!(error.setting.as_deref(), Some("forward[0].to"));
    assert!(error.to_string().contains("192.168.1.5:8443"), "{error}");
    assert!(
        no_forward_points_here(
            root(),
            &forward("quic://dns.example.net:853 (192.168.1.5)"),
            &node
        )
        .is_ok(),
        "QUIC at the TLS port gets no answer there"
    );
    let plain_forward =
        server("[[forward]]\nsuffix = \"corp.example\"\nto = [\"192.168.1.5:853\"]\n");
    assert!(no_forward_points_here(root(), &plain_forward, &node).is_ok());
}

/// An IPv4 range written as an IPv6 one matches no client, because a rule of one family
/// holds no address of the other. So every list of client rules refuses the spelling rather
/// than reading like a rule and matching nothing. Review found `bypass` taking it, and later
/// every list taking `::/96` and the ranges inside it, whose address `::` means itself.
#[test]
fn a_client_rule_is_not_an_ipv4_range_written_as_an_ipv6_one() {
    // Whether the refusal is the one of `::/96` and the ranges inside it, whose address `::`
    // means itself, rather than the one of an address that embeds an IPv4 address.
    let at_unspecified = |entry: &str| entry.starts_with("::0.") || entry == "::/120";
    let range = "::/96 or a range inside it";
    // Both spellings: the mapped form, and the deprecated compatible one that review found
    // walking past the first version of the rule.
    for entry in [
        "::ffff:192.168.1.0/120",
        "::192.168.1.0/120",
        "::0.0.0.0/96",
        "::/120",
    ] {
        let text = format!("listen = [\"127.0.0.1:5300\"]\nallow_recursion = [\"{entry}\"]\n");
        let raw: crate::raw::Node = toml::from_str(&text).expect("valid TOML");
        let error = crate::node::Node::validate(raw, Path::new(crate::node::FILE))
            .expect_err("that matches no client");
        assert_eq!(error.setting.as_deref(), Some("allow_recursion[0]"));
        assert!(error.to_string().contains(entry), "{error}");
        assert_eq!(
            error.problem.contains(range),
            at_unspecified(entry),
            "{error}"
        );
    }

    // And the entries inside that space which mean themselves: `::`, `::1` and the range of
    // the two. `::1` is in the default list of this very setting.
    let text = "listen = [\"127.0.0.1:5300\"]\nallow_recursion = [\"::\", \"::1\", \"::/127\", \"::/0\"]\n";
    let raw: crate::raw::Node = toml::from_str(text).expect("valid TOML");
    crate::node::Node::validate(raw, Path::new(crate::node::FILE))
        .expect("loopback and the whole of IPv6 are not IPv4 written as IPv6");

    for entry in ["::ffff:192.168.1.10", "::0.0.0.0/96"] {
        let raw: crate::raw::Blocking =
            toml::from_str(&format!("bypass = [\"{entry}\"]\n")).expect("valid TOML");
        let error = crate::blocking::Blocking::validate(raw, Path::new(crate::blocking::FILE))
            .expect_err("that matches no client");
        assert_eq!(error.setting.as_deref(), Some("bypass"), "{entry}");
        assert_eq!(
            error.problem.contains(range),
            at_unspecified(entry),
            "{error}"
        );
    }
    // A prefix of zero stays legal here, because it is the durable way to stop blocking for
    // everybody. Review found the first version of this change refusing it.
    let raw: crate::raw::Blocking =
        toml::from_str("bypass = [\"0.0.0.0/0\", \"::/0\"]\n").expect("valid TOML");
    crate::blocking::Blocking::validate(raw, Path::new(crate::blocking::FILE))
        .expect("the durable way to stop blocking for everybody");

    for (setting, line) in [
        ("addresses", "addresses = [\"::ffff:192.168.1.10\"]"),
        ("arrived_on", "arrived_on = [\"::ffff:192.168.1.5\"]"),
        ("subnets", "subnets = [\"::ffff:192.168.1.0/120\"]"),
        ("subnets", "subnets = [\"::/120\"]"),
    ] {
        let text = format!("[[client]]\nname = \"mapped\"\n{line}\n");
        let raw: crate::raw::Clients = toml::from_str(&text).expect("valid TOML");
        let error = crate::clients::validate(raw, Path::new(crate::clients::FILE))
            .expect_err("that matches no client");
        let setting = format!("client[0].{setting}");
        assert_eq!(error.setting.as_deref(), Some(setting.as_str()), "{line}");
        assert_eq!(
            error.problem.contains(range),
            line.contains("::/120"),
            "{error}"
        );
    }
    let raw: crate::raw::Clients =
        toml::from_str("[[client]]\nname = \"loopback\"\nsubnets = [\"::/127\"]\n")
            .expect("valid TOML");
    crate::clients::validate(raw, Path::new(crate::clients::FILE))
        .expect("::/127 holds :: and ::1, which mean themselves");
}

/// A destination is one address with a port, so neither list takes a wildcard or port zero.
/// `0.0.0.0` as a destination means this machine, which is the loop above by another spelling,
/// and port zero is nowhere at all. Found by review.
#[test]
fn a_destination_is_not_a_wildcard_and_not_port_zero() {
    for text in ["0.0.0.0", "[::]:53", "[::ffff:0.0.0.0]:53", "192.168.1.1:0"] {
        let raw: crate::raw::Server =
            toml::from_str(&format!("forwarders = [\"1.1.1.1\", \"{text}\"]\n"))
                .expect("valid TOML");
        let error = Server::validate(raw, Path::new(crate::server::FILE))
            .expect_err("that is not somewhere to send a query");
        // The entry, not the list. Review found the first version naming the list,
        // which leaves an operator with eight addresses counting them.
        assert_eq!(error.setting.as_deref(), Some("forwarders[1]"));

        let raw: crate::raw::Server = toml::from_str(&format!(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"1.1.1.1\", \"{text}\"]\n"
        ))
        .expect("valid TOML");
        let error = Server::validate(raw, Path::new(crate::server::FILE))
            .expect_err("that is not somewhere to send a query");
        assert_eq!(error.setting.as_deref(), Some("forward[0].to[1]"));
    }
}

/// A scope id is part of a link-local address and of nothing else. `fe80::1%7` and `fe80::1%8`
/// are one address on two links, so they are two machines (RFC 4007 section 6). Review found
/// the comparison dropping the scope everywhere, which refuses a forwarder on another link.
#[test]
fn a_link_local_forwarder_on_another_link_is_not_this_node() {
    let node = node_from("listen = [\"[fe80::1%7]:53\"]\n");

    let same = server("forwarders = [\"[fe80::1%7]:53\"]\n");
    assert!(
        no_forward_points_here(root(), &same, &node).is_err(),
        "the same address on the same link is this node"
    );

    let elsewhere = server("forwarders = [\"[fe80::1%8]:53\"]\n");
    assert!(
        no_forward_points_here(root(), &elsewhere, &node).is_ok(),
        "one address on two links is two machines"
    );

    // And a scope on an address that is not link-local still names nothing, which is the
    // earlier finding this must not undo.
    let loopback = node_from("listen = [\"[::1]:5300\"]\n");
    let scoped = server("forwarders = [\"[::1%7]:5300\"]\n");
    assert!(
        no_forward_points_here(root(), &scoped, &loopback).is_err(),
        "a scope on the loopback address is another spelling of one socket"
    );
}

/// The refusal names the entry the mistake is in, where one of several destinations is ours.
#[test]
fn the_self_loop_refusal_names_the_entry_and_the_address() {
    let node = node_from("listen = [\"127.0.0.1:5300\"]\n");
    let server = server(
        "[[forward]]\nsuffix = \"home.lan\"\nto = [\"192.168.1.1\"]\n\
         [[forward]]\nsuffix = \"iot.example\"\nto = [\"192.168.1.2\", \"127.0.0.1:5300\"]\n",
    );
    let error = no_forward_points_here(root(), &server, &node)
        .expect_err("the second entry names this server");
    assert_eq!(error.setting.as_deref(), Some("forward[1].to"));
    assert!(error.to_string().contains("127.0.0.1:5300"));
}

/// A forward for a name a zone of this server's own already answers is refused.
///
/// Both shapes, because the two messages differ: the zone's own name is two answers for one
/// name, and a name inside the zone that no cut hands away is a second answer for it.
#[test]
fn a_forward_that_lands_in_a_zone_is_refused() {
    let zones = with_zone("home.arpa");
    for (suffix, says) in [
        ("home.arpa", "cannot both answer one name"),
        ("iot.home.arpa", "The zone answers that name itself"),
        ("a.b.home.arpa", "The zone answers that name itself"),
    ] {
        let server = server(&format!(
            "[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n"
        ));
        let error = check(
            root(),
            &blocking(""),
            &Checked::default(),
            Some(&open_node()),
            &server,
            &zones,
            &zone::Stubs::default(),
        )
        .expect_err("the zone already answers it");
        assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
        assert_eq!(error.file, root().join(crate::server::FILE));
        let said = error.to_string();
        assert!(said.contains("home-arpa"), "{said} names the zone");
        assert!(said.contains(says), "{said} does not say {says:?}");
    }
}

/// A forward beside a zone that cannot answer it is accepted.
///
/// Three shapes. A suffix a zone of this build's own holds, which is the main use of a forward.
/// A suffix with a zone of the operator's inside it, where the zone wins for its own names. And
/// a suffix nothing else covers.
#[test]
fn a_forward_beside_a_zone_that_does_not_hold_it_is_accepted() {
    let zones = with_zone("iot.home.arpa");
    for suffix in ["1.168.192.in-addr.arpa", "test", "home.arpa", "home.lan"] {
        let server = server(&format!(
            "[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n"
        ));
        assert!(
            check(
                root(),
                &blocking(""),
                &Checked::default(),
                Some(&open_node()),
                &server,
                &zones,
                &zone::Stubs::default()
            )
            .is_ok(),
            "{suffix} is nothing the zone answers"
        );
    }
}

/// A zone of the operator's own with two cuts: `corp`, whose server is inside it, and `lab.sub`,
/// whose server is elsewhere. `sub` is a name above a cut, and `www` is data.
fn with_cuts() -> Zones {
    let name = dns_proto::Name::from_text("example.com").expect("a name this test wrote");
    let id = zone::ZoneId::new("example-com").expect("an id this test wrote");
    let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                ns IN A 192.0.2.1\nwww IN A 192.0.2.2\n\
                corp IN NS dc1.corp\ndc1.corp IN A 192.168.1.10\n\
                lab.sub IN NS ns.other.test.\n";
    let one = zone::Zone::read(id, name, text).expect("the zone this test wrote");
    Zones::new(vec![one], zone::Served::Locally).expect("one zone and the built-in ones")
}

/// A forward at or below a cut is accepted, and one at a name the zone holds is still refused.
///
/// The cut hands its names away, so the forward is the only answer a client with recursion
/// gets there. `sub` is not below a cut, though a cut sits below it, so the zone answers it.
#[test]
fn a_forward_at_or_below_a_cut_is_accepted() {
    let zones = with_cuts();
    for suffix in [
        "corp.example.com",
        "dc1.corp.example.com",
        "lab.sub.example.com",
        "a.b.lab.sub.example.com",
    ] {
        let server = server(&format!(
            "[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n"
        ));
        let checked = check(
            root(),
            &blocking(""),
            &Checked::default(),
            Some(&open_node()),
            &server,
            &zones,
            &zone::Stubs::default(),
        );
        assert!(checked.is_ok(), "{suffix} is below a cut: {checked:?}");
    }
    for suffix in [
        "example.com",
        "www.example.com",
        "sub.example.com",
        "x.sub.example.com",
    ] {
        let server = server(&format!(
            "[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n"
        ));
        let error = check(
            root(),
            &blocking(""),
            &Checked::default(),
            Some(&open_node()),
            &server,
            &zones,
            &zone::Stubs::default(),
        )
        .expect_err("the zone answers it");
        assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
        assert!(error.to_string().contains("example-com"), "{error}");
    }
}

/// A negative trust anchor below a cut is still refused, beside a forward that validates.
///
/// The zones of this server are unsigned, so a chain question at or below the apex of the zone
/// reads as Insecure. The forward at the cut then checks no signature there, and the entry
/// never acts.
#[test]
fn a_negative_anchor_below_a_cut_is_refused() {
    let server = server(
        "[[forward]]\nsuffix = \"corp.example.com\"\nto = [\"192.168.1.1\"]\n\
         [[negative_trust_anchor]]\nsuffix = \"corp.example.com\"\n\
         until = 2026-10-01T18:00:00Z\n",
    );
    let error = check(
        root(),
        &blocking(""),
        &Checked::default(),
        Some(&open_node()),
        &server,
        &with_cuts(),
        &zone::Stubs::default(),
    )
    .expect_err("nothing below the cut checks a signature");
    assert_eq!(
        error.setting.as_deref(),
        Some("negative_trust_anchor[0].suffix")
    );
}

/// A negative trust anchor at or inside a zone of the operator's own is refused, and one beside
/// it or under a zone of this build's own is not.
///
/// The zone answers before any validation, so an entry there never acts. The second entry
/// carries the mistake, so the message has to name its place in the file.
#[test]
fn a_negative_anchor_inside_a_zone_is_refused() {
    let zones = with_zone("corp.example");
    let entry = |suffix: &str| {
        format!(
            "[[negative_trust_anchor]]\nsuffix = \"broken.example\"\n\
             until = 2026-10-01T18:00:00Z\n\
             [[negative_trust_anchor]]\nsuffix = \"{suffix}\"\n\
             until = 2026-10-01T18:00:00Z\n"
        )
    };
    for (suffix, says) in [
        ("corp.example", "is the name of the zone corp-example"),
        ("a.b.corp.example", "is inside the zone corp-example"),
    ] {
        let error = check(
            root(),
            &blocking(""),
            &Checked::default(),
            Some(&open_node()),
            &server(&entry(suffix)),
            &zones,
            &zone::Stubs::default(),
        )
        .expect_err("the zone answers it without validation");
        assert_eq!(
            error.setting.as_deref(),
            Some("negative_trust_anchor[1].suffix")
        );
        assert_eq!(error.file, root().join(crate::server::FILE));
        let said = error.to_string();
        assert!(said.contains(says), "{said} does not say {says:?}");
        assert!(said.contains("never acts"), "{said}");
    }

    // Above the zone and beside it, where a name resolves and validates.
    for suffix in ["example", "other.example"] {
        assert!(
            check(
                root(),
                &blocking(""),
                &Checked::default(),
                Some(&open_node()),
                &server(&entry(suffix)),
                &zones,
                &zone::Stubs::default()
            )
            .is_ok(),
            "{suffix} is nothing the zone answers"
        );
    }
}

/// An entry that a forward or a built-in zone answers is held to the order of the query path.
///
/// A forward comes before a built-in zone. So a forward that validates lets an entry under
/// `home.arpa` act, and one that sets `dnssec = "insecure"` makes an entry under it useless.
#[test]
fn a_negative_anchor_follows_the_order_a_query_is_answered_in() {
    let zones = with_zone("corp.example");
    let text = |forward: &str, suffix: &str| {
        format!(
            "{forward}[[negative_trust_anchor]]\nsuffix = \"{suffix}\"\n\
             until = 2026-10-01T18:00:00Z\n"
        )
    };
    let validates = "[[forward]]\nsuffix = \"home.arpa\"\nto = [\"192.168.1.1\"]\n";
    let insecure = "[[forward]]\nsuffix = \"lan.example\"\nto = [\"192.168.1.1\"]\n\
                    dnssec = \"insecure\"\n";
    let outcome = |forward: &str, suffix: &str| {
        check(
            root(),
            &blocking(""),
            &Checked::default(),
            Some(&open_node()),
            &server(&text(forward, suffix)),
            &zones,
            &zone::Stubs::default(),
        )
    };

    for (forward, suffix, says) in [
        (
            "",
            "home.arpa",
            "is inside home.arpa., a name answered here",
        ),
        ("", "x.test", "is inside test., a name answered here"),
        (
            insecure,
            "lan.example",
            "goes to forward[0], whose suffix is lan.example.",
        ),
        (
            insecure,
            "a.lan.example",
            "goes to forward[0], whose suffix is lan.example.",
        ),
    ] {
        let error = outcome(forward, suffix).expect_err("nothing validates that answer");
        assert_eq!(
            error.setting.as_deref(),
            Some("negative_trust_anchor[0].suffix")
        );
        let said = error.to_string();
        assert!(said.contains(says), "{said} does not say {says:?}");
        assert!(said.contains("never acts"), "{said}");
    }

    for (forward, suffix) in [
        (validates, "home.arpa"),
        (validates, "printer.home.arpa"),
        (insecure, "example"),
    ] {
        assert!(
            outcome(forward, suffix).is_ok(),
            "{suffix} resolves through a path that validates"
        );
    }
}

/// A served zone deeper than the operator's own does not hide the refusal.
///
/// The zone is `in-addr.arpa`, two labels. The served zone `10.in-addr.arpa` is three, so a
/// check that asked the whole set would answer with the served one and let the forward through.
/// The forward then sits inside a zone that holds every name under it. Review asked for exactly
/// this case, and it is the one that fails if `covering_in` becomes `covering`.
#[test]
fn a_served_zone_below_an_operator_zone_does_not_hide_the_refusal() {
    let server = server("[[forward]]\nsuffix = \"1.10.in-addr.arpa\"\nto = [\"192.168.1.1\"]\n");
    let error = check(
        root(),
        &blocking(""),
        &Checked::default(),
        Some(&open_node()),
        &server,
        &with_zone("in-addr.arpa"),
        &zone::Stubs::default(),
    )
    .expect_err("the operator's reverse zone holds every name under it");
    assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
    assert!(error.to_string().contains("in-addr-arpa"), "{error}");
}

/// The refusal names the entry the mistake is in, rather than the first entry.
///
/// The second entry has the deeper suffix, which is what a set sorted by suffix length would
/// move to the front. Review found that: the index in the message is the place in the file, and
/// a sort takes that away.
#[test]
fn the_refusal_names_the_forward_the_mistake_is_in() {
    let server = server(
        "[[forward]]\nsuffix = \"home.lan\"\nto = [\"192.168.1.1\"]\n\
         [[forward]]\nsuffix = \"home.arpa\"\nto = [\"192.168.1.1\"]\n",
    );
    let error = check(
        root(),
        &blocking(""),
        &Checked::default(),
        Some(&open_node()),
        &server,
        &with_zone("home.arpa"),
        &zone::Stubs::default(),
    )
    .expect_err("the second entry is the zone's own name");
    assert_eq!(error.setting.as_deref(), Some("forward[1].suffix"));
}

/// The zone that names the mistake is the closest one, where two of the operator's overlap.
///
/// A message that named the outer zone would send somebody to the wrong file. Review of the
/// first draft found `Zones::covering` here, which reads this build's own zones as well and
/// would let a forward inside an operator's zone through.
#[test]
fn the_refusal_names_the_closest_zone() {
    let outer = dns_proto::Name::from_text("home.arpa").expect("a name");
    let inner = dns_proto::Name::from_text("iot.home.arpa").expect("a name");
    let text = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n";
    let zones = Zones::new(
        vec![
            zone::Zone::read(zone::ZoneId::new("outer").expect("an id"), outer, text)
                .expect("the outer zone"),
            zone::Zone::read(zone::ZoneId::new("inner").expect("an id"), inner, text)
                .expect("the inner zone"),
        ],
        zone::Served::Locally,
    )
    .expect("two zones of the operator's own");
    let server = server("[[forward]]\nsuffix = \"a.iot.home.arpa\"\nto = [\"192.168.1.1\"]\n");
    let error = check(
        root(),
        &blocking(""),
        &Checked::default(),
        Some(&open_node()),
        &server,
        &zones,
        &zone::Stubs::default(),
    )
    .expect_err("both zones cover it");
    let said = error.to_string();
    assert!(said.contains("inner"), "{said}");
    assert!(!said.contains("outer"), "{said}");
}

/// A zone set with one zone of an operator's own at `home.arpa` that holds `lines`, and the
/// built-in zones beside it.
fn home_with(lines: &str) -> Zones {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.168.1.2\n\
         lab IN NS ns.example.org.\n{lines}"
    );
    let one = zone::Zone::read(
        zone::ZoneId::new("home-arpa").expect("an id"),
        dns_proto::Name::from_text("home.arpa").expect("a name"),
        &text,
    )
    .expect("the zone this test wrote");
    Zones::new(vec![one], zone::Served::Locally).expect("one zone and the built-in ones")
}

/// A zone of an operator at `apex`, with `lines` after its SOA and NS records, and `list` as
/// its own `query_from` where it names one.
fn listed_zone(apex: &str, lines: &str, list: Option<&[&str]>) -> zone::Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n{lines}"
    );
    let query_from = list.map(|list| {
        list.iter()
            .map(|net| dns_proto::IpNet::parse(net).expect("a network this test wrote"))
            .collect()
    });
    zone::Zone::read(
        zone::ZoneId::new(&apex.replace('.', "-")).expect("an id this test wrote"),
        dns_proto::Name::from_text(apex).expect("a name this test wrote"),
        &text,
    )
    .expect("the zone this test wrote")
    .with_overrides(zone::Overrides::new(None, None, query_from))
}

/// An ANAME whose target, or a zone that the chain from it reads, is narrower than the owner's
/// zone is refused: a narrow target under an open owner, a narrow zone behind an open one on
/// the chain, and a target narrower than a narrowed owner. A target that covers the owner
/// passes: the same list, a wider one, and the table for both.
#[test]
fn an_aname_into_a_narrower_zone_is_refused() {
    let home: &[&str] = &["192.168.1.0/24"];
    let house: &[&str] = &["192.168.0.0/16"];
    let set = |owner: Option<&[&str]>, lab: Option<&[&str]>, private: Option<&[&str]>| {
        Zones::new(
            vec![
                listed_zone("home.arpa", "@ IN ANAME web.lab.example.\n", owner),
                listed_zone("lab.example", "web IN CNAME nas.private.example.\n", lab),
                listed_zone("private.example", "nas IN A 192.168.1.20\n", private),
            ],
            zone::Served::Upstream,
        )
        .expect("the zones this test wrote")
    };
    for (owner, lab, private, refused) in [
        (None, Some(home), None, Some("lab-example")),
        (None, None, Some(home), Some("private-example")),
        (Some(house), Some(home), Some(home), Some("lab-example")),
        (Some(home), Some(home), Some(house), None),
        (Some(home), None, None, None),
        (None, None, None, None),
    ] {
        let checked = zones_with("", &set(owner, lab, private));
        match refused {
            None => assert!(
                checked.is_ok(),
                "{owner:?} {lab:?} {private:?}: {checked:?}"
            ),
            Some(narrower) => {
                let error = checked.expect_err("a narrower zone on the chain");
                assert_eq!(
                    error.file,
                    root().join("zones").join("home-arpa").join("records.zone")
                );
                let said = error.to_string();
                assert!(
                    said.contains(&format!("reaches the zone {narrower}"))
                        && said.contains("query_from"),
                    "{said}"
                );
            }
        }
    }
    // A DNAME on the chain counts as a CNAME does: the zone it maps into is read too.
    let dname = Zones::new(
        vec![
            listed_zone("home.arpa", "@ IN ANAME nas.sub.lab.example.\n", None),
            listed_zone("lab.example", "sub IN DNAME private.example.\n", None),
            listed_zone("private.example", "nas IN A 192.168.1.20\n", Some(home)),
        ],
        zone::Served::Upstream,
    )
    .expect("the zones this test wrote");
    let said = zones_with("", &dname)
        .expect_err("a narrower zone behind a DNAME")
        .to_string();
    assert!(said.contains("reaches the zone private-example"), "{said}");
    // The table narrowed for every zone is one list, which covers itself.
    let narrowed = zones_with(
        "[zones]\nquery_from = [\"192.168.1.0/24\"]\n",
        &set(None, None, None),
    );
    assert!(narrowed.is_ok(), "{narrowed:?}");
}

/// An ANAME whose target goes to a `[[forward]]` or a stub is refused where the owner's zone
/// answers clients that `allow_recursion` does not hold, or that `encrypted_allow_recursion`
/// does not hold while a listener reads it. The name where the chain leaves the
/// zones decides: a target of no zone, a local alias that leads out, and a target at or below a
/// cut, which takes the route past the cut. An owner zone inside the lists passes, and so does a
/// target of the ordinary route.
#[test]
fn an_aname_behind_a_private_route_is_refused_for_a_wider_owner() {
    let home: &[&str] = &["192.168.1.0/24"];
    let owner = |lines: &str, list: Option<&[&str]>| {
        Zones::new(
            vec![listed_zone(
                "home.arpa",
                &format!("lab IN NS ns.example.org.\n{lines}"),
                list,
            )],
            zone::Served::Upstream,
        )
        .expect("the zones this test wrote")
    };
    let forward = |suffix: &str| {
        server(&format!(
            "resolution = \"recurse\"\n[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n"
        ))
    };
    let refused = |node: &Node, server: &Server, zones: &Zones, stubs: &zone::Stubs| {
        check_zones(root(), Some(node), server, zones, stubs)
            .err()
            .map(|error| error.to_string())
    };
    let plain = node("");
    let none = zone::Stubs::default();
    for (lines, suffix) in [
        ("@ IN ANAME lb.example.net.\n", "example.net"),
        (
            "@ IN ANAME web\nweb IN CNAME lb.example.net.\n",
            "example.net",
        ),
        ("@ IN ANAME www.lab\n", "lab.home.arpa"),
        ("@ IN ANAME www.x.lab\n", "x.lab.home.arpa"),
    ] {
        let said = refused(&plain, &forward(suffix), &owner(lines, None), &none)
            .unwrap_or_else(|| panic!("{lines}: an open owner"));
        assert!(
            said.contains(&format!("goes to the [[forward]] for {suffix}."))
                && said.contains("allow_recursion does not cover the query_from of zone home-arpa"),
            "{lines}: {said}"
        );
        assert_eq!(
            refused(&plain, &forward(suffix), &owner(lines, Some(home)), &none),
            None,
            "{lines}: an owner inside allow_recursion"
        );
    }
    // The ordinary route answers everybody.
    let ordinary = server("resolution = \"recurse\"\n");
    let lines = "@ IN ANAME lb.example.net.\n";
    assert_eq!(refused(&plain, &ordinary, &owner(lines, None), &none), None);

    // A stub that covers the name where the chain leaves.
    let apex = dns_proto::Name::from_text("example.net").expect("a name");
    let servers = zone::StubServers::read(
        &apex,
        "example.net. 300 IN NS dc1.example.net.\ndc1.example.net. 300 IN A 192.168.1.53\n",
    )
    .expect("a stub this test wrote");
    let stub = zone::StubZone::new(
        zone::ZoneId::new("example-net").expect("an id"),
        apex,
        true,
        zone::StubSource::Static(servers),
    )
    .expect("a stub zone");
    let stubs = zone::Stubs::without_zones(vec![stub]).expect("a set of stubs");
    let said = refused(&plain, &ordinary, &owner(lines, None), &stubs).expect("a stub");
    assert!(said.contains("goes to the stub zone example-net"), "{said}");
    assert_eq!(
        refused(&plain, &ordinary, &owner(lines, Some(home)), &stubs),
        None
    );

    // The encrypted list counts where a listener reads it, and not otherwise.
    let open = "allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\nencrypted_allow_recursion = [\"10.0.0.0/8\"]\n";
    let listening = node(&format!("{open}http_socket = true\n"));
    let said = refused(
        &listening,
        &forward("example.net"),
        &owner(lines, None),
        &none,
    )
    .expect("a listener of the encrypted list");
    assert!(
        said.contains("encrypted_allow_recursion does not cover"),
        "{said}"
    );
    assert_eq!(
        refused(
            &node(open),
            &forward("example.net"),
            &owner(lines, None),
            &none
        ),
        None,
        "no listener of the encrypted list"
    );
    // An open encrypted list does not stand in for the plain one.
    let phones =
        node("encrypted_allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\nhttp_socket = true\n");
    let said = refused(&phones, &forward("example.net"), &owner(lines, None), &none)
        .expect("the default allow_recursion");
    assert!(
        said.contains(", and allow_recursion does not cover"),
        "{said}"
    );

    // A list holds the owner's list where its networks together hold it.
    let halves = node("allow_recursion = [\"192.168.1.0/25\", \"192.168.1.128/25\"]\n");
    assert_eq!(
        refused(
            &halves,
            &forward("example.net"),
            &owner(lines, Some(home)),
            &none
        ),
        None,
        "two halves hold the network"
    );
    let half = node("allow_recursion = [\"192.168.1.0/25\"]\n");
    assert!(
        refused(
            &half,
            &forward("example.net"),
            &owner(lines, Some(home)),
            &none
        )
        .is_some()
    );
    // Two adjacent IPv6 halves hold their network, and an owner of an IPv4 and an IPv6
    // network is refused where the list holds the IPv4 one alone. Review asked for both.
    let six: &[&str] = &["fd00::/8"];
    let six_halves = node("allow_recursion = [\"fd00::/9\", \"fd80::/9\"]\n");
    assert_eq!(
        refused(
            &six_halves,
            &forward("example.net"),
            &owner(lines, Some(six)),
            &none
        ),
        None,
        "two IPv6 halves hold the network"
    );
    let dual: &[&str] = &["192.168.1.0/24", "fd00::/8"];
    let four = node("allow_recursion = [\"192.168.1.0/24\"]\n");
    assert!(
        refused(
            &four,
            &forward("example.net"),
            &owner(lines, Some(dual)),
            &none
        )
        .is_some(),
        "an IPv6 network of the owner outside the list"
    );

    // The refusal names the narrower list and a target of the ordinary route first, and warns
    // of an open resolver.
    let said = refused(&plain, &forward("example.net"), &owner(lines, None), &none)
        .expect("an open owner");
    assert!(
        said.contains(
            "Narrow query_from of zone home-arpa to the clients that allow_recursion holds"
        ) && said.contains("a name that the ordinary route answers")
            && said.contains("open resolver"),
        "{said}"
    );
}

/// The check of a private route reads each recursion list with its deny entries applied.
/// A denied subnet inside the `query_from` of the owner is a hole, so the
/// route is refused. An allow inside that deny gives part of it back: the route stays refused
/// where a hole is left in the owner's networks, and passes where the allow fills the owner's
/// networks whole. The encrypted list reads its deny entries too. A list with no `!` decides as
/// before.
#[test]
fn a_denied_subnet_inside_the_owner_is_a_hole() {
    let lines = "@ IN ANAME lb.example.net.\n";
    let owner = |list: &[&str]| {
        Zones::new(
            vec![listed_zone("home.arpa", lines, Some(list))],
            zone::Served::Upstream,
        )
        .expect("the zones this test wrote")
    };
    let forward = server(
        "resolution = \"recurse\"\n[[forward]]\nsuffix = \"example.net\"\n\
         to = [\"192.168.1.1\"]\n",
    );
    let none = zone::Stubs::default();
    let refused = |node_text: &str, list: &[&str]| {
        check_zones(
            root(),
            Some(&node(node_text)),
            &forward,
            &owner(list),
            &none,
        )
        .err()
        .map(|error| error.to_string())
    };
    let wide: &[&str] = &["10.1.0.0/16"];
    let narrow: &[&str] = &["10.1.2.0/25"];
    let plain = |entries: &str| format!("allow_recursion = [{entries}]\n");
    assert_eq!(
        refused(&plain("\"10.0.0.0/8\""), wide),
        None,
        "no deny entry"
    );
    let holed = plain("\"10.0.0.0/8\", \"!10.1.2.0/24\"");
    let said = refused(&holed, wide).expect("a denied subnet inside the owner");
    assert!(
        said.contains("allow_recursion does not cover the query_from of zone home-arpa"),
        "{said}"
    );
    let refilled = plain("\"10.0.0.0/8\", \"!10.1.2.0/24\", \"10.1.2.0/25\"");
    assert!(refused(&refilled, wide).is_some(), "a hole is left");
    assert_eq!(
        refused(&refilled, narrow),
        None,
        "the allow fills the owner"
    );
    assert!(
        refused(&holed, narrow).is_some(),
        "the owner lies in the deny"
    );

    let encrypted = "allow_recursion = [\"10.0.0.0/8\"]\n\
         encrypted_allow_recursion = [\"10.0.0.0/8\", \"!10.1.2.0/24\"]\n";
    let listening = format!("{encrypted}http_socket = true\n");
    let said = refused(&listening, wide).expect("a deny of the encrypted list");
    assert!(
        said.contains("encrypted_allow_recursion does not cover"),
        "{said}"
    );
    assert_eq!(
        refused(encrypted, wide),
        None,
        "no listener of the encrypted list"
    );
}

/// A forward or a stub at a zone that this build serves, such as `home.arpa`, takes the names
/// of that zone, as the query path routes them, so the chain of an ANAME target leaves there:
/// directly, through a local CNAME, and through a local DNAME. An open owner is refused, and
/// the refusal names the route. Review found the built-in zone read ahead of the route.
#[test]
fn a_route_over_a_built_in_zone_is_held_to_its_list() {
    let owner = |lines: &str| {
        let text = format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n{lines}"
        );
        let zone = zone::Zone::read(
            zone::ZoneId::new("example-com").expect("an id"),
            dns_proto::Name::from_text("example.com").expect("a name"),
            &text,
        )
        .expect("the zone this test wrote");
        Zones::new(vec![zone], zone::Served::Locally).expect("one zone and the built-in ones")
    };
    let forward = server("[[forward]]\nsuffix = \"home.arpa\"\nto = [\"192.168.1.1\"]\n");
    let apex = dns_proto::Name::from_text("home.arpa").expect("a name");
    let servers = zone::StubServers::read(
        &apex,
        "home.arpa. 300 IN NS router.home.arpa.\nrouter.home.arpa. 300 IN A 192.168.1.1\n",
    )
    .expect("a stub this test wrote");
    let stub = zone::StubZone::new(
        zone::ZoneId::new("home-arpa").expect("an id"),
        apex,
        true,
        zone::StubSource::Static(servers),
    )
    .expect("a stub zone");
    let stubs = zone::Stubs::without_zones(vec![stub]).expect("a set of stubs");
    let recurse = server("resolution = \"recurse\"\n");
    for lines in [
        "@ IN ANAME nas.home.arpa.\n",
        "@ IN ANAME web\nweb IN CNAME nas.home.arpa.\n",
        "@ IN ANAME nas.lan\nlan IN DNAME home.arpa.\n",
    ] {
        for (server, stubs, route) in [
            (
                &forward,
                &zone::Stubs::default(),
                "the [[forward]] for home.arpa.",
            ),
            (&recurse, &stubs, "the stub zone home-arpa"),
        ] {
            let said = check_zones(root(), Some(&node("")), server, &owner(lines), stubs)
                .expect_err(lines)
                .to_string();
            assert!(
                said.contains(&format!("goes to {route}")),
                "{lines}: {said}"
            );
        }
        // With no route over it, the built-in zone answers, and nothing is refused.
        assert!(
            check_zones(
                root(),
                Some(&node("")),
                &recurse,
                &owner(lines),
                &zone::Stubs::default()
            )
            .is_ok(),
            "{lines}"
        );
    }
    // Two names that `Policy::route` gives a zone ahead of a route over them: a name of
    // `resolver.arpa` under a forward for `arpa`, and a name of a zone of the operator under a
    // forward for a wider suffix. Neither is refused. Review found that a check of the route
    // ahead of the zones refused both, and that no test said so.
    for (forward, lines) in [
        ("arpa", "@ IN ANAME _dns.resolver.arpa.\n"),
        ("com", "@ IN ANAME www\nwww IN A 192.0.2.5\n"),
    ] {
        let server = server(&format!(
            "resolution = \"recurse\"\n[[forward]]\nsuffix = \"{forward}\"\nto = [\"192.168.1.1\"]\n"
        ));
        let checked = check_zones(
            root(),
            Some(&node("")),
            &server,
            &owner(lines),
            &zone::Stubs::default(),
        );
        assert!(checked.is_ok(), "{forward}: {checked:?}");
    }
}

/// An ANAME target with no route is refused: one outside every zone, one at or below a cut, and
/// one whose local chain leaves the zones. A forward that covers the name where the chain
/// leaves, the forwarders, or recursion is a route. A target that a zone answers needs none.
#[test]
fn an_aname_target_with_no_route_is_refused() {
    let none = server("");
    for (lines, said) in [
        (
            "@ IN ANAME lb.example.net.\n",
            "whose target lb.example.net. is in no zone of this server. No route reaches \
             lb.example.net.:",
        ),
        (
            "@ IN ANAME www.lab\n",
            "whose target www.lab.home.arpa. is at or below a cut of the zone home-arpa. No \
             route reaches www.lab.home.arpa.:",
        ),
        (
            "@ IN ANAME lab\n",
            "whose target lab.home.arpa. is at or below a cut of the zone home-arpa.",
        ),
        (
            "@ IN ANAME web\nweb IN CNAME lb.example.net.\n",
            "whose target web.home.arpa. leads to lb.example.net., which is in no zone of this \
             server. No route reaches lb.example.net.:",
        ),
    ] {
        let error = check(
            root(),
            &blocking(""),
            &Checked::default(),
            Some(&open_node()),
            &none,
            &home_with(lines),
            &zone::Stubs::default(),
        )
        .expect_err(lines);
        assert_eq!(
            error.file,
            root().join("zones").join("home-arpa").join("records.zone"),
            "{lines}"
        );
        assert!(
            error
                .problem
                .starts_with("zone home-arpa holds an ANAME at home.arpa. "),
            "{lines}: {error}"
        );
        assert!(error.problem.contains(said), "{lines}: {error}");
    }

    let routes = [
        server("forwarders = [\"192.168.1.1\"]\n"),
        server("resolution = \"recurse\"\n"),
        server("[[forward]]\nsuffix = \"example.net\"\nto = [\"192.168.1.1\"]\n"),
        server("[[forward]]\nsuffix = \"lab.home.arpa\"\nto = [\"192.168.1.1\"]\n"),
    ];
    for (lines, route) in [
        ("@ IN ANAME lb.example.net.\n", &routes[0]),
        ("@ IN ANAME lb.example.net.\n", &routes[1]),
        ("@ IN ANAME lb.example.net.\n", &routes[2]),
        ("@ IN ANAME web\nweb IN CNAME lb.example.net.\n", &routes[2]),
        ("@ IN ANAME www.lab\n", &routes[3]),
    ] {
        assert!(
            check(
                root(),
                &blocking(""),
                &Checked::default(),
                Some(&open_node()),
                route,
                &home_with(lines),
                &zone::Stubs::default()
            )
            .is_ok(),
            "{lines}"
        );
    }
    for lines in [
        "@ IN ANAME ns\n",
        "@ IN ANAME missing\n",
        "@ IN ANAME localhost.\n",
    ] {
        assert!(
            check(
                root(),
                &blocking(""),
                &Checked::default(),
                Some(&open_node()),
                &none,
                &home_with(lines),
                &zone::Stubs::default()
            )
            .is_ok(),
            "{lines}"
        );
    }
}

/// `zones` with the zone `id` stopped, as the start stops a zone for its journal.
fn stopped(zones: &Zones, id: &str) -> Zones {
    let id = zone::ZoneId::new(id).expect("an id this test wrote");
    let set = zones.with_stopped(&[(id.clone(), std::sync::Arc::from("the journal is damaged"))]);
    // `with_stopped` passes over an id that the set does not hold.
    assert!(
        set.iter()
            .any(|zone| *zone.id() == id && zone.stopped().is_some()),
        "the set holds {id} stopped"
    );
    set
}

/// The checks of the zones alone, on a server that `text` writes.
fn zones_with(text: &str, zones: &Zones) -> Result<(), ConfigError> {
    check_zones(
        root(),
        Some(&open_node()),
        &server(text),
        zones,
        &zone::Stubs::default(),
    )
}

/// Two stubs whose servers are each named inside the other are refused: the walk of the stub
/// that a server is named under takes no route of a private name, so neither can start. Where
/// one of them holds the address of its own server, both pass.
#[test]
fn two_stubs_named_inside_each_other_are_refused() {
    let stub = |apex: &str, text: &str| {
        let name = dns_proto::Name::from_text(apex).unwrap();
        let servers = zone::StubServers::read(&name, text).expect("a stub this test wrote");
        zone::StubZone::new(
            zone::ZoneId::new(&apex.replace('.', "-")).expect("an id"),
            name,
            true,
            zone::StubSource::Static(servers),
        )
        .expect("a stub zone")
    };
    let zones = Zones::new(Vec::new(), zone::Served::Upstream).expect("the built-in zones");
    let a = stub("a.example", "a.example. 300 IN NS ns.b.example.\n");
    let b = |text: &str| stub("b.example", text);
    let crossed =
        zone::Stubs::without_zones(vec![a.clone(), b("b.example. 300 IN NS ns.a.example.\n")])
            .expect("a set");
    let recursing = server("resolution = \"recurse\"\n");
    let refused =
        check_zones(root(), Some(&open_node()), &recursing, &zones, &crossed).expect_err("a cycle");
    assert!(refused.to_string().contains("a-example"), "{refused}");
    let glued = zone::Stubs::without_zones(vec![
        a,
        b(
            "b.example. 300 IN NS ns.a.example.\nb.example. 300 IN NS dc1.b.example.\n\
           dc1.b.example. 300 IN A 10.0.0.53\n",
        ),
    ])
    .expect("a set");
    assert!(check_zones(root(), Some(&open_node()), &recursing, &zones, &glued).is_ok());
}

/// A static stub with no server that this server can ask is refused, naming its `records.zone`.
/// Without an ordinary route, a server inside the stub with an address is the one way in. With
/// recursion or an upstream, a server outside the stub counts where the route of its name gives
/// an address: a zone of this server that holds one, a `[[forward]]`, or the ordinary route,
/// and not a zone that holds none. An address counts in a family that `server.toml` uses, so
/// with `ipv6` off a server with AAAA records alone is no way in. A stub that is off is not
/// checked.
#[test]
fn a_stub_with_no_way_in_is_refused() {
    let stubs = |text: &str, enabled: bool| {
        let apex = dns_proto::Name::from_text("corp.example").unwrap();
        let servers = zone::StubServers::read(&apex, text).expect("a stub this test wrote");
        let stub = zone::StubZone::new(
            zone::ZoneId::new("corp").expect("an id"),
            apex,
            enabled,
            zone::StubSource::Static(servers),
        )
        .expect("a stub zone");
        zone::Stubs::without_zones(vec![stub]).expect("a set of stubs")
    };
    let check = |toml: &str, zones: &Zones, stubs: &zone::Stubs| {
        check_zones(root(), Some(&open_node()), &server(toml), zones, stubs)
    };
    let lab = |lines: &str| {
        let text = format!(
            "$TTL 300\n@ IN SOA ns.example.net. admin.example.net. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.example.net.\nwww IN A 192.0.2.80\n{lines}"
        );
        let zone = zone::Zone::read(
            zone::ZoneId::new("lab-test").expect("an id"),
            dns_proto::Name::from_text("lab.test").unwrap(),
            &text,
        )
        .expect("a zone this test wrote");
        Zones::new(vec![zone], zone::Served::Upstream).expect("a set")
    };
    let none = Zones::new(Vec::new(), zone::Served::Upstream).expect("the built-in zones");
    let outside = stubs("corp.example. 300 IN NS ns.elsewhere.example.\n", true);
    let inside = stubs(
        "corp.example. 300 IN NS dc1.corp.example.\ndc1.corp.example. 300 IN A 10.0.0.53\n",
        true,
    );
    let six = stubs(
        "corp.example. 300 IN NS dc1.corp.example.\n\
         dc1.corp.example. 300 IN AAAA 2001:db8::53\n",
        true,
    );
    let under_lab = stubs("corp.example. 300 IN NS ns.lab.test.\n", true);

    let error = check("", &none, &outside).expect_err("no ordinary route");
    assert_eq!(
        error.file,
        root()
            .join(crate::zones::DIR)
            .join("corp")
            .join(crate::zones::RECORDS)
    );
    assert!(
        error.to_string().contains("that this server can ask"),
        "{error}"
    );
    assert!(check("", &none, &inside).is_ok());
    let off = stubs("corp.example. 300 IN NS ns.elsewhere.example.\n", false);
    assert!(check("", &none, &off).is_ok());

    for mode in [
        "resolution = \"recurse\"\n",
        "forwarders = [\"192.0.2.1\"]\n",
    ] {
        let disabled = format!("{mode}ipv6 = \"disabled\"\n");
        assert!(check(mode, &none, &outside).is_ok(), "{mode}");
        // The zone that holds the name of the server holds no address for it.
        assert!(check(mode, &lab(""), &under_lab).is_err(), "{mode}");
        assert!(
            check(mode, &lab("ns IN A 192.0.2.5\n"), &under_lab).is_ok(),
            "{mode}"
        );
        let aaaa = lab("ns IN AAAA 2001:db8::5\n");
        assert!(check(mode, &aaaa, &under_lab).is_ok(), "{mode}");
        assert!(check(&disabled, &aaaa, &under_lab).is_err(), "{mode}");
        // A name under `test.`, a zone of this build, with no zone of the operator.
        assert!(check(mode, &none, &under_lab).is_err(), "{mode}");
        let forward = format!("{mode}[[forward]]\nsuffix = \"lab.test\"\nto = [\"192.0.2.9\"]\n");
        assert!(check(&forward, &none, &under_lab).is_ok(), "{mode}");
        // An inside server with AAAA records alone.
        assert!(check(mode, &none, &six).is_ok(), "{mode}");
        assert!(check(&disabled, &none, &six).is_err(), "{mode}");
    }
    assert!(check("ipv6 = \"disabled\"\n", &none, &six).is_err());
}

/// A `[[forward]]` at the apex of a stub zone that is on is refused, naming the suffix and the
/// stub. A forward inside the stub, a stub inside a forward, and a stub that is off are
/// accepted.
#[test]
fn a_forward_at_the_apex_of_a_stub_is_refused() {
    let stub = |apex: &str, enabled: bool| {
        let text = format!("{apex}. 300 IN NS ns.{apex}.\nns.{apex}. 300 IN A 192.0.2.53\n");
        let servers = zone::StubServers::read(&dns_proto::Name::from_text(apex).unwrap(), &text)
            .expect("a stub this test wrote");
        zone::StubZone::new(
            zone::ZoneId::new(&apex.replace('.', "-")).expect("an id"),
            dns_proto::Name::from_text(apex).unwrap(),
            enabled,
            zone::StubSource::Static(servers),
        )
        .expect("a stub zone")
    };
    let stubs = |stub: zone::StubZone| {
        let zones = Zones::new(Vec::new(), zone::Served::Upstream).expect("no zone");
        zone::Stubs::new(vec![stub], &zones).expect("a set of stubs")
    };
    let forward = |suffix: &str| {
        server(&format!(
            "[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n"
        ))
    };
    let error = check_stubs(
        root(),
        &forward("corp.example"),
        &stubs(stub("corp.example", true)),
    )
    .expect_err("a forward and a stub at one name");
    assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
    assert!(error.to_string().contains("corp-example"), "{error}");
    for (suffix, apex, enabled) in [
        ("lab.corp.example", "corp.example", true),
        ("example", "corp.example", true),
        ("corp.example", "corp.example", false),
    ] {
        let checked = check_stubs(root(), &forward(suffix), &stubs(stub(apex, enabled)));
        assert!(checked.is_ok(), "{suffix} {apex} {enabled}: {checked:?}");
    }
}

/// A forward inside a stopped zone is accepted, because its files can lack a cut that its
/// journal holds. The same forward is refused where the zone is served.
#[test]
fn a_forward_inside_a_stopped_zone_is_accepted() {
    let zones = with_zone("home.arpa");
    let forward = "[[forward]]\nsuffix = \"iot.home.arpa\"\nto = [\"192.168.1.1\"]\n";
    let error = zones_with(forward, &zones).expect_err("the served zone answers it");
    assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
    let checked = zones_with(forward, &stopped(&zones, "home-arpa"));
    assert!(checked.is_ok(), "{checked:?}");
}

/// A forward at the name of a stopped zone is refused as for a served one. No cut is at the
/// name of a zone, whatever its journal holds.
#[test]
fn a_forward_at_the_name_of_a_stopped_zone_is_refused() {
    let zones = with_zone("home.arpa");
    let forward = "[[forward]]\nsuffix = \"home.arpa\"\nto = [\"192.168.1.1\"]\n";
    for zones in [zones.clone(), stopped(&zones, "home-arpa")] {
        let error = zones_with(forward, &zones).expect_err("the name of the zone");
        assert_eq!(error.setting.as_deref(), Some("forward[0].suffix"));
        assert!(
            error.to_string().contains("cannot both answer one name"),
            "{error}"
        );
    }
}

/// A forward at the name of a zone turned off passes, because the zone answers no name. The
/// zone turned on again is refused with it.
#[test]
fn a_forward_at_the_name_of_a_zone_turned_off_passes() {
    let zones = with_zone("home.arpa");
    let forward = "[[forward]]\nsuffix = \"home.arpa\"\nto = [\"192.168.1.1\"]\n";
    let off: Vec<zone::Zone> = zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .map(|zone| zone.clone().with_enabled(false))
        .collect();
    let off = Zones::new(off, zone::Served::Upstream).expect("the zone turned off");
    let checked = zones_with(forward, &off);
    assert!(checked.is_ok(), "{checked:?}");
    let error = zones_with(forward, &zones).expect_err("the zone turned on");
    assert!(
        error.to_string().contains("cannot both answer one name"),
        "{error}"
    );
}

/// A negative trust anchor inside a stopped zone is refused as for a served one. The zone
/// answers SERVFAIL there, so the entry never acts either way.
#[test]
fn a_negative_anchor_inside_a_stopped_zone_is_refused() {
    let zones = with_zone("corp.example");
    let entry = "[[negative_trust_anchor]]\nsuffix = \"a.corp.example\"\n\
                 until = 2026-10-01T18:00:00Z\n";
    for zones in [zones.clone(), stopped(&zones, "corp-example")] {
        let error = zones_with(entry, &zones).expect_err("inside the zone");
        assert_eq!(
            error.setting.as_deref(),
            Some("negative_trust_anchor[0].suffix")
        );
    }
}

/// An ANAME of a stopped zone needs no route, because the zone flattens nothing. The same
/// ANAME of the served zone does.
#[test]
fn an_aname_of_a_stopped_zone_needs_no_route() {
    let zones = home_with("@ IN ANAME lb.example.net.\n");
    let error = zones_with("", &zones).expect_err("no route reaches the target");
    assert!(error.problem.contains("No route reaches"), "{error}");
    let checked = zones_with("", &stopped(&zones, "home-arpa"));
    assert!(checked.is_ok(), "{checked:?}");
}

/// An ANAME of a zone turned off needs no route, because the zone answers no name. The zone
/// that answers in its place, the built-in `home.arpa`, holds its apex, so the check reads the
/// zone itself rather than the apex.
#[test]
fn an_aname_of_a_zone_turned_off_needs_no_route() {
    let zones = home_with("@ IN ANAME lb.example.net.\n");
    let off: Vec<zone::Zone> = zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .map(|zone| zone.clone().with_enabled(false))
        .collect();
    let off = Zones::new(off, zone::Served::Upstream).expect("the zone turned off");
    let checked = zones_with("", &off);
    assert!(checked.is_ok(), "{checked:?}");
}

/// An ANAME whose target enters a stopped zone needs no route, because the chain ends in that
/// zone. Where the zone is served, the target is at or below its cut and needs one.
#[test]
fn an_aname_whose_target_enters_a_stopped_zone_needs_no_route() {
    let text = |lines: &str| {
        format!("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n{lines}")
    };
    let read = |id: &str, apex: &str, lines: &str| {
        zone::Zone::read(
            zone::ZoneId::new(id).expect("an id"),
            dns_proto::Name::from_text(apex).expect("a name"),
            &text(lines),
        )
        .expect("the zone this test wrote")
    };
    let zones = Zones::new(
        vec![
            read(
                "home-arpa",
                "home.arpa",
                "@ IN ANAME www.lab.example.test.\n",
            ),
            read(
                "example-test",
                "example.test",
                "lab IN NS ns.example.org.\n",
            ),
        ],
        zone::Served::Locally,
    )
    .expect("two zones");
    let error = zones_with("", &zones).expect_err("the target is below a cut");
    assert!(
        error
            .problem
            .contains("at or below a cut of the zone example-test"),
        "{error}"
    );
    let checked = zones_with("", &stopped(&zones, "example-test"));
    assert!(checked.is_ok(), "{checked:?}");
}

/// An ANAME under `resolver.arpa` in an operator's zone at `arpa` needs no route. The built-in
/// zone answers every name there, so the server never flattens it. The same ANAME under
/// another name of `arpa` does need one.
#[test]
fn an_aname_under_resolver_arpa_needs_no_route() {
    let arpa = |owner: &str| {
        let text = format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns.example.org.\n\
             {owner} IN ANAME lb.example.net.\n"
        );
        let zone = zone::Zone::read(
            zone::ZoneId::new("arpa").expect("an id"),
            dns_proto::Name::from_text("arpa").expect("a name"),
            &text,
        )
        .expect("the zone this test wrote");
        Zones::new(vec![zone], zone::Served::Locally).expect("one zone and the built-in ones")
    };
    for owner in ["resolver", "www.resolver"] {
        let checked = zones_with("", &arpa(owner));
        assert!(checked.is_ok(), "{owner}: {checked:?}");
    }
    let error = zones_with("", &arpa("www.other")).expect_err("no route reaches the target");
    assert!(
        error
            .problem
            .contains("holds an ANAME at www.other.arpa. whose target lb.example.net."),
        "{error}"
    );
}

/// Stopping a zone never adds a refusal, so a start that stops a zone never refuses a set that
/// passed with the zone served. Every server of the list is checked with every subset of the
/// zones stopped. Where a subset passes, every larger subset passes too. Some refusals must go
/// once a zone stops. Otherwise the loop proves nothing.
#[test]
fn stopping_a_zone_never_adds_a_refusal() {
    let read = |id: &str, apex: &str, lines: &str| {
        zone::Zone::read(
            zone::ZoneId::new(id).expect("an id"),
            dns_proto::Name::from_text(apex).expect("a name"),
            &format!(
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\n{lines}"
            ),
        )
        .expect("the zone this test wrote")
    };
    let zones = Zones::new(
        vec![
            read(
                "home-arpa",
                "home.arpa",
                "lab IN NS ns.example.org.\n@ IN ANAME web\nweb IN CNAME www.iot\n\
                 far IN ANAME www.edge.iot.home.arpa.\n",
            ),
            read(
                "iot-home-arpa",
                "iot.home.arpa",
                "www IN CNAME far.example.test.\nedge IN NS ns.example.org.\n",
            ),
            read(
                "example-test",
                "example.test",
                "far IN A 192.0.2.9\naway IN CNAME lb.example.net.\n@ IN ANAME away\n",
            ),
        ],
        zone::Served::Locally,
    )
    .expect("three zones");
    let ids = ["home-arpa", "iot-home-arpa", "example-test"];
    let forward =
        |suffix: &str| format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n");
    let anchor = |suffix: &str| {
        format!(
            "forwarders = [\"192.168.1.1\"]\n[[negative_trust_anchor]]\nsuffix = \"{suffix}\"\n\
             until = 2026-10-01T18:00:00Z\n"
        )
    };
    let mut servers = vec![String::new(), String::from("resolution = \"recurse\"\n")];
    for suffix in [
        "home.arpa",
        "lab.home.arpa",
        "web.home.arpa",
        "iot.home.arpa",
        "a.iot.home.arpa",
        "edge.iot.home.arpa",
        "example.test",
        "far.example.test",
        "lb.example.net",
    ] {
        servers.push(forward(suffix));
        servers.push(format!(
            "forwarders = [\"192.168.1.1\"]\n{}",
            forward(suffix)
        ));
        servers.push(anchor(suffix));
    }
    let with = |mask: usize| {
        let stops: Vec<(zone::ZoneId, std::sync::Arc<str>)> = ids
            .iter()
            .enumerate()
            .filter(|(at, _)| mask & (1 << at) != 0)
            .map(|(_, id)| {
                (
                    zone::ZoneId::new(id).expect("an id"),
                    std::sync::Arc::from("stopped"),
                )
            })
            .collect();
        let set = zones.with_stopped(&stops);
        // `with_stopped` passes over an id that the set does not hold.
        let held = set.iter().filter(|zone| zone.stopped().is_some()).count();
        assert_eq!(held, stops.len(), "every stop names a zone of the set");
        set
    };
    let all = 1 << ids.len();
    let mut lifted = 0;
    for text in &servers {
        let server = server(text);
        let passes: Vec<bool> = (0..all)
            .map(|mask| {
                check_zones(
                    root(),
                    Some(&open_node()),
                    &server,
                    &with(mask),
                    &zone::Stubs::default(),
                )
                .is_ok()
            })
            .collect();
        for (mask, passed) in passes.iter().enumerate() {
            for (more, passes_too) in passes.iter().enumerate() {
                if more & mask != mask {
                    continue;
                }
                assert!(
                    !passed || *passes_too,
                    "{text}: stopping {more:b} refuses what stopping {mask:b} passes"
                );
                if !passed && *passes_too {
                    lifted += 1;
                }
            }
        }
    }
    assert!(lifted > 0, "no refusal went with a stop");
}

/// A `node.toml` that answers ACME with dns-01 for these names.
fn dns01_node(names: &str) -> crate::node::Node {
    node_from(&format!(
        "tls_listen = [\"192.168.1.2\"]\nacme_terms_agreed = true\n\
         acme_challenge = \"dns-01\"\nacme_names = [{names}]\n"
    ))
}

/// The refusal of `acme_dns01` for `names` over `zones`, or `None` where it passes.
fn dns01_refusal(names: &str, server_text: &str, zones: Vec<zone::Zone>) -> Option<String> {
    let zones = Zones::new(zones, zone::Served::Locally).expect("zones this test wrote");
    acme_dns01(root(), &server(server_text), &dns01_node(names), &zones)
        .err()
        .map(|refused| {
            assert_eq!(refused.setting.as_deref(), Some("acme_names"), "{refused}");
            refused.to_string()
        })
}

/// A zone of an operator at `apex` whose files `$INCLUDE` splits.
fn split_zone(apex: &str, lines: &str) -> zone::Zone {
    let start = format!(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n{lines}\
         $INCLUDE hosts.zone\n"
    );
    let mut files = zone::Files::one(&start);
    files.insert("hosts.zone", "ns IN A 192.0.2.1\n");
    zone::Zone::read_files(
        zone::ZoneId::new(&apex.replace('.', "-")).expect("an id"),
        dns_proto::Name::from_text(apex).expect("a name"),
        &files,
    )
    .expect("the zone this test wrote")
}

/// Refuse `name` alone over `zones`, and hold the refusal to the name, the owner, the zone where
/// the refusal names one, and the words of the rule.
fn dns01_refused(
    name: &str,
    server_text: &str,
    zones: Vec<zone::Zone>,
    owner: &str,
    zone_id: Option<&str>,
    words: &str,
) {
    let quoted = format!("{name:?}");
    let refusal = dns01_refusal(&quoted, server_text, zones).expect(name);
    let mut says = vec![quoted, owner.to_owned(), words.to_owned()];
    if let Some(id) = zone_id {
        says.push(format!("zone {id}"));
    }
    for said in &says {
        assert!(
            refusal.contains(said.as_str()),
            "{name}: {said:?} is not in {refusal}"
        );
    }
}

/// `example.net` with an alias at `_acme-challenge.www` into `challenges.example.org`, an alias
/// at `_acme-challenge.deep` to a name below a DNAME there, a cut at `lab`, a cut at the owner
/// of `at`, and a DNAME at `old`.
fn example(list: Option<&[&str]>) -> zone::Zone {
    listed_zone(
        "example.net",
        "_acme-challenge.www IN CNAME www.challenges.example.org.\n\
         _acme-challenge.deep IN CNAME x.old.challenges.example.org.\n\
         lab IN NS ns.example.org.\n_acme-challenge.at IN NS ns.example.org.\n\
         old IN DNAME new.example.net.\n",
        list,
    )
}

/// A name and its wildcard pass, and so does an owner in a zone of its own below a split zone.
/// A zone turned off below an enabled zone leaves the name to the zone above, as a query does.
/// Each refusal names the name, the owner and the zone.
#[test]
fn dns01_needs_a_zone_of_an_operator_that_answers() {
    let narrow: &[&str] = &["192.168.0.0/16", "::/0"];
    assert_eq!(
        dns01_refusal(r#""example.net", "*.example.net""#, "", vec![example(None)]),
        None
    );
    let own = zone::Zone::read(
        zone::ZoneId::new("acme-challenge").expect("an id"),
        dns_proto::Name::from_text("_acme-challenge.example.net").expect("a name"),
        "$TTL 300\n@ IN SOA ns.example.net. admin.example.net. ( 1 3600 600 604800 300 )\n\
         @ IN NS ns.example.net.\n",
    )
    .expect("the zone this test wrote");
    assert_eq!(
        dns01_refusal(
            r#""example.net""#,
            "",
            vec![split_zone("example.net", ""), own]
        ),
        None
    );
    let below = listed_zone("lab2.example.net", "", None).with_enabled(false);
    assert_eq!(
        dns01_refusal(r#""lab2.example.net""#, "", vec![example(None), below]),
        None,
        "the zone above answers the name of a zone turned off"
    );

    let owner = "_acme-challenge.example.net";
    let net = Some("example-net");
    for (name, zones, owner, zone_id, words) in [
        (
            "dns.example.org",
            vec![example(None)],
            "_acme-challenge.dns.example.org",
            None,
            "which is in no zone of this server",
        ),
        (
            "nas.home.arpa",
            vec![example(None)],
            "_acme-challenge.nas.home.arpa",
            None,
            "which is in no zone of this server",
        ),
        (
            "x.resolver.arpa",
            vec![listed_zone("arpa", "", None)],
            "_acme-challenge.x.resolver.arpa",
            None,
            "the built-in zone resolver.arpa.",
        ),
        (
            "x.resolver.arpa",
            vec![example(None)],
            "_acme-challenge.x.resolver.arpa",
            None,
            "the built-in zone resolver.arpa.",
        ),
        (
            "x.resolver.arpa",
            vec![listed_zone("arpa", "", None).with_enabled(false)],
            "_acme-challenge.x.resolver.arpa",
            None,
            "the built-in zone resolver.arpa.",
        ),
        (
            "example.net",
            vec![example(None).with_enabled(false)],
            owner,
            net,
            "which is turned off",
        ),
        (
            "example.net",
            vec![split_zone("example.net", "")],
            owner,
            net,
            "split by $INCLUDE",
        ),
        (
            "example.net",
            vec![example(Some(narrow))],
            owner,
            net,
            "query_from",
        ),
        (
            "lab.example.net",
            vec![example(None)],
            "_acme-challenge.lab.example.net",
            net,
            "hands lab.example.net",
        ),
        (
            "at.example.net",
            vec![example(None)],
            "_acme-challenge.at.example.net",
            net,
            "hands _acme-challenge.at.example.net",
        ),
        (
            "x.old.example.net",
            vec![example(None)],
            "_acme-challenge.x.old.example.net",
            net,
            "DNAME",
        ),
    ] {
        dns01_refused(name, "", zones, owner, zone_id, words);
    }
}

/// The zone that the aliases of [`example`] point into, holding `lines`.
fn challenges(lines: &str, list: Option<&[&str]>) -> zone::Zone {
    listed_zone("challenges.example.org", lines, list)
}

/// An alias at the owner sends the record to its target, which a zone of an operator that
/// answers must hold, under the same rules. A narrowed zone that holds the alias alone is
/// refused too, because the authority reads the alias first. A target that is a CNAME as well is
/// refused.
#[test]
fn dns01_follows_the_alias_at_the_owner() {
    let narrow: &[&str] = &["192.168.0.0/16", "::/0"];
    assert_eq!(
        dns01_refusal(
            r#""www.example.net""#,
            "",
            vec![example(None), challenges("", None)]
        ),
        None
    );
    let alias = "_acme-challenge.www.example.net";
    dns01_refused(
        "www.example.net",
        "",
        vec![example(Some(narrow)), challenges("", None)],
        alias,
        Some("example-net"),
        "query_from",
    );
    dns01_refused(
        "www.example.net",
        "",
        vec![example(None)],
        alias,
        None,
        "no zone of this server holds the target",
    );
    let target = Some("challenges-example-org");
    for (zone, words) in [
        (
            challenges("", None).with_enabled(false),
            "which is turned off",
        ),
        (
            split_zone("challenges.example.org", ""),
            "split by $INCLUDE",
        ),
        (challenges("", Some(narrow)), "query_from"),
        (
            challenges("www IN NS ns.example.net.\n", None),
            "hands www.challenges.example.org",
        ),
        (
            challenges(
                "www IN CNAME other.challenges.example.org.\nother IN TXT \"x\"\n",
                None,
            ),
            "holds a CNAME at www.challenges.example.org. as well",
        ),
    ] {
        dns01_refused(
            "www.example.net",
            "",
            vec![example(None), zone],
            alias,
            target,
            words,
        );
    }
    dns01_refused(
        "deep.example.net",
        "",
        vec![
            example(None),
            challenges("old IN DNAME new.example.org.\n", None),
        ],
        "_acme-challenge.deep.example.net",
        target,
        "DNAME",
    );
}

/// The owner holds TXT records alone. A TXT set of 60 seconds takes one more, because the record
/// is added to it, and a TXT record turned off is of the same type. Another type is refused,
/// turned off or not, and so is an ANAME of the owner itself, at the owner and at the target of
/// an alias.
#[test]
fn dns01_refuses_an_owner_that_holds_another_type() {
    for lines in [
        "_acme-challenge 60 IN TXT \"old\"\n",
        ";off _acme-challenge IN TXT \"old\"\n",
    ] {
        assert_eq!(
            dns01_refusal(
                r#""example.net""#,
                "",
                vec![listed_zone("example.net", lines, None)],
            ),
            None,
            "{lines}"
        );
    }
    let owner = "_acme-challenge.example.net";
    for (lines, words) in [
        (
            "_acme-challenge IN A 192.0.2.9\n",
            "holds a record of type A at",
        ),
        (
            "_acme-challenge IN AAAA 2001:db8::9\n",
            "holds a record of type AAAA at",
        ),
        (
            "_acme-challenge IN ANAME target.example.org.\n",
            "holds an ANAME at",
        ),
        (
            ";off _acme-challenge IN A 192.0.2.9\n",
            "holds a record of type A turned off at",
        ),
    ] {
        dns01_refused(
            "example.net",
            "",
            vec![listed_zone("example.net", lines, None)],
            owner,
            Some("example-net"),
            words,
        );
    }
    dns01_refused(
        "www.example.net",
        "",
        vec![
            example(None),
            challenges("www IN ANAME target.example.org.\n", None),
        ],
        "_acme-challenge.www.example.net",
        Some("challenges-example-org"),
        "holds an ANAME at www.challenges.example.org.",
    );
}

/// A TXT set of another lifetime than 60 seconds is refused, at the owner and at the target of
/// its alias, because the set keeps one lifetime. A set of 60 seconds passes at both.
#[test]
fn dns01_refuses_a_txt_set_of_another_lifetime() {
    let alias = "_acme-challenge.www IN CNAME www.challenges.example.org.\n";
    for (ttl, refused) in [(60, false), (300, true)] {
        let at_owner = format!("_acme-challenge {ttl} IN TXT \"old\"\n");
        let at_target = format!("www {ttl} IN TXT \"old\"\n");
        for (name, zones, owner, zone_id) in [
            (
                "example.net",
                vec![listed_zone("example.net", &at_owner, None)],
                "_acme-challenge.example.net",
                "example-net",
            ),
            (
                "www.example.net",
                vec![
                    listed_zone("example.net", alias, None),
                    challenges(&at_target, None),
                ],
                "www.challenges.example.org",
                "challenges-example-org",
            ),
        ] {
            if refused {
                dns01_refused(
                    name,
                    "",
                    zones,
                    owner,
                    Some(zone_id),
                    "has a lifetime of 300 seconds",
                );
            } else {
                let quoted = format!("{name:?}");
                assert_eq!(dns01_refusal(&quoted, "", zones), None, "{name}");
            }
        }
    }
}

/// Each cause of a record of dns-01 with no place: the variant that `dns01_place` gives, and
/// the whole refusal of the preflight by a literal, the quoted name and its space in front
/// included. Breaks: map one cause to another variant, take the space after the quoted name
/// out, or change a word of one text.
#[test]
fn each_cause_of_a_dns01_name_with_no_place_reads_whole() {
    // The reader of `node.toml` refuses a name this long first, in words of its own, so the
    // text of `dns01_place` is held here without the preflight.
    let long = vec!["a".repeat(60); 4].join(".");
    let zones = Zones::new(vec![example(None)], zone::Served::Locally).expect("one zone");
    let why = dns01_place(&server(""), &zones, &long, Routes::Asked).expect_err("too long");
    assert_eq!(why, Dns01Unplaced::TooLong);
    assert_eq!(
        why.to_string(),
        "is too long for the name of its record, _acme-challenge. and the name"
    );
    // The case, the name, the zones, the cause and the whole refusal.
    type Case = (
        &'static str,
        &'static str,
        Vec<zone::Zone>,
        fn(&Dns01Unplaced) -> bool,
        &'static str,
    );
    let cases: Vec<Case> = vec![
        (
            "owner in no zone",
            "dns.example.org",
            vec![example(None)],
            |why| {
                matches!(
                    why,
                    Dns01Unplaced::OwnerUnanswered {
                        cause: Dns01Unanswered::Nowhere,
                        ..
                    }
                )
            },
            "\"dns.example.org\" has its record at _acme-challenge.dns.example.org., which \
             is in no zone of this server. Add a zone that holds it, or set another \
             acme_challenge",
        ),
        (
            "owner in a zone turned off",
            "example.net",
            vec![example(None).with_enabled(false)],
            |why| {
                matches!(
                    why,
                    Dns01Unplaced::OwnerUnanswered {
                        cause: Dns01Unanswered::TurnedOff { .. },
                        ..
                    }
                )
            },
            "\"example.net\" is in the zone example-net, which is turned off. A zone turned \
             off answers nothing, so turn it on or let another zone hold \
             _acme-challenge.example.net.",
        ),
        (
            "owner under a built-in zone",
            "x.resolver.arpa",
            vec![example(None)],
            |why| {
                matches!(
                    why,
                    Dns01Unplaced::OwnerUnanswered {
                        cause: Dns01Unanswered::BuiltIn { .. },
                        ..
                    }
                )
            },
            "\"x.resolver.arpa\" is answered by the built-in zone resolver.arpa. of this \
             server at _acme-challenge.x.resolver.arpa., ahead of every zone of yours. The \
             record would never be seen",
        ),
        (
            "owner in a split zone",
            "example.net",
            vec![split_zone("example.net", "")],
            |why| matches!(why, Dns01Unplaced::OwnerUntaken { .. }),
            "\"example.net\" has its record at _acme-challenge.example.net., and the zone \
             example-net is split by $INCLUDE, and the server cannot write a record into a \
             zone of several files",
        ),
        (
            "target in no zone",
            "www.example.net",
            vec![example(None)],
            |why| {
                matches!(
                    why,
                    Dns01Unplaced::TargetUnanswered {
                        cause: Dns01Unanswered::Nowhere,
                        ..
                    }
                )
            },
            "\"www.example.net\" has its record at _acme-challenge.www.example.net., a CNAME \
             to www.challenges.example.org., and no zone of this server holds the target. \
             The server writes the record at the target, so a zone of yours must hold it",
        ),
        (
            "target in a zone turned off",
            "www.example.net",
            vec![example(None), challenges("", None).with_enabled(false)],
            |why| {
                matches!(
                    why,
                    Dns01Unplaced::TargetUnanswered {
                        cause: Dns01Unanswered::TurnedOff { .. },
                        ..
                    }
                )
            },
            "\"www.example.net\" has its record at _acme-challenge.www.example.net., a CNAME \
             to www.challenges.example.org.. The target is in the zone \
             challenges-example-org, which is turned off. A zone turned off answers nothing, \
             so turn it on or let another zone hold www.challenges.example.org.",
        ),
        (
            "target under a built-in zone",
            "www.example.net",
            vec![listed_zone(
                "example.net",
                "_acme-challenge.www IN CNAME x.resolver.arpa.\n",
                None,
            )],
            |why| {
                matches!(
                    why,
                    Dns01Unplaced::TargetUnanswered {
                        cause: Dns01Unanswered::BuiltIn { .. },
                        ..
                    }
                )
            },
            "\"www.example.net\" has its record at _acme-challenge.www.example.net., a CNAME \
             to x.resolver.arpa.. The target is answered by the built-in zone resolver.arpa. \
             of this server at x.resolver.arpa., ahead of every zone of yours. The record \
             would never be seen",
        ),
        (
            "target in a split zone",
            "www.example.net",
            vec![example(None), split_zone("challenges.example.org", "")],
            |why| matches!(why, Dns01Unplaced::TargetUntaken { .. }),
            "\"www.example.net\" has its record at _acme-challenge.www.example.net., a CNAME \
             to www.challenges.example.org., and the zone challenges-example-org is split by \
             $INCLUDE, and the server cannot write a record into a zone of several files",
        ),
        (
            "target that is a CNAME too",
            "www.example.net",
            vec![
                example(None),
                challenges(
                    "www IN CNAME other.challenges.example.org.\nother IN TXT \"x\"\n",
                    None,
                ),
            ],
            |why| matches!(why, Dns01Unplaced::TargetAliased { .. }),
            "\"www.example.net\" has its record at _acme-challenge.www.example.net., a CNAME \
             to www.challenges.example.org., and the zone challenges-example-org holds a \
             CNAME at www.challenges.example.org. as well. Point the alias at the name that \
             takes the record",
        ),
        (
            "a set of 300 seconds at the owner",
            "example.net",
            vec![listed_zone(
                "example.net",
                "_acme-challenge 300 IN TXT \"old\"\n",
                None,
            )],
            |why| matches!(why, Dns01Unplaced::Lifetime { seconds: 300, .. }),
            "\"example.net\" has its record at _acme-challenge.example.net., where the TXT \
             set of the zone example-net has a lifetime of 300 seconds. The record of a \
             challenge has 60, and a set keeps one lifetime, so give the set 60 seconds or \
             point the challenge elsewhere with a CNAME",
        ),
        (
            "a set of 300 seconds at the target",
            "www.example.net",
            vec![
                listed_zone(
                    "example.net",
                    "_acme-challenge.www IN CNAME www.challenges.example.org.\n",
                    None,
                ),
                challenges("www 300 IN TXT \"old\"\n", None),
            ],
            |why| matches!(why, Dns01Unplaced::Lifetime { seconds: 300, .. }),
            "\"www.example.net\" has its record at www.challenges.example.org., where the \
             TXT set of the zone challenges-example-org has a lifetime of 300 seconds. The \
             record of a challenge has 60, and a set keeps one lifetime, so give the set 60 \
             seconds or point the challenge elsewhere with a CNAME",
        ),
    ];
    for (case, name, zones, cause, text) in cases {
        let zones = Zones::new(zones, zone::Served::Locally).expect("zones this test wrote");
        let why = dns01_place(&server(""), &zones, name, Routes::Asked).expect_err(case);
        assert!(cause(&why), "{case}: {why:?}");
        let node = dns01_node(&format!("{name:?}"));
        let refused = acme_dns01(root(), &server(""), &node, &zones).expect_err(case);
        assert_eq!(refused.setting.as_deref(), Some("acme_names"), "{case}");
        assert_eq!(refused.problem, text, "{case}");
    }
}

/// A wildcard that answers the owner, or the target of its alias, is no reason to refuse: the
/// record of dns-01 makes the name exist, and a wildcard answers only a name that does not. So
/// a wildcard CNAME there is no alias and no chain, and a wildcard ANAME is no ANAME of the
/// owner. Review asked for the CNAME to be refused, and the test holds why it is not.
#[test]
fn a_wildcard_at_the_owner_or_the_target_is_no_alias() {
    for lines in [
        "* IN TXT \"wild\"\n",
        "* IN CNAME target.example.org.\n",
        "* IN ANAME target.example.org.\n",
    ] {
        assert_eq!(
            dns01_refusal(
                r#""www.example.net""#,
                "",
                vec![listed_zone("example.net", lines, None)],
            ),
            None,
            "{lines}"
        );
    }
    for lines in [
        "* IN CNAME final.challenges.example.org.\nfinal IN TXT \"old\"\n",
        "* IN ANAME target.example.org.\n",
    ] {
        let owner = listed_zone(
            "example.net",
            "_acme-challenge.www IN CNAME first.challenges.example.org.\n",
            None,
        );
        assert_eq!(
            dns01_refusal(
                r#""www.example.net""#,
                "",
                vec![owner, challenges(lines, None)]
            ),
            None,
            "{lines}"
        );
    }
}

/// With no forwarders and no recursion, each name server of a zone on the way needs an address
/// on the query path of its name: an A or AAAA record in the zone of an operator that answers
/// it, or a `[[forward]]` that the query reaches. A local zone that answers first wins over a
/// forward, and so does the built-in zone of `resolver.arpa`. Glue below a cut and a zone turned
/// off give no address, but a forward at or below the cut does. A zone refuses an NS name that
/// is an alias or below a DNAME itself. Recursion or a forwarder finds any address.
#[test]
fn dns01_on_a_server_with_no_route_needs_an_address_for_each_name_server() {
    let alone = "resolution = \"forward\"\nforwarders = []\n";
    let forward_to = |suffix: &str| {
        format!("{alone}[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.0.2.53\"]\n")
    };
    let outside = || listed_zone("example.net", "@ IN NS ns1.example.org.\n", None);
    let owner = "_acme-challenge.example.net";
    let net = Some("example-net");
    let words = "finds no address for it";
    dns01_refused(
        "example.net",
        alone,
        vec![outside()],
        owner,
        net,
        "ns1.example.org",
    );
    dns01_refused("example.net", alone, vec![outside()], owner, net, words);
    for server in [
        String::from("resolution = \"recurse\"\n"),
        String::from("forwarders = [\"192.0.2.53\"]\n"),
        forward_to("example.org"),
    ] {
        assert_eq!(
            dns01_refusal(r#""example.net""#, &server, vec![outside()]),
            None,
            "{server}"
        );
    }
    // A name server with an address in the zone itself.
    assert_eq!(
        dns01_refusal(
            r#""example.net""#,
            alone,
            vec![listed_zone("example.net", "", None)]
        ),
        None
    );
    // A local zone that answers the name of the server first wins over a forward above it.
    dns01_refused(
        "example.net",
        &forward_to("example.org"),
        vec![outside(), listed_zone("example.org", "", None)],
        owner,
        net,
        words,
    );
    // So does the built-in zone of `resolver.arpa`, ahead of a forward for `arpa`.
    dns01_refused(
        "example.net",
        &forward_to("arpa"),
        vec![listed_zone(
            "example.net",
            "@ IN NS ns.resolver.arpa.\n",
            None,
        )],
        owner,
        net,
        words,
    );
    let glued = "@ IN NS ns.child\nchild IN NS ns.child\nns.child IN A 192.0.2.53\n";
    for (lines, server) in [
        ("@ IN NS ns2\n", "ns2.example.net"),
        (glued, "ns.child.example.net"),
    ] {
        dns01_refused(
            "example.net",
            alone,
            vec![listed_zone("example.net", lines, None)],
            owner,
            net,
            server,
        );
    }
    // A forward above the cut is not, because the zone answers the referral first.
    dns01_refused(
        "example.net",
        &forward_to("net"),
        vec![listed_zone("example.net", glued, None)],
        owner,
        net,
        words,
    );
    // A forward at the cut is the route of the name below it.
    assert_eq!(
        dns01_refusal(
            r#""example.net""#,
            &forward_to("child.example.net"),
            vec![listed_zone("example.net", glued, None)],
        ),
        None
    );
    // A name server whose zone is turned off, with the glue of the cut above it and without.
    let hosts = || {
        listed_zone(
            "hosts.test",
            "off IN NS ns.off\nns.off IN A 192.0.2.53\n",
            None,
        )
    };
    let off = || listed_zone("off.hosts.test", "", None).with_enabled(false);
    let pointing = || listed_zone("example.net", "@ IN NS ns.off.hosts.test.\n", None);
    for zones in [vec![pointing(), hosts(), off()], vec![pointing(), off()]] {
        dns01_refused("example.net", alone, zones, owner, net, "ns.off.hosts.test");
    }
    // The zone of the target of an alias is held to the rule as well.
    let alias = listed_zone(
        "example.net",
        "_acme-challenge IN CNAME www.challenges.example.org.\n",
        None,
    );
    dns01_refused(
        "example.net",
        alone,
        vec![alias, challenges("@ IN NS ns1.example.org.\n", None)],
        owner,
        Some("challenges-example-org"),
        "ns1.example.org",
    );
}

/// Another challenge, or no ACME at all, reads no zone.
#[test]
fn only_dns01_reads_the_zones() {
    let zones = Zones::new(Vec::new(), zone::Served::Locally).expect("no zone");
    let http = node_from(
        "tls_listen = [\"192.168.1.2\"]\nacme_terms_agreed = true\n\
         acme_http_listen = [\"192.168.1.2\"]\nacme_names = [\"dns.example.net\"]\n",
    );
    assert!(acme_dns01(root(), &server(""), &http, &zones).is_ok());
    let off = node_from("acme_challenge = \"dns-01\"\n");
    assert!(acme_dns01(root(), &server(""), &off, &zones).is_ok());
}

#[test]
fn a_group_naming_a_source_that_exists_is_accepted() {
    let clients = clients("[[group]]\nname = \"kids\"\nsources = [\"ads\"]\n");
    assert!(check_groups(root(), &one_source(), &clients).is_ok());
}

/// The refusal an operator reads after a typo. It names the group, the id they wrote and
/// the id they meant, because a message that says only "unknown source" sends somebody
/// to another file to find out what the choices were.
#[test]
fn a_group_naming_a_source_that_does_not_exist_is_refused() {
    let clients = clients("[[group]]\nname = \"kids\"\nsources = [\"add\"]\n");
    let error =
        check_groups(root(), &one_source(), &clients).expect_err("no source is called `add`");
    // The field rather than the rendered line, so moving the setting into the problem
    // text cannot keep this test green. Found by review.
    assert_eq!(error.setting.as_deref(), Some("group.kids.sources"));
    assert_eq!(error.file, root().join(crate::clients::FILE));
    let said = error.to_string();
    assert!(said.contains("add"), "{said}");
    assert!(said.contains(crate::blocking::FILE), "{said}");
    assert!(said.contains("ads"), "{said}");
    assert!(said.contains(crate::clients::FILE), "{said}");
}

/// `sources = "all"` names no id, so it cannot name a wrong one. A group written that way
/// is why adding a source needs no edit in the other file.
#[test]
fn a_group_taking_every_source_is_never_refused() {
    let clients = clients("[[group]]\nname = \"kids\"\nsources = \"all\"\n");
    assert!(check_groups(root(), &blocking(""), &clients).is_ok());
    assert!(check_groups(root(), &one_source(), &clients).is_ok());
}

/// A group with an empty list uses no source list, which is not the same as naming one
/// that is missing.
#[test]
fn a_group_with_no_sources_is_accepted() {
    let clients = clients("[[group]]\nname = \"kids\"\nsources = []\n");
    assert!(check_groups(root(), &blocking(""), &clients).is_ok());
}

/// The `default` group of a file that declares nothing takes every source, so a revision
/// with no `clients.toml` passes whatever `blocking.toml` says.
#[test]
fn a_revision_that_names_no_client_is_accepted() {
    assert!(check_groups(root(), &one_source(), &Checked::default()).is_ok());
    assert!(check_groups(root(), &blocking(""), &Checked::default()).is_ok());
}

/// The first wrong id stops the check, and the message is about that group. A second
/// group's mistake is the next message, after this one is fixed.
///
/// Two wrong ids, in two groups, or the test cannot tell the first from the last.
/// Review asked for that.
#[test]
fn the_refusal_names_the_group_the_mistake_is_in() {
    let clients = clients(
        "[[group]]\nname = \"guests\"\nsources = [\"ads\", \"malware\"]\n\
         [[group]]\nname = \"kids\"\nsources = [\"tracking\"]\n",
    );
    let error = check_groups(root(), &one_source(), &clients).expect_err("no source is `malware`");
    assert_eq!(error.setting.as_deref(), Some("group.guests.sources"));
    let said = error.to_string();
    assert!(said.contains("malware"), "{said}");
    assert!(!said.contains("tracking"), "{said}");
}

/// A file that defines no source says so, rather than offering an empty list of choices.
#[test]
fn a_refusal_against_a_file_with_no_sources_says_that() {
    let clients = clients("[[group]]\nname = \"kids\"\nsources = [\"ads\"]\n");
    let error = check_groups(root(), &blocking(""), &clients).expect_err("there are no sources");
    let said = error.to_string();
    assert!(said.contains("no sources at all"), "{said}");
}

/// A pattern rule naming a group that exists is accepted, and `default` always exists.
#[test]
fn a_pattern_rule_naming_a_group_that_exists_is_accepted() {
    let clients = clients("[[group]]\nname = \"kids\"\nsources = \"all\"\n");
    let rules = blocking("[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"kids\"]\n");
    assert!(check_groups(root(), &rules, &clients).is_ok());

    let rules = blocking("[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"default\"]\n");
    assert!(check_groups(root(), &rules, &Checked::default()).is_ok());
}

/// A rule with no `groups` is every group, so it can never name a wrong one.
#[test]
fn a_pattern_rule_naming_no_group_is_never_refused() {
    let rules = blocking("[[regex]]\npattern = \"^ads\\\\.\"\n");
    assert!(check_groups(root(), &rules, &Checked::default()).is_ok());
}

/// The refusal an operator reads after a typo in `groups`. It names `blocking.toml`, the rule
/// by its position, the name they wrote and the names there are.
#[test]
fn a_pattern_rule_naming_a_group_that_does_not_exist_is_refused() {
    let clients = clients("[[group]]\nname = \"kids\"\nsources = \"all\"\n");
    let rules = blocking(
        "[[regex]]\npattern = \"^one\\\\.\"\n\n\
         [[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"kid\"]\n",
    );
    let error = check_groups(root(), &rules, &clients).expect_err("no group is called `kid`");
    assert_eq!(error.setting.as_deref(), Some("regex[1].groups"));
    assert_eq!(error.file, root().join(crate::blocking::FILE));
    let said = error.to_string();
    assert!(said.contains("kid"), "{said}");
    assert!(said.contains("kids"), "{said}");
    assert!(said.contains(crate::clients::FILE), "{said}");
}

/// A long list of groups is cut the same way a long list of sources is.
#[test]
fn a_refusal_names_a_few_groups_and_counts_the_rest() {
    let mut text = String::new();
    for at in 0..12 {
        text.push_str(&format!("[[group]]\nname = \"g{at}\"\nsources = \"all\"\n"));
    }
    let rules = blocking("[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"nope\"]\n");
    let error =
        check_groups(root(), &rules, &clients(&text)).expect_err("no group is called `nope`");
    let said = error.to_string();
    // Twelve groups and the `default` one, so eight are named and five are counted.
    assert!(said.contains("and 5 more"), "{said}");
}

/// A long list is cut, so one refusal cannot be a kilobyte of ids.
#[test]
fn a_message_names_a_few_ids_and_counts_the_rest() {
    let mut text = String::new();
    for at in 0..12 {
        text.push_str(&format!(
            "[[source]]\nid = \"list{at}\"\nurl = \"https://example.com/{at}\"\n"
        ));
    }
    let clients = clients("[[group]]\nname = \"kids\"\nsources = [\"nope\"]\n");
    let error = check_groups(root(), &blocking(&text), &clients).expect_err("no source is `nope`");
    let said = error.to_string();
    assert!(said.contains("and 4 more"), "{said}");
    assert!(!said.contains("list9"), "{said}");
}

/// A `tcp://` entry at a plain listener of this node is the same loop, in `forwarders` and in
/// the `to` of a `[[forward]]`. One at the port of an encrypted listener stays, because that
/// listener does not answer plain DNS.
#[test]
fn a_tcp_forwarder_pointing_at_this_node_is_refused() {
    let node = node_from(
        "listen = [\"192.168.1.5:53\"]\ntls_listen = [\"192.168.1.5:853\"]\n\
         tls_certificate_file = \"/c.pem\"\ntls_private_key_file = \"/k.pem\"\n",
    );
    let listed = server("forwarders = [\"192.0.2.1\", \"tcp://192.168.1.5\"]\n");
    let error = no_forward_points_here(root(), &listed, &node).expect_err("a listener");
    assert_eq!(error.setting.as_deref(), Some("forwarders[1]"));
    assert!(error.to_string().contains("192.168.1.5:53"), "{error}");
    let forward = server("[[forward]]\nsuffix = \"home.lan\"\nto = [\"tcp://192.168.1.5:53\"]\n");
    let error = no_forward_points_here(root(), &forward, &node).expect_err("a listener");
    assert_eq!(error.setting.as_deref(), Some("forward[0].to"));
    for elsewhere in ["tcp://192.168.1.5:853", "tcp://192.168.1.6"] {
        let other = server(&format!("forwarders = [{elsewhere:?}]\n"));
        assert!(
            no_forward_points_here(root(), &other, &node).is_ok(),
            "{elsewhere}"
        );
    }
}
