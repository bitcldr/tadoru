use super::*;

/// Each kind of name of a running server gives a stand-in, and no text of it. The configuration and
/// the server share the numbers, so a zone has one stand-in in both. Breaks: the port left out, a
/// host shown, an id of a zone read as its name.
#[test]
fn a_text_of_a_server_gives_the_stand_in_of_its_kind() {
    let mut stand_ins = StandIns::default();
    stand_ins.link_zone("marker-id", Some("marker.test"));
    for (named, text, shown) in [
        (
            Named::Address,
            "192.0.2.7:53@marker0",
            "public4-1:53@device-1",
        ),
        (Named::Address, "0.0.0.0/0", "0.0.0.0/0"),
        (Named::Address, "marker", "other"),
        (Named::Destination, "192.0.2.7:853", "public4-1:853"),
        (Named::Destination, "dns.marker.test:443", "host-1:443"),
        (Named::Destination, "dns.marker.test", "host-1"),
        (Named::Destination, "marker:port", "host-2"),
        (Named::Host, "DNS.marker.test.", "host-1"),
        (Named::Zone, "marker-id", "zone-1"),
        (Named::Suffix, "Marker.test.", "zone-1"),
        (Named::Suffix, ".", "."),
        (Named::Suffix, "other.marker.test", "zone-2"),
        (Named::List, "marker-list", "list-1"),
        (Named::Group, "marker-kids", "group-1"),
        (Named::Group, "default", "default"),
        (Named::Device, "marker0", "device-1"),
        (
            Named::Address,
            "[fe80::7%4242]:53",
            "linklocal6-1%device-2:53",
        ),
        (Named::Scope, "4242", "device-2"),
    ] {
        assert_eq!(stand_ins.shown(named, text), shown, "{named:?} {text}");
    }
}

/// A change shows what each file is, its zone and the keys of its settings, and never a path, the name
/// or the number of an entry. A list of settings that the server leaves out stays out. Breaks: the
/// dotted name as it came, an index kept.
#[test]
fn a_change_shows_the_keys_of_the_rows() {
    let mut stand_ins = StandIns::default();
    let mut change = |path: &str, settings: &[&str]| {
        serde_json::to_value(shared_change(
            path,
            Some(settings.iter().copied()),
            &mut stand_ins,
        ))
        .unwrap()
    };
    assert_eq!(
        change(
            "server.toml",
            &[
                "max_retries",
                "marker.secret",
                "max_retries[4242]",
                "forward"
            ]
        ),
        serde_json::json!({"file": "server.toml", "settings": ["max_retries", "other", "other", "forward"]})
    );
    assert_eq!(
        change("zones/marker-lan/zone.toml", &["transfer.allow"]),
        serde_json::json!({"file": "zone.toml", "zone": "zone-1", "settings": ["transfer.allow"]})
    );
    for path in [
        "zones/marker-lan/records.zone",
        "marker.toml",
        "zones/marker",
    ] {
        let shown = change(path, &["marker"]).to_string();
        assert!(!shown.contains("marker"), "{shown}");
    }
    let unread = shared_change("node.toml", None::<[&str; 0]>, &mut stand_ins);
    assert_eq!(
        serde_json::to_value(unread).unwrap(),
        serde_json::json!({"file": "node.toml"})
    );
    for (name, shown) in [
        ("metrics_listen", "metrics_listen"),
        ("max_retries", "max_retries"),
        ("marker", "other"),
        ("metrics_listen[123456789]", "other"),
    ] {
        assert_eq!(shared_setting(name).to_string(), shown);
    }
}
