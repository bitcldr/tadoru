#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use tadoru_core::{PeerName, Route, Target};

use super::*;
use crate::Node;

fn read(text: &str) -> Result<Node, ConfigError> {
    let raw: crate::raw::Node = toml::from_str(text).unwrap();
    Node::validate(raw, Path::new("node.toml"))
}

/// The setting that a refusal of `text` names, and its words with the file and the setting.
fn refused(text: &str) -> (String, String) {
    let error = read(text).expect_err(text);
    (
        error.setting.clone().unwrap_or_default(),
        format!("{error} {error:?}"),
    )
}

/// A node with no proxy setting has no proxy, and the three kinds of the default, which
/// `Routes::direct()` does not hold. Every kind goes direct. Break: default to `Routes::direct()`,
/// or put the forwarders in the default.
#[test]
fn the_default_is_no_proxy_and_three_kinds() {
    let node = read("").unwrap();
    let routes = node.routes();
    assert_eq!(routes.proxy(), None);
    assert_eq!(
        routes.kinds(),
        [
            RequestKind::Blocklists,
            RequestKind::Acme,
            RequestKind::Updates
        ]
    );
    assert!(routes.bypass().is_empty());
    assert_eq!(routes.user(), None);
    assert_ne!(routes, &Routes::direct());
    assert_eq!(routes, Node::default().routes());
    let target = Target::host(PeerName::parse("lists.example").unwrap(), 443);
    for kind in RequestKind::ALL {
        assert_eq!(routes.select(kind, &target), Ok(Route::Direct), "{kind:?}");
    }
    // Written empty, the proxy is none too.
    assert_eq!(read("outbound_proxy = \"\"").unwrap().routes(), routes);
}

/// A proxy is read, with the defaults of the other three settings. Break: refuse a proxy that is
/// not empty.
#[test]
fn a_proxy_is_read() {
    let node = read("outbound_proxy = \"socks5://127.0.0.1:9050\"\n").unwrap();
    assert_eq!(
        node.routes().proxy().map(ToString::to_string).as_deref(),
        Some("socks5://127.0.0.1:9050")
    );
    assert_eq!(node.routes().kinds(), super::DEFAULT_KINDS);
}

/// Each refusal of the form of the proxy names `outbound_proxy`, and holds no byte of the user,
/// the password or the path that the value holds. Break: give a port by default, read a name, or
/// put the value in the refusal.
#[test]
fn a_proxy_that_is_not_an_address_and_a_port_is_refused() {
    for value in [
        "http://proxy.lan:3128",
        "http://USERMARK:PASSMARK@192.0.2.1:3128",
        "socks5://USERMARK@127.0.0.1:9050",
        "http://192.0.2.1:3128/PATHMARK",
        "socks5://127.0.0.1",
        "socks5://127.0.0.1:0",
        "HTTP://192.0.2.1:3128",
        "socks4://192.0.2.1:1080",
        "192.0.2.1:3128",
        "socks5://0.0.0.0:9050",
    ] {
        let (setting, words) = refused(&format!("outbound_proxy = {value:?}"));
        assert_eq!(setting, "outbound_proxy", "{value}");
        for marker in ["USERMARK", "PASSMARK", "PATHMARK", "proxy.lan"] {
            assert!(!words.contains(marker), "{value}: {words}");
        }
    }
}

/// `outbound_proxy_for`: an empty list beside a proxy, an unknown word, a word in upper case and
/// a word twice are refused. An empty list with no proxy carries nothing and passes. Break: drop
/// any one check.
#[test]
fn the_kinds_are_each_word_once() {
    let proxy = "outbound_proxy = \"socks5://127.0.0.1:9050\"\n";
    let (setting, words) = refused(&format!("{proxy}outbound_proxy_for = []"));
    assert_eq!(setting, "outbound_proxy_for");
    assert!(words.contains("carries no request"), "{words}");
    assert!(
        read("outbound_proxy_for = []")
            .unwrap()
            .routes()
            .kinds()
            .is_empty()
    );
    for list in ["[\"dns\"]", "[\"Acme\"]", "[\"acme\", \"acme\"]"] {
        let (setting, _) = refused(&format!("outbound_proxy_for = {list}"));
        assert_eq!(setting, "outbound_proxy_for", "{list}");
    }
    // One entry more than there are words, so the count is what refuses it.
    let many = vec!["\"acme\""; RequestKind::WORDS.len() + 1].join(", ");
    let (setting, words) = refused(&format!("outbound_proxy_for = [{many}]"));
    assert_eq!(setting, "outbound_proxy_for");
    assert!(words.contains("holds 6 entries"), "{words}");
    let signed = read(&format!("{proxy}outbound_proxy_for = [\"sign-in\"]")).unwrap();
    let routes = signed.routes();
    let target = Target::host(PeerName::parse("id.example").unwrap(), 443);
    let through = routes.select(RequestKind::SignIn, &target).unwrap();
    assert!(matches!(through, Route::Proxy { .. }), "{through:?}");
    assert_eq!(
        routes.select(RequestKind::Blocklists, &target),
        Ok(Route::Direct)
    );
    let node = read("outbound_proxy_for = [\"forwarders\", \"acme\"]").unwrap();
    assert_eq!(
        node.routes().kinds(),
        [RequestKind::Forwarders, RequestKind::Acme]
    );
}

/// `outbound_proxy_bypass`: a duplicate after the normal form, a leading dot, a suffix under
/// onion, a subnet with a bit past its prefix and 65 entries are refused. Each entry is kept in
/// its normal form. Break: compare the texts as written, or drop the limit.
#[test]
fn the_bypass_list_holds_each_entry_once_in_its_normal_form() {
    for list in [
        "[\"LAN.\", \"lan\"]",
        "[\"::ffff:10.0.0.0/104\", \"10.0.0.0/8\"]",
        "[\".lan\"]",
        "[\"hidden.onion\"]",
        "[\"10.1.2.3/8\"]",
        "[\"not an entry\"]",
    ] {
        let (setting, _) = refused(&format!("outbound_proxy_bypass = {list}"));
        assert_eq!(setting, "outbound_proxy_bypass", "{list}");
    }
    let many: Vec<String> = (0..=MOST_BYPASS)
        .map(|at| format!("\"h{at}.lan\""))
        .collect();
    let (setting, words) = refused(&format!("outbound_proxy_bypass = [{}]", many.join(", ")));
    assert_eq!(setting, "outbound_proxy_bypass");
    assert!(words.contains("holds 65 entries"), "{words}");
    let node = read("outbound_proxy_bypass = [\"NAS.Lan.\", \"::ffff:10.0.0.0/104\"]").unwrap();
    let written: Vec<String> = node
        .routes()
        .bypass()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(written, ["nas.lan", "10.0.0.0/8"]);
}

/// The user: the bounds of each kind where a proxy is set, and the bounds that both share where
/// none is. No refusal holds the user. Break: check the user against HTTP with no proxy, count
/// characters, or show the user.
#[test]
fn the_user_fits_the_kind_of_its_proxy() {
    let user = |proxy: &str, user: &str| {
        format!("outbound_proxy = {proxy:?}\noutbound_proxy_user = {user:?}\n")
    };
    let http = "http://192.0.2.1:3128";
    let socks = "socks5://127.0.0.1:9050";
    for text in [
        user(http, "US:ERMARK"),
        user(http, "USERMARK\t"),
        user(socks, &format!("USERMARK{}", "a".repeat(248))),
        user(socks, ""),
    ] {
        let (setting, words) = refused(&text);
        assert_eq!(setting, "outbound_proxy_user", "{text}");
        assert!(
            !words.contains("USERMARK") && !words.contains("ERMARK"),
            "{words}"
        );
    }
    // A colon fits SOCKS5.
    assert_eq!(
        read(&user(socks, "us:er")).unwrap().routes().user(),
        Some("us:er")
    );
    // No proxy: the shared bounds alone.
    let node = read("outbound_proxy_user = \"us:er\"").unwrap();
    assert_eq!(node.routes().user(), Some("us:er"));
    assert_eq!(
        refused(&format!("outbound_proxy_user = {:?}", "é".repeat(128))).0,
        "outbound_proxy_user"
    );
    assert_eq!(
        refused("outbound_proxy_user = \"\"").0,
        "outbound_proxy_user"
    );
    let fits = read(&user(http, &format!("{}a", "é".repeat(127)))).unwrap();
    assert_eq!(fits.routes().user().map(str::len), Some(255));
}

/// The four settings written back read to the same routes, the user with them, and an unset user
/// writes no key. `tadoru config show` names an unset user as no user, not a list built into the
/// server. Break: drop a setting from the write-back, or the text of the unset
/// user.
#[test]
fn the_settings_written_back_read_to_the_same_routes() {
    let text = "outbound_proxy = \"http://[2001:db8::1]:3128\"\n\
                outbound_proxy_for = [\"forwarders\", \"blocklists\"]\n\
                outbound_proxy_bypass = [\"Lan.\", \"10.0.0.0/8\"]\n\
                outbound_proxy_user = \"dns\"\n";
    let node = read(text).unwrap();
    let written = crate::raw::Node::from(&node);
    let again = Node::validate(written, Path::new("node.toml")).unwrap();
    assert_eq!(again.routes(), node.routes());
    let unset = crate::raw::Node::from(&Node::default());
    assert_eq!(unset.outbound_proxy_user, None);
    assert_eq!(unset.outbound_proxy.as_deref(), Some(""));
    assert_eq!(
        crate::setting_of("node.toml", "", "outbound_proxy_user").unwrap(),
        "# not set: the proxy is asked for no user"
    );
    assert_eq!(
        crate::setting_of(
            "node.toml",
            "outbound_proxy_user = \"dns\"",
            "outbound_proxy_user"
        )
        .unwrap(),
        "\"dns\""
    );
    assert_eq!(
        crate::setting_of("node.toml", "", "outbound_proxy_for").unwrap(),
        "[\"blocklists\", \"acme\", \"updates\"]"
    );
}
