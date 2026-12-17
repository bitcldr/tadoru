#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::*;

/// The blocking settings of `text`, checked.
fn blocking(text: &str) -> Blocking {
    Blocking::from_text(text, Path::new("blocking.toml")).unwrap()
}

/// The node settings of `text`, checked.
fn node(text: &str) -> Node {
    let raw: crate::raw::Node = toml::from_str(text).unwrap();
    Node::validate(raw, Path::new("node.toml")).unwrap()
}

/// A node whose blocklists go through a SOCKS5 proxy, with `lan` and `10.0.0.0/8` direct.
fn through() -> Node {
    node(
        "outbound_proxy = \"socks5://127.0.0.1:9050\"\noutbound_proxy_bypass = [\"lan\", \
         \"10.0.0.0/8\"]\n",
    )
}

fn ids(list: &[SourceId]) -> Vec<&str> {
    list.iter().map(SourceId::as_str).collect()
}

const HOUSE: &str =
    "[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\nprivate = true\n";

/// What a change gives, for `private`: a new mark, a new private source, a rename, another URL and
/// no revision that runs give it; keeping, taking off, deleting and another key do not. Break: compare
/// the id alone, or the URL alone, or skip the mark of the running source.
#[test]
fn a_private_source_is_given_by_its_id_and_its_url() {
    let plain = blocking("[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\n");
    let house = blocking(HOUSE);
    let direct = Node::default();
    let given = |running: Option<&Blocking>, next: &Blocking| {
        let grants = needed(running.map(|b| (b, &direct)), (next, &direct));
        assert!(grants.proxied().is_empty(), "{grants:?}");
        ids(grants.private()).join(",")
    };
    assert_eq!(given(Some(&plain), &house), "house");
    assert_eq!(given(None, &house), "house");
    assert_eq!(
        given(Some(&blocking("")), &house),
        "house",
        "a new private source"
    );
    let renamed = blocking(&HOUSE.replace("\"house\"", "\"home\""));
    assert_eq!(given(Some(&house), &renamed), "home");
    let moved = blocking(&HOUSE.replace("nas.example", "nas2.example"));
    assert_eq!(given(Some(&house), &moved), "house");

    assert_eq!(given(Some(&house), &house), "");
    assert_eq!(given(Some(&house), &plain), "", "taken off");
    assert_eq!(given(Some(&house), &blocking("")), "", "deleted");
    let refreshed = blocking(&format!("{HOUSE}refresh_hours = 6\n"));
    assert_eq!(given(Some(&house), &refreshed), "", "another key");
}

/// What a change gives, for the proxy: a URL that is not of the catalog, through the proxy, added,
/// moved, or newly routed through the proxy by `node.toml`, gives it; a catalog URL, a host that the
/// bypass sends direct, and a source that already went through the proxy do not. Break: skip the
/// catalog, read the routes of the running side for the next, or leave out the change of the node.
#[test]
fn a_url_through_the_proxy_outside_the_catalog_needs_a_grant() {
    let catalog = crate::catalog::BLOCKLISTS[0].url();
    let listed = blocking(&format!(
        "[[source]]\nid = \"known\"\nurl = \"{catalog}\"\n"
    ));
    let other = blocking("[[source]]\nid = \"other\"\nurl = \"https://lists.example/l.txt\"\n");
    let bypassed = blocking("[[source]]\nid = \"nas\"\nurl = \"https://box.lan/l.txt\"\n");
    let literal = blocking("[[source]]\nid = \"ten\"\nurl = \"https://10.0.0.5:8443/l.txt\"\n");
    let (proxy, direct) = (through(), Node::default());
    let given = |running: Option<(&Blocking, &Node)>, next: (&Blocking, &Node)| {
        let grants = needed(running, next);
        assert!(grants.private().is_empty(), "{grants:?}");
        ids(grants.proxied()).join(",")
    };
    let empty = blocking("");
    assert_eq!(given(Some((&empty, &proxy)), (&other, &proxy)), "other");
    assert_eq!(given(Some((&empty, &proxy)), (&listed, &proxy)), "");
    assert_eq!(given(Some((&empty, &proxy)), (&bypassed, &proxy)), "");
    assert_eq!(given(Some((&empty, &proxy)), (&literal, &proxy)), "");
    assert_eq!(given(Some((&other, &proxy)), (&other, &proxy)), "");
    assert_eq!(given(Some((&empty, &direct)), (&other, &direct)), "");
    // The node routes a source that went direct through the proxy.
    assert_eq!(given(Some((&other, &direct)), (&other, &proxy)), "other");
    let moved = blocking("[[source]]\nid = \"other\"\nurl = \"https://lists.example/m.txt\"\n");
    assert_eq!(given(Some((&other, &proxy)), (&moved, &proxy)), "other");
}

/// The host and the port of a URL, as the fetch splits it. Break: keep the brackets, or read no port.
#[test]
fn the_first_host_reads_as_the_fetch_reads_it() {
    assert_eq!(
        host_and_port("https://a.example/l"),
        Some(("a.example", 443))
    );
    assert_eq!(
        host_and_port("https://a.example:8443?x"),
        Some(("a.example", 8443))
    );
    assert_eq!(host_and_port("https://[::1]:9/l"), Some(("::1", 9)));
    assert_eq!(host_and_port("https://[::1]/l"), Some(("::1", 443)));
    assert_eq!(host_and_port("https://[::1]x/l"), None);
    assert_eq!(host_and_port("https://a.example:x/l"), None);
    assert_eq!(host_and_port("https:///l"), None);
}

/// A `path` source with `private = true` is refused with its words, and `private = false` reads. The
/// key at `false` is left out of a file written back, and `true` is kept. Break: take the key on a
/// path source, or write `private = false` back.
#[test]
fn private_is_for_a_url_source_and_is_written_only_when_true() {
    let refused = Blocking::from_text(
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\nprivate = true\n",
        Path::new("blocking.toml"),
    )
    .expect_err("a path source takes no private");
    assert_eq!(refused.setting.as_deref(), Some("source[0].private"));
    assert!(
        refused
            .to_string()
            .contains("`private` is for a source with a `url`"),
        "{refused}"
    );

    let house = blocking(HOUSE);
    assert!(house.sources()[0].private());
    let plain = blocking(&HOUSE.replace("private = true", "private = false"));
    assert!(!plain.sources()[0].private());
    assert_eq!(
        crate::raw::Blocking::from(&house).source.unwrap()[0].private,
        Some(true)
    );
    assert_eq!(
        crate::raw::Blocking::from(&plain).source.unwrap()[0].private,
        None
    );
    let wrong = Blocking::from_text(
        &HOUSE.replace("private = true", "private = \"yes\""),
        Path::new("blocking.toml"),
    );
    assert!(wrong.is_err(), "a word is not a boolean");
}

/// A change of the proxy, its address or its kind, or a proxy where none ran, gives a grant for each
/// url source through it, catalog or not; the same proxy, and taking it away, give none.
/// Break: leave the proxy out of the comparison.
#[test]
fn moving_the_proxy_under_a_source_needs_a_grant() {
    let catalog = crate::catalog::BLOCKLISTS[0].url();
    let listed = blocking(&format!(
        "[[source]]\nid = \"known\"\nurl = \"{catalog}\"\n"
    ));
    let (here, direct) = (through(), Node::default());
    let elsewhere = node("outbound_proxy = \"socks5://10.0.0.7:22\"\n");
    let http = node("outbound_proxy = \"http://127.0.0.1:9050\"\n");
    let given = |running: (&Blocking, &Node), next: (&Blocking, &Node)| {
        let grants = needed(Some(running), next);
        assert!(
            grants.private().is_empty() && grants.proxied().is_empty(),
            "{grants:?}"
        );
        ids(grants.proxy()).join(",")
    };
    assert_eq!(given((&listed, &here), (&listed, &elsewhere)), "known");
    assert_eq!(given((&listed, &here), (&listed, &http)), "known");
    assert_eq!(given((&listed, &direct), (&listed, &here)), "known");
    assert_eq!(given((&listed, &here), (&listed, &here)), "");
    assert_eq!(given((&listed, &here), (&listed, &direct)), "");
    // A path source goes through no proxy.
    let path = blocking("[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n");
    assert_eq!(given((&path, &here), (&path, &elsewhere)), "");
}

/// The staged way round: send the lists direct, move the proxy while nothing goes
/// through it, then send the lists back. The last step gives the grant `proxy`, catalog or not,
/// because no url fetch of the revision before went through that endpoint. Removing the proxy gives
/// nothing, and a source added through an endpoint that the lists already use gives nothing. Break:
/// compare the proxy settings alone, or count an unused proxy as used.
#[test]
fn a_proxy_that_no_list_used_is_a_new_endpoint() {
    let catalog = crate::catalog::BLOCKLISTS[0].url();
    let listed = blocking(&format!(
        "[[source]]\nid = \"known\"\nurl = \"{catalog}\"\n"
    ));
    let here = node("outbound_proxy = \"socks5://127.0.0.1:9050\"\n");
    let acme_only =
        node("outbound_proxy = \"socks5://127.0.0.1:9050\"\noutbound_proxy_for = [\"acme\"]\n");
    let moved_unused =
        node("outbound_proxy = \"socks5://10.0.0.7:22\"\noutbound_proxy_for = [\"acme\"]\n");
    let moved = node("outbound_proxy = \"socks5://10.0.0.7:22\"\n");
    let proxy_of = |running: (&Blocking, &Node), next: (&Blocking, &Node)| {
        ids(needed(Some(running), next).proxy()).join(",")
    };
    // 1. The lists go direct: nothing.
    assert_eq!(proxy_of((&listed, &here), (&listed, &acme_only)), "");
    // 2. The proxy moves while no list goes through it: nothing.
    assert_eq!(
        proxy_of((&listed, &acme_only), (&listed, &moved_unused)),
        ""
    );
    // 3. The lists take the moved proxy again: the grant.
    assert_eq!(
        proxy_of((&listed, &moved_unused), (&listed, &moved)),
        "known"
    );
    // Removing the proxy gives nothing.
    assert_eq!(proxy_of((&listed, &here), (&listed, &Node::default())), "");
    // Another catalog source through the endpoint that the lists use already gives nothing.
    let more = blocking(&format!(
        "[[source]]\nid = \"known\"\nurl = \"{catalog}\"\n\n[[source]]\nid = \"also\"\nurl = \"{}\"\n",
        crate::catalog::BLOCKLISTS[1].url()
    ));
    assert_eq!(proxy_of((&listed, &here), (&more, &here)), "");
    // No source before, a source after through a proxy that nothing used: the grant.
    assert_eq!(
        proxy_of((&blocking(""), &moved), (&listed, &moved)),
        "known"
    );
}
