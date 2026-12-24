#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use tadoru_core::{Observed, Transport};

fn checked(text: &str) -> Checked {
    from_text(text, Path::new("/etc/tadoru/clients.toml")).unwrap_or_else(|error| panic!("{error}"))
}

/// The client table alone, for a test that asks who a query is.
fn table_of(text: &str) -> Clients {
    checked(text).clients().clone()
}

fn refused(text: &str) -> String {
    from_text(text, Path::new("/etc/tadoru/clients.toml"))
        .expect_err("this file is refused")
        .to_string()
}

/// A query from one address, sent to one of this server's own addresses.
///
/// The port is built rather than written into the text, because a v6 address
/// and a port need brackets and a v4 one does not. Writing `"{address}:53"`
/// read every v6 case here as no address at all.
fn asked(client: &str, arrived_on: &str) -> Observed {
    let address =
        |text: &str, port| std::net::SocketAddr::new(text.parse().expect("an address"), port);
    Observed {
        client: tadoru_core::PeerAddress::new(address(client, 53535)).expect("not mapped"),
        arrived_on: address(arrived_on, 53),
        transport: Transport::Udp,
    }
}

/// What the table answers, as the name rather than the number, because the
/// number is a place in a table this test does not write.
fn who(table: &Clients, observed: &Observed) -> String {
    table
        .name(table.of(observed))
        .expect("an id from this table has a name")
        .to_string()
}

const THREE: &str = r#"
[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]

[[client]]
name = "guest-network"
subnets = ["192.168.20.0/24", "2001:db8:20::/64"]

[[client]]
name = "iot"
arrived_on = ["10.0.5.53"]
"#;

#[test]
fn each_selector_matches_what_it_says() {
    let table = table_of(THREE);
    assert_eq!(
        who(&table, &asked("192.168.1.42", "10.0.0.53")),
        "kids-tablet"
    );
    assert_eq!(
        who(&table, &asked("192.168.20.7", "10.0.0.53")),
        "guest-network"
    );
    assert_eq!(
        who(&table, &asked("2001:db8:20::7", "10.0.0.53")),
        "guest-network"
    );
    assert_eq!(who(&table, &asked("10.9.9.9", "10.0.5.53")), "iot");
}

/// An exact address wins over a subnet that holds it, and a subnet wins over
/// the listening address.
#[test]
fn the_order_is_exact_then_subnet_then_arrived_on() {
    let table = table_of(
        r#"
[[client]]
name = "the-machine"
addresses = ["192.168.1.42"]

[[client]]
name = "the-link"
subnets = ["192.168.1.0/24"]

[[client]]
name = "the-listener"
arrived_on = ["10.0.5.53"]
"#,
    );
    assert_eq!(
        who(&table, &asked("192.168.1.42", "10.0.5.53")),
        "the-machine"
    );
    assert_eq!(who(&table, &asked("192.168.1.43", "10.0.5.53")), "the-link");
    assert_eq!(who(&table, &asked("10.1.1.1", "10.0.5.53")), "the-listener");
    assert_eq!(who(&table, &asked("10.1.1.1", "10.0.0.53")), "default");
}

#[test]
fn the_longest_prefix_wins_whichever_order_the_file_names_them() {
    let wide_first = table_of(
        r#"
[[client]]
name = "wide"
subnets = ["10.0.0.0/24"]

[[client]]
name = "narrow"
subnets = ["10.0.0.16/28"]
"#,
    );
    let narrow_first = table_of(
        r#"
[[client]]
name = "narrow"
subnets = ["10.0.0.16/28"]

[[client]]
name = "wide"
subnets = ["10.0.0.0/24"]
"#,
    );
    for table in [&wide_first, &narrow_first] {
        assert_eq!(who(table, &asked("10.0.0.17", "10.0.5.53")), "narrow");
        assert_eq!(who(table, &asked("10.0.0.99", "10.0.5.53")), "wide");
    }
}

/// Two revisions with the blocks swapped answer the same client for the same
/// query. This is the property the fixed order is for.
#[test]
fn the_order_of_the_file_changes_nothing() {
    let one = table_of(THREE);
    let other = table_of(
        r#"
[[client]]
name = "iot"
arrived_on = ["10.0.5.53"]

[[client]]
name = "guest-network"
subnets = ["192.168.20.0/24", "2001:db8:20::/64"]

[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]
"#,
    );
    for query in [
        asked("192.168.1.42", "10.0.5.53"),
        asked("192.168.20.7", "10.0.5.53"),
        asked("10.9.9.9", "10.0.5.53"),
        asked("10.9.9.9", "10.0.0.53"),
    ] {
        assert_eq!(who(&one, &query), who(&other, &query), "{query:?}");
    }
}

/// Every unmatched query is the `default` client, including one from a family
/// the file never mentions.
#[test]
fn an_unmatched_query_is_the_default_client() {
    let table = table_of(THREE);
    assert_eq!(
        table.of(&asked("203.0.113.7", "10.0.0.53")),
        ClientId::FALLBACK
    );
    assert_eq!(
        who(&table, &asked("2001:db8:99::1", "10.0.0.53")),
        "default",
        "a v6 client where the file names one v6 prefix and it is not this one"
    );
    assert_eq!(table.declared(), 3);
}

/// A file that is not there, and a file with no client in it, are both the
/// `default` client alone.
#[test]
fn no_clients_is_the_default_client_alone() {
    let empty = table_of("");
    assert_eq!(empty, Clients::default());
    assert_eq!(empty.declared(), 0);
    assert_eq!(
        empty.name(ClientId::FALLBACK).map(ClientName::as_str),
        Some("default")
    );
    assert_eq!(
        empty.of(&asked("192.168.1.42", "10.0.5.53")),
        ClientId::FALLBACK
    );

    let dir = tempfile::tempdir().unwrap();
    let missing = read(&dir.path().join(FILE)).expect("an absent file is not an error");
    assert_eq!(missing, Checked::default());
}

/// An IPv6 privacy address changes every day and keeps its prefix, so the
/// `/64` is what catches the same link tomorrow. It is the link rather than
/// the device, which is why both addresses land on one client.
#[test]
fn two_addresses_from_one_prefix_are_one_client() {
    let table = table_of(
        r#"
[[client]]
name = "guest-network"
subnets = ["2001:db8:20::/64"]
"#,
    );
    assert_eq!(
        who(&table, &asked("2001:db8:20::dead:beef", "10.0.5.53")),
        "guest-network"
    );
    assert_eq!(
        who(&table, &asked("2001:db8:20::1234:5678", "10.0.5.53")),
        "guest-network"
    );
}

/// The ids number the file in the order it was written, after `default`.
///
/// So an id means a position in one revision's table and nothing outside it, which
/// is why the query log carries the name. An id past the end of a table is
/// `tadoru-core`'s own test, because only that crate can build one.
#[test]
fn the_ids_number_the_file_in_order_after_default() {
    let table = table_of(THREE);
    assert_eq!(
        table
            .names()
            .iter()
            .map(ClientName::as_str)
            .collect::<Vec<_>>(),
        vec!["default", "kids-tablet", "guest-network", "iot"]
    );
    assert_eq!(table.declared(), 3);
}

#[test]
fn two_clients_naming_one_address_is_refused_and_names_both() {
    let said = refused(
        r#"
[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]

[[client]]
name = "the-television"
addresses = ["192.168.1.42"]
"#,
    );
    assert!(said.contains("kids-tablet"), "{said}");
    assert!(said.contains("the-television"), "{said}");
    assert!(said.contains("192.168.1.42"), "{said}");
}

/// Canonically equal rather than equal as text. `IpNet` refuses an address
/// with a bit outside its prefix, so two readable spellings of one range are
/// already one value.
#[test]
fn two_clients_naming_one_subnet_is_refused_and_names_both() {
    let said = refused(
        r#"
[[client]]
name = "guest-network"
subnets = ["192.168.20.0/24"]

[[client]]
name = "the-office"
subnets = ["192.168.20.0/24"]
"#,
    );
    assert!(said.contains("guest-network"), "{said}");
    assert!(said.contains("the-office"), "{said}");

    // Named so that the message cannot pass the test with its own words: every
    // collision message holds "one query is one client", so a client called `one`
    // proved nothing. Found by review.
    let bare = refused(
        r#"
[[client]]
name = "printer"
subnets = ["10.0.0.1"]

[[client]]
name = "scanner"
subnets = ["10.0.0.1/32"]
"#,
    );
    assert!(bare.contains("client printer"), "{bare}");
    assert!(bare.contains("client scanner"), "{bare}");
}

#[test]
fn two_clients_naming_one_arrived_on_address_is_refused_and_names_both() {
    let said = refused(
        r#"
[[client]]
name = "iot"
arrived_on = ["10.0.5.53"]

[[client]]
name = "cameras"
arrived_on = ["10.0.5.53"]
"#,
    );
    assert!(said.contains("iot"), "{said}");
    assert!(said.contains("cameras"), "{said}");
    assert!(said.contains("10.0.5.53"), "{said}");
}

/// `10.0.0.1` and `10.0.0.1/32` are one address written twice. Both orders,
/// because the check that catches one order and not the other is the version
/// this test exists to refuse.
#[test]
fn an_address_that_is_also_a_whole_subnet_is_refused_and_names_both() {
    let subnet_second = refused(
        r#"
[[client]]
name = "the-machine"
addresses = ["10.0.0.1"]

[[client]]
name = "the-range"
subnets = ["10.0.0.1/32"]
"#,
    );
    assert!(subnet_second.contains("the-machine"), "{subnet_second}");
    assert!(subnet_second.contains("the-range"), "{subnet_second}");

    let subnet_first = refused(
        r#"
[[client]]
name = "the-range"
subnets = ["10.0.0.1/32"]

[[client]]
name = "the-machine"
addresses = ["10.0.0.1"]
"#,
    );
    assert!(subnet_first.contains("the-machine"), "{subnet_first}");
    assert!(subnet_first.contains("the-range"), "{subnet_first}");

    // One client naming it both ways is the same ambiguity with one name in it.
    let itself = refused(
        r#"
[[client]]
name = "the-machine"
addresses = ["10.0.0.1"]
subnets = ["10.0.0.1/32"]
"#,
    );
    assert!(itself.contains("the-machine"), "{itself}");
    assert!(itself.contains("written twice"), "{itself}");
}

#[test]
fn one_name_twice_is_refused() {
    let said = refused(
        r#"
[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]

[[client]]
name = "kids-tablet"
addresses = ["192.168.1.43"]
"#,
    );
    assert!(said.contains("kids-tablet"), "{said}");
    assert!(said.contains("twice"), "{said}");
}

#[test]
fn a_client_called_default_is_refused() {
    let said = refused(
        r#"
[[client]]
name = "default"
addresses = ["192.168.1.42"]
"#,
    );
    assert!(said.contains("default"), "{said}");
    assert!(said.contains("a name of its own"), "{said}");
}

/// A `/0` matches every address of its family, so it hides every `arrived_on`
/// selector, and "every client" is what `default` already means.
#[test]
fn a_zero_prefix_subnet_is_refused() {
    for text in [
        "[[client]]\nname = \"everybody\"\nsubnets = [\"0.0.0.0/0\"]\n",
        "[[client]]\nname = \"everybody\"\nsubnets = [\"::/0\"]\n",
    ] {
        let said = refused(text);
        assert!(said.contains("everybody"), "{said}");
        assert!(said.contains("default client"), "{said}");
    }
}

/// A link-local address is ambiguous without a zone, and this server compares
/// the address without one. Every selector refuses it, because the reason is
/// the same in all three.
#[test]
fn a_link_local_address_is_refused_in_every_selector() {
    for (setting, text) in [
        ("arrived_on", "arrived_on = [\"fe80::1\"]"),
        ("addresses", "addresses = [\"fe80::1\"]"),
        ("subnets", "subnets = [\"fe80::/64\"]"),
    ] {
        let said = refused(&format!("[[client]]\nname = \"local\"\n{text}\n"));
        assert!(said.contains("link-local"), "{setting}: {said}");
        assert!(said.contains(setting), "{setting}: {said}");
    }

    // An IPv4 link-local address has no zone anywhere, so it names one machine
    // the way any other address does.
    let fine = table_of("[[client]]\nname = \"local\"\naddresses = [\"169.254.1.1\"]\n");
    assert_eq!(who(&fine, &asked("169.254.1.1", "10.0.5.53")), "local");
}

/// A prefix wider than `fe80::/10` holds every link-local address while its own
/// network address is not one. The version that checked the network address
/// alone accepted `fe00::/8` and then matched `fe80::1` with it.
#[test]
fn a_subnet_that_holds_the_link_local_range_is_refused() {
    for wide in ["fe00::/8", "fe00::/7", "fc00::/6"] {
        let said = refused(&format!(
            "[[client]]\nname = \"wide\"\nsubnets = [\"{wide}\"]\n"
        ));
        assert!(said.contains("fe80::/10"), "{wide}: {said}");
        assert!(said.contains("client wide"), "{wide}: {said}");
    }

    // A unique local prefix holds no link-local address, so it stays a subnet an
    // operator can name.
    let fine = table_of("[[client]]\nname = \"inside\"\nsubnets = [\"fd00::/8\"]\n");
    assert_eq!(who(&fine, &asked("fd00::1", "10.0.5.53")), "inside");
}

/// One client that names one selector twice is one block to fix, and the message
/// says so. A version of this named the other client `default`, because the name
/// of the client being read was not in the table yet.
#[test]
fn one_client_naming_one_selector_twice_is_refused_and_names_it_once() {
    for text in [
        "addresses = [\"10.0.0.1\", \"10.0.0.1\"]",
        "subnets = [\"10.0.0.0/24\", \"10.0.0.0/24\"]",
        "arrived_on = [\"10.0.5.53\", \"10.0.5.53\"]",
    ] {
        let said = refused(&format!("[[client]]\nname = \"iot\"\n{text}\n"));
        assert!(said.contains("the client iot"), "{text}: {said}");
        assert!(said.contains("twice"), "{text}: {said}");
        assert!(!said.contains("default"), "{text}: {said}");
    }
}

/// A client with no selector can never match, so the file says something it
/// cannot mean.
#[test]
fn a_client_with_no_selector_is_refused() {
    let said = refused("[[client]]\nname = \"nobody\"\n");
    assert!(said.contains("nobody"), "{said}");
    assert!(said.contains("no selector"), "{said}");
}

#[test]
fn a_name_that_is_not_a_name_is_refused_and_says_why() {
    let said = refused("[[client]]\nname = \"Kids Tablet\"\naddresses = [\"10.0.0.1\"]\n");
    assert!(said.contains("Kids Tablet"), "{said}");
    assert!(said.contains("lower case"), "{said}");
}

/// A prefix under `addresses` is a key mistake rather than a range, and the
/// message says which key it belongs under.
#[test]
fn a_subnet_under_addresses_is_refused() {
    let said = refused("[[client]]\nname = \"one\"\naddresses = [\"10.0.0.0/24\"]\n");
    assert!(said.contains("subnets"), "{said}");
}

#[test]
fn a_key_this_build_does_not_know_is_refused() {
    let said = refused("[[client]]\nname = \"one\"\nmac = [\"00:11:22:33:44:55\"]\n");
    assert!(said.contains("mac"), "{said}");
}

#[test]
fn the_counts_are_bounded_and_the_refusal_says_the_limit() {
    let mut text = String::new();
    for at in 0..=MAX_CLIENTS {
        text.push_str(&format!(
            "[[client]]\nname = \"c{at}\"\naddresses = [\"10.1.{}.{}\"]\n",
            at / 256,
            at % 256
        ));
    }
    let said = refused(&text);
    assert!(said.contains(&MAX_CLIENTS.to_string()), "{said}");

    let mut one = String::from("[[client]]\nname = \"many\"\naddresses = [\n");
    for at in 0..=MAX_SELECTORS {
        one.push_str(&format!("  \"10.2.{}.{}\",\n", at / 256, at % 256));
    }
    one.push_str("]\n");
    let said = refused(&one);
    assert!(said.contains(&MAX_SELECTORS.to_string()), "{said}");
    assert!(said.contains("many"), "{said}");
}

/// The three selectors of one client, which is the ordinary case and not a
/// collision: nothing here matches one query at one rank.
#[test]
fn one_client_can_name_all_three_kinds() {
    let table = table_of(
        r#"
[[client]]
name = "the-office"
addresses = ["192.168.5.10"]
subnets = ["192.168.6.0/24"]
arrived_on = ["10.0.6.53"]
"#,
    );
    assert_eq!(
        who(&table, &asked("192.168.5.10", "10.0.0.53")),
        "the-office"
    );
    assert_eq!(
        who(&table, &asked("192.168.6.9", "10.0.0.53")),
        "the-office"
    );
    assert_eq!(
        who(&table, &asked("203.0.113.1", "10.0.6.53")),
        "the-office"
    );
}

/// One name as a blocklist key, for a test that asks what a group's entries decide.
fn key(text: &str) -> blocklist::Key {
    blocklist::Key::from(&blocklist::Name::new(text.as_bytes()).expect("a name"))
}

/// Which group the client that sent this query is in, by name.
///
/// Through a query rather than through an index, because an index is not a
/// [`ClientId`] outside `core` and a test must not need it to be.
fn group_of(checked: &Checked, observed: &Observed) -> String {
    let table = checked.clients();
    let group = table
        .group_of(table.of(observed))
        .expect("an id from this table has a group");
    checked
        .group(group)
        .expect("a group id from this file resolves")
        .name
        .to_string()
}

const HOUSE: &str = r#"
[[group]]
name = "kids"
sources = ["hagezi-pro", "oisd-big"]
block = ["games.example.net"]
allow = ["school.example.org"]
mode = "nxdomain"

[[group]]
name = "grown-ups"
sources = "all"

[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]
group = "kids"

[[client]]
name = "desk"
addresses = ["192.168.1.10"]
"#;

/// A file with groups in it, read whole: the values, the order, and the joins.
#[test]
fn a_group_is_read_with_its_sources_entries_and_mode() {
    let file = checked(HOUSE);
    // `default` is first whatever the file says, because `GroupId::DEFAULT` is zero.
    let names: Vec<&str> = file.groups().iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["default", "kids", "grown-ups"]);

    let kids = &file.groups()[1];
    assert_eq!(
        kids.sources,
        Selection::Only(vec![
            SourceId::new("hagezi-pro").expect("an id"),
            SourceId::new("oisd-big").expect("an id"),
        ])
    );
    assert!(kids.blocking);
    assert_eq!(kids.blocked, Some(Blocked::NxDomain));
    // Subtree, the same as a baseline entry.
    assert!(matches!(
        kids.entries
            .decide(blocklist::Origin::Group, &key("play.games.example.net")),
        blocklist::Decision::Blocked(_)
    ));
    assert!(matches!(
        kids.entries
            .decide(blocklist::Origin::Group, &key("mail.school.example.org")),
        blocklist::Decision::Allowed(_)
    ));

    let grown_ups = &file.groups()[2];
    assert_eq!(grown_ups.sources, Selection::AllEnabled);
    assert!(grown_ups.entries.is_empty());
    // No `mode` key, so `blocking.toml` answers for this group.
    assert_eq!(grown_ups.blocked, None);

    assert_eq!(group_of(&file, &asked("192.168.1.42", "10.0.0.53")), "kids");
    assert_eq!(
        group_of(&file, &asked("192.168.1.10", "10.0.0.53")),
        "default"
    );
}

/// A file with no `[[group]]` still has one, and every client is in it.
#[test]
fn no_group_is_the_default_group_alone() {
    let file = checked(THREE);
    assert_eq!(file.groups().len(), 1);
    let only = &file.groups()[0];
    assert_eq!(only.name.as_str(), "default");
    assert_eq!(only.sources, Selection::AllEnabled);
    assert!(only.blocking);
    assert_eq!(only.blocked, None);
    assert_eq!(
        group_of(&file, &asked("192.168.1.42", "10.0.0.53")),
        "default"
    );
}

/// `default` is a name a file can declare, and declaring it changes the group every
/// unnamed client is already in rather than adding a second one.
#[test]
fn declaring_default_replaces_the_group_every_client_starts_in() {
    let file = checked(
        r#"
[[group]]
name = "default"
sources = ["oisd-big"]
blocking = false

[[client]]
name = "desk"
addresses = ["192.168.1.10"]
"#,
    );
    assert_eq!(file.groups().len(), 1);
    let only = &file.groups()[0];
    assert_eq!(only.name.as_str(), "default");
    assert_eq!(
        only.sources,
        Selection::Only(vec![SourceId::new("oisd-big").expect("an id")])
    );
    assert!(!only.blocking);
    assert_eq!(
        group_of(&file, &asked("192.168.1.10", "10.0.0.53")),
        "default"
    );
}

/// `blocking = false` is a group that tests nothing at all, sources and entries
/// included. The values stay readable, because the operator wrote them and turning
/// the group back on must not need them typed again.
#[test]
fn blocking_false_keeps_the_lists_it_is_not_using() {
    let file = checked(
        r#"
[[group]]
name = "off"
sources = "all"
blocking = false
block = ["games.example.net"]
"#,
    );
    let off = &file.groups()[1];
    assert!(!off.blocking);
    assert_eq!(off.entries.block_rules(), 1);
}

#[test]
fn a_group_with_no_sources_key_is_refused() {
    let said = refused("[[group]]\nname = \"kids\"\n");
    assert!(said.contains("sources"), "{said}");
    assert!(said.contains("kids"), "{said}");
    assert!(said.contains("all"), "{said}");
}

#[test]
fn a_sources_word_that_is_not_all_is_refused() {
    let said = refused("[[group]]\nname = \"kids\"\nsources = \"none\"\n");
    assert!(said.contains("none"), "{said}");
    assert!(said.contains("all"), "{said}");
}

#[test]
fn a_group_declared_twice_is_refused() {
    let text = "[[group]]\nname = \"kids\"\nsources = \"all\"\n\
                [[group]]\nname = \"kids\"\nsources = \"all\"\n";
    let said = refused(text);
    assert!(said.contains("kids"), "{said}");
    assert!(said.contains("twice"), "{said}");
}

/// `default` twice is the same refusal, and the first one is not the file's.
#[test]
fn default_declared_twice_is_refused() {
    let text = "[[group]]\nname = \"default\"\nsources = \"all\"\n\
                [[group]]\nname = \"default\"\nsources = \"all\"\n";
    let said = refused(text);
    assert!(said.contains("default"), "{said}");
    assert!(said.contains("twice"), "{said}");
}

#[test]
fn a_source_named_twice_in_one_group_is_refused() {
    let said = refused("[[group]]\nname = \"kids\"\nsources = [\"oisd-big\", \"oisd-big\"]\n");
    assert!(said.contains("oisd-big"), "{said}");
    assert!(said.contains("kids"), "{said}");
}

#[test]
fn a_group_name_that_is_not_a_name_is_refused() {
    let said = refused("[[group]]\nname = \"Kids Tablet\"\nsources = \"all\"\n");
    assert!(said.contains("Kids Tablet"), "{said}");
}

/// A client cannot join a group this file does not declare. The two live in one
/// file, so nothing else can supply it and a typo has to be refused here.
#[test]
fn a_client_in_a_group_nobody_declared_is_refused() {
    let said =
        refused("[[client]]\nname = \"desk\"\naddresses = [\"192.168.1.10\"]\ngroup = \"kids\"\n");
    assert!(said.contains("kids"), "{said}");
    assert!(said.contains("desk"), "{said}");
}

/// `group = "default"` names the group every client is in already, and it is
/// accepted: an operator writing it on every client says what is true.
#[test]
fn a_client_can_name_the_default_group() {
    let file = checked(
        "[[client]]\nname = \"desk\"\naddresses = [\"192.168.1.10\"]\ngroup = \"default\"\n",
    );
    assert_eq!(
        group_of(&file, &asked("192.168.1.10", "10.0.0.53")),
        "default"
    );
}

/// A group's `mode` is read by the same code as `blocking.toml`, and a failure has to
/// say which group as well as which key.
#[test]
fn a_bad_mode_names_the_group_and_the_key() {
    let said = refused("[[group]]\nname = \"kids\"\nsources = \"all\"\nmode = \"maybe\"\n");
    assert!(said.contains("group.kids.mode"), "{said}");
    assert!(said.contains("maybe"), "{said}");
}

/// A group's `private_relay` is read by the same code as `blocking.toml`, and its refusal names
/// the group: one group's setting is a different setting from another's.
#[test]
fn a_bad_private_relay_word_names_the_group_and_the_key() {
    let said =
        refused("[[group]]\nname = \"kids\"\nsources = \"all\"\nprivate_relay = \"never\"\n");
    assert!(said.contains("group.kids.private_relay"), "{said}");
    assert!(said.contains("never"), "{said}");
}

/// Both built-in settings are absent on a group that writes neither, and each carries the
/// group's own answer where it wrote one. Absent is what takes the `blocking.toml` answer, so
/// the difference between absent and `false` is the whole point.
#[test]
fn a_group_can_write_the_built_in_settings() {
    let file = checked(
        r#"
[[group]]
name = "firefox"
sources = "all"
canary = false
private_relay = "block"

[[group]]
name = "rest"
sources = "all"
"#,
    );
    assert_eq!(file.groups()[1].canary, Some(false));
    assert_eq!(file.groups()[1].private_relay_blocked, Some(true));
    assert_eq!(file.groups()[2].canary, None, "a group that wrote neither");
    assert_eq!(file.groups()[2].private_relay_blocked, None);
    assert_eq!(
        file.groups()[0].canary,
        None,
        "the default group wrote neither either"
    );
}

#[test]
fn a_group_block_address_is_read_per_family() {
    let file = checked(
        r#"
[[group]]
name = "kids"
sources = "all"
mode = "address"
block_v4 = "10.0.0.1"
block_v6 = "fd00::1"
"#,
    );
    assert_eq!(
        file.groups()[1].blocked,
        Some(Blocked::Both(
            "10.0.0.1".parse().expect("a v4 address"),
            "fd00::1".parse().expect("a v6 address")
        ))
    );
}

#[test]
fn the_group_counts_are_bounded_and_the_refusal_says_the_limit() {
    let mut text = String::new();
    for at in 0..=MAX_GROUPS {
        text.push_str(&format!("[[group]]\nname = \"g{at}\"\nsources = \"all\"\n"));
    }
    let said = refused(&text);
    assert!(said.contains(&MAX_GROUPS.to_string()), "{said}");

    let mut one = String::from("[[group]]\nname = \"wide\"\nsources = \"all\"\nblock = [\n");
    for at in 0..=MAX_GROUP_ENTRIES {
        one.push_str(&format!("  \"n{at}.example.net\",\n"));
    }
    one.push_str("]\n");
    let said = refused(&one);
    assert!(said.contains(&MAX_GROUP_ENTRIES.to_string()), "{said}");
    assert!(said.contains("wide"), "{said}");
}

/// A group naming more sources than `blocking.toml` can hold is refused here,
/// because a list that long cannot be satisfied by any file.
#[test]
fn a_group_naming_too_many_sources_is_refused() {
    let mut text = String::from("[[group]]\nname = \"wide\"\nsources = [\n");
    for at in 0..=crate::blocking::MAX_SOURCES {
        text.push_str(&format!("  \"s{at}\",\n"));
    }
    text.push_str("]\n");
    let said = refused(&text);
    assert!(
        said.contains(&crate::blocking::MAX_SOURCES.to_string()),
        "{said}"
    );
}

/// A source id this file names and `blocking.toml` does not is accepted here. One
/// file at a time, and the generation check is what has both files in front of it.
#[test]
fn a_source_this_file_cannot_see_is_not_refused_here() {
    let file = checked("[[group]]\nname = \"kids\"\nsources = [\"nothing-declares-me\"]\n");
    assert_eq!(
        file.groups()[1].sources,
        Selection::Only(vec![SourceId::new("nothing-declares-me").expect("an id")])
    );
}

/// `default` is index zero even when the file writes it last. The order of the file
/// changes which position each named group gets and not which id is the default.
#[test]
fn declaring_default_last_keeps_it_at_index_zero() {
    let file = checked(
        r#"
[[group]]
name = "kids"
sources = "all"

[[group]]
name = "default"
sources = ["oisd-big"]
"#,
    );
    let names: Vec<&str> = file.groups().iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["default", "kids"]);
    assert_eq!(
        file.group(GroupId::DEFAULT).expect("index zero").sources,
        Selection::Only(vec![SourceId::new("oisd-big").expect("an id")]),
        "the file's own default replaced the one nobody wrote"
    );
}

/// `sources = []` is no sources, not every source. An empty list is a list.
#[test]
fn an_empty_sources_list_is_no_sources() {
    let file = checked("[[group]]\nname = \"quiet\"\nsources = []\n");
    assert_eq!(file.groups()[1].sources, Selection::Only(vec![]));
}

/// One `Rules` per group, so `allow` beats `block` inside the group without a
/// second pass over a second value.
#[test]
fn an_allowed_name_beats_a_blocked_one_in_one_group() {
    let file = checked(
        r#"
[[group]]
name = "kids"
sources = "all"
block = ["example.net"]
allow = ["school.example.net"]
"#,
    );
    let entries = &file.groups()[1].entries;
    assert!(matches!(
        entries.decide(blocklist::Origin::Group, &key("ads.example.net")),
        blocklist::Decision::Blocked(_)
    ));
    assert!(matches!(
        entries.decide(blocklist::Origin::Group, &key("mail.school.example.net")),
        blocklist::Decision::Allowed(_)
    ));
}

/// The limits accept what they say. A bound tested only from above passes while it
/// refuses one item too early, and an operator meets that as a file that cannot say
/// what the manual says it can.
#[test]
fn the_group_limits_accept_exactly_what_they_say() {
    // One less than the limit, because `default` is the group at index zero and it
    // counts.
    let mut text = String::new();
    for at in 1..MAX_GROUPS {
        text.push_str(&format!("[[group]]\nname = \"g{at}\"\nsources = \"all\"\n"));
    }
    assert_eq!(checked(&text).groups().len(), MAX_GROUPS);

    let mut wide = String::from("[[group]]\nname = \"wide\"\nsources = [\n");
    for at in 0..crate::blocking::MAX_SOURCES {
        wide.push_str(&format!("  \"s{at}\",\n"));
    }
    wide.push_str("]\n");
    assert!(matches!(
        checked(&wide).groups()[1].sources,
        Selection::Only(ref ids) if ids.len() == crate::blocking::MAX_SOURCES
    ));

    let mut long = String::from("[[group]]\nname = \"long\"\nsources = \"all\"\nblock = [\n");
    for at in 0..MAX_GROUP_ENTRIES {
        long.push_str(&format!("  \"n{at}.example.net\",\n"));
    }
    long.push_str("]\n");
    assert!(matches!(
        checked(&long).groups()[1]
            .entries
            .decide(blocklist::Origin::Group, &key("n7.example.net")),
        blocklist::Decision::Blocked(_)
    ));
}

/// A group states its whole blocked answer or none of it, so an address with no
/// `mode` is refused. The message names a key the file can write rather than the
/// `zero` the shared check reads an absent `mode` as.
#[test]
fn a_group_address_with_no_mode_is_refused_and_says_what_to_write() {
    let said = refused("[[group]]\nname = \"kids\"\nsources = \"all\"\nblock_v4 = \"10.0.0.1\"\n");
    assert!(said.contains("group.kids.mode"), "{said}");
    assert!(said.contains("mode = \"address\""), "{said}");
    assert!(!said.contains("zero"), "{said}");
}

/// Every error the shared check can give a group comes back with the group in the
/// setting path, not only the wrong mode word.
#[test]
fn every_group_address_refusal_names_the_group() {
    let head = "[[group]]\nname = \"kids\"\nsources = \"all\"\n";
    for (text, key, wanted) in [
        (
            format!("{head}mode = \"address\"\n"),
            "group.kids.mode",
            "block_v4",
        ),
        (
            format!("{head}mode = \"zero\"\nblock_v4 = \"10.0.0.1\"\n"),
            "group.kids.mode",
            "only answered where",
        ),
        (
            format!("{head}mode = \"address\"\nblock_v4 = \"fd00::1\"\n"),
            "group.kids.block_v4",
            "IPv6 address",
        ),
        (
            format!("{head}mode = \"address\"\nblock_v6 = \"10.0.0.1\"\n"),
            "group.kids.block_v6",
            "IPv4 address",
        ),
        (
            format!("{head}mode = \"address\"\nblock_v4 = \"nonsense\"\n"),
            "group.kids.block_v4",
            "not an address",
        ),
    ] {
        let said = refused(&text);
        assert!(said.contains(key), "{said}");
        assert!(said.contains(wanted), "{said}");
    }
}

/// A client whose `group` is not a group name is refused with the client in it. The
/// text alone says which word is wrong and not which row to fix.
#[test]
fn a_client_naming_a_group_that_is_not_a_name_says_which_client() {
    let said = refused(
        "[[client]]\nname = \"desk\"\naddresses = [\"192.168.1.10\"]\ngroup = \"NOT A NAME\"\n",
    );
    assert!(said.contains("desk"), "{said}");
    assert!(said.contains("NOT A NAME"), "{said}");
}
