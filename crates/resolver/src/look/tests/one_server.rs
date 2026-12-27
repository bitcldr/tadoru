//! Which addresses are of one server of the parent, on a host with IPv4 alone.

use super::*;

/// The look at the parent of `apex`, where `test` holds `records`. The root names `of_root`, and the
/// servers `of_test` are those of `test`.
async fn look_at(
    apex: &str,
    of_root: &[&str],
    of_test: &[&str],
    records: Vec<Record<'static>>,
) -> ParentServers {
    let names = of_root.iter().map(|text| ns(".", text)).collect();
    let root = Server::default()
        .holds(".", names)
        .refers("test", &[("ns.test", &[v4(2)])]);
    let mut held: Vec<_> = of_test.iter().map(|text| ns("test", text)).collect();
    held.extend([address("ns.test", v4(2)), address("r.test", v4(1))]);
    held.extend(records);
    let test = Server::default().holds("test", held);
    let mut namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root)),
        (vec![v4(2), v4(4)], Some(test)),
    ])
    .await;
    let walk = namespace.walk.clone().with_hints(vec![v4(1), v6(9)]);
    namespace.walk = walk.with_family(Family::Disabled);
    namespace.look(apex).await.expect("a parent")
}

fn of_parent(found: &ParentServers) -> Vec<(String, Option<IpAddr>, Unasked)> {
    let mut parent = found.clone();
    parent.missing.retain(|one| !one.is_above);
    lacking(&parent)
}

/// A server that has IPv6 alone lacks for the family, and it has an address. One with no address at all
/// lacks that.
/// Break: a server with no address to ask has no address.
#[tokio::test]
async fn a_server_of_another_family_has_an_address() {
    let records = vec![address("six.test", v6(6))];
    let found = look_at(
        "example.test",
        &["r.test"],
        &["ns.test", "six.test"],
        records,
    )
    .await;
    let six = ("six.test".to_owned(), Some(v6(6)), Unasked::Family);
    assert_eq!(of_parent(&found), [six]);
    let found = look_at(
        "example.test",
        &["r.test"],
        &["ns.test", "none.test"],
        vec![],
    )
    .await;
    let none = ("none.test".to_owned(), None, Unasked::NoAddress);
    assert_eq!(of_parent(&found), [none]);
}

/// Two names have one IPv6 address, and one of them has an IPv4 address too. What that one says there is
/// nothing that the other one said, in the parent and in the zone above.
/// Breaks: a gap of a name goes by its address, in the parent or above it.
#[tokio::test]
async fn an_address_that_two_names_have_credits_neither_for_the_other() {
    let records = vec![
        address("r.test", v6(1)),
        address("s.test", v6(1)),
        address("ns.test", v6(2)),
        address("six.test", v6(2)),
    ];
    let names = (&["r.test", "s.test"], &["ns.test", "six.test"]);
    let found = look_at("example.test", names.0, names.1, records).await;
    let beside = |server| found.beside(parent_gap(&found, server, v6(2)));
    assert_eq!(beside("ns.test"), [v4(2)].into());
    assert!(beside("six.test").is_empty());
    let above = |server| {
        let mut gaps = (found.missing.iter())
            .filter(|one| one.is_above && one.server == name(server))
            .map(|one| (one.address, one.why, one.has_answered));
        (gaps.next(), gaps.next())
    };
    let six = |has_answered| (Some((Some(v6(1)), Unasked::Family, has_answered)), None);
    assert_eq!(above("r.test"), six(true));
    assert_eq!(above("s.test"), six(false));
}

/// An address that was asked and that no route reaches lacks for each name that has it, and each name
/// goes by its own addresses.
/// Break: it lacks for the first name alone.
#[test]
fn an_asked_address_lacks_for_each_name_that_has_it() {
    let mut list = List {
        is_above: true,
        named: vec![
            (name("a.test"), [v4(7), v4(8)].into()),
            (name("b.test"), [v4(7)].into()),
        ],
        ..List::default()
    };
    list.lacks_at(&name("a.test"), v4(7), Unasked::NoRoute);
    list.lacks_at(&Name::root(), v4(6), Unasked::NoRoute);
    list.end_above(Vec::new(), &[v4(8)].into());
    let found: Vec<_> = (list.missing.iter())
        .map(|one| (one.server.clone(), one.has_answered))
        .collect();
    assert_eq!(found, [(name("a.test"), true), (name("b.test"), false)]);
}

/// A set of addresses above the bound is cut before the family of this host leaves its addresses out. So
/// the list says that a bound cut it, and no hint goes, because a cut set can have it.
/// Breaks: count only the addresses that are asked. Take the hint away beside a cut set.
#[tokio::test]
async fn a_set_that_a_bound_cut_is_never_whole() {
    let over = |server: &str| (server.to_owned(), None, Unasked::OverBound);
    let hint = (String::new(), Some(v6(9)), Unasked::Family);
    for (count, is_cut) in [(7, false), (9, true)] {
        let of = |server: &str| -> Vec<_> {
            (0..count)
                .map(|at| address(server, v6(0x100 + at)))
                .collect()
        };
        let mut big = of("big.test");
        big.push(address("big.test", v4(4)));
        let found = look_at("example.test", &["r.test"], &["ns.test", "big.test"], big).await;
        let lacks = of_parent(&found);
        assert_eq!(lacks.contains(&over("big.test")), is_cut, "{lacks:?}");
        assert_eq!(listed(&found, "big.test").addresses, [v4(4)]);

        let found = look_at("test", &["r.test"], &["ns.test"], of("r.test")).await;
        let lacks = lacking(&found);
        assert_eq!(lacks.contains(&over("r.test")), is_cut, "{lacks:?}");
        assert_eq!(lacks.contains(&hint), is_cut, "{lacks:?}");
    }
}

/// A hint that no server of the root has any more, and that this host has no route to, is not asked at
/// the look at the parent.
/// Break: take away only what the list lacks.
#[test]
fn an_old_hint_is_not_asked_again() {
    let mut list = List {
        named: vec![(name("r.test"), [v4(1)].into())],
        ..List::default()
    };
    for hint in [v4(1), v4(9)] {
        assert!(list.holder(&Name::root(), &Name::root(), hint));
    }
    for address in [v4(1), v4(9)] {
        list.lacks(&Name::root(), Some(address), Unasked::NoRoute);
    }
    list.drop_old_hints();
    let lacks: Vec<_> = list.missing.iter().map(|one| one.address).collect();
    assert_eq!(lacks, [Some(v4(1))]);
    assert_eq!(list.servers[0].addresses, [v4(1)]);
}

/// Two addresses that no NS set gives one name can be two machines, so neither speaks for the other one.
/// Break: any name joins its addresses.
#[test]
fn only_a_name_of_an_ns_set_joins_addresses() {
    for (delegated, at_apex) in [(false, false), (true, false), (false, true)] {
        let server = name("ns.test");
        let found = ParentServers {
            zone: name("test"),
            servers: vec![ListedServer {
                name: server.clone(),
                delegated,
                at_apex,
                addresses: vec![v4(1), v4(2)],
            }],
            missing: vec![ParentMissing {
                server,
                address: Some(v4(1)),
                why: Unasked::NoRoute,
                is_above: false,
                has_answered: false,
            }],
        };
        let is_joined = !found.beside(&found.missing[0]).is_empty();
        assert_eq!(is_joined, delegated || at_apex);
    }
}
