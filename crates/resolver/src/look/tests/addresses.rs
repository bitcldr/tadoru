use super::*;

fn outside(server: &str, glue: &[IpAddr]) -> NamedServer {
    NamedServer {
        name: name(server),
        glue: glue.to_vec(),
        own: None,
    }
}

fn inside(server: &str, glue: &[IpAddr], own: &[IpAddr]) -> NamedServer {
    NamedServer {
        own: Some(own.to_vec()),
        ..outside(server, glue)
    }
}

async fn found(namespace: &Namespace, names: &[NamedServer]) -> ZoneAddresses {
    let deadline = Instant::now() + Duration::from_secs(20);
    let budget = LookBudget::new(LOOK_SENDS);
    let found = namespace.walk.zone_addresses(names, &budget, deadline);
    found.await
}

fn whys(found: &ZoneAddresses) -> Vec<(Option<IpAddr>, Unasked)> {
    let missing = found.missing.iter();
    missing.map(|one| (one.address, one.why)).collect()
}

fn set(addresses: &[IpAddr]) -> BTreeSet<IpAddr> {
    addresses.iter().copied().collect()
}

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// A name outside the zone has what a lookup of both families gives, and its glue beside that.
/// Breaks: the glue stands in place of the lookup. The lookup asks one family.
#[tokio::test]
async fn a_name_outside_the_zone_is_looked_up_beside_its_glue() {
    let namespace = usual(parent()).await;
    let names = [
        outside("ns1.parent.test", &[v4(9)]),
        outside("ns2.parent.test", &[]),
    ];
    let found = found(&namespace, &names).await;
    let expected = [set(&[v4(3), v6(3), v4(9)]), set(&[v4(4)])];
    assert_eq!(found.servers, expected);
    assert_eq!((found.cut, whys(&found)), (false, vec![]));
}

/// A name inside the zone has its glue and the records of this server, and no question goes out.
/// Break: a name inside the zone is looked up.
#[tokio::test]
async fn a_name_inside_the_zone_is_not_looked_up() {
    let namespace = usual(parent()).await;
    let names = [
        inside("ns.child.parent.test", &[v4(6)], &[v4(7)]),
        inside("none.child.parent.test", &[], &[]),
    ];
    let found = found(&namespace, &names).await;
    assert_eq!(found.servers, [set(&[v4(6), v4(7)]), set(&[])]);
    assert_eq!(whys(&found), [(None, Unasked::NoAddress)]);
    assert_eq!(namespace.heard.load(Ordering::SeqCst), 0);
}

/// An address that the walk does not send to is asked only where the records of this server have it.
/// The family setting counts for each address.
/// Breaks: the glue passes with no rule. The rule is for an own record too. An own record passes the
/// family setting.
#[tokio::test]
async fn only_an_own_record_can_name_any_address() {
    let mut namespace = usual(parent()).await;
    let one = |glue: &[IpAddr], own: &[IpAddr]| [inside("ns.child.parent.test", glue, own)];

    let glue = found(&namespace, &one(&[LOOPBACK, v4(6)], &[])).await;
    assert_eq!(glue.servers, [set(&[v4(6)])]);
    assert_eq!(whys(&glue), [(Some(LOOPBACK), Unasked::Unsendable)]);
    let both = found(&namespace, &one(&[LOOPBACK], &[LOOPBACK])).await;
    assert_eq!(
        (both.servers, both.missing),
        (vec![set(&[LOOPBACK])], vec![])
    );

    namespace.walk = namespace.walk.clone().with_family(Family::Disabled);
    let four = found(&namespace, &one(&[v6(1)], &[v6(2), v4(6)])).await;
    assert_eq!(four.servers, [set(&[v4(6)])]);
    let lacks = [v6(1), v6(2)].map(|at| (Some(at), Unasked::Family));
    assert_eq!(whys(&four), lacks);
    assert!(!four.cut);
}

/// Breaks: a failed lookup reads as a name with its glue alone. A name that does not exist lacks
/// nothing.
#[tokio::test]
async fn a_name_with_no_answer_lacks() {
    let mut failing = parent();
    failing.failing.push(("ns2.parent.test", RecordType::AAAA));
    let namespace = usual(failing).await;
    let names = [
        outside("ns2.parent.test", &[v4(9)]),
        outside("none.parent.test", &[]),
    ];
    let found = found(&namespace, &names).await;
    assert_eq!(found.servers[0], set(&[v4(4), v4(9)]));
    let why: Vec<_> = found.missing.iter().map(|one| one.why).collect();
    assert_eq!(
        (found.cut, why),
        (false, vec![Unasked::Lookup, Unasked::NoAddress])
    );
}

/// Each bound alone: the addresses of one name, of all names, and the names.
/// Breaks: a bound cuts and does not say so. An address that is there already counts again.
#[tokio::test]
async fn each_bound_says_that_it_cut() {
    let namespace = usual(parent()).await;
    let own = |at: usize, addresses: &[IpAddr]| {
        inside(&format!("n{at}.child.parent.test"), &[], addresses)
    };
    let all = many(80);

    let eight = found(&namespace, &[own(0, &all[..8])]).await;
    assert_eq!((eight.cut, whys(&eight)), (false, vec![]));
    let nine = found(&namespace, &[own(0, &all[..9])]).await;
    assert_eq!(nine.servers[0].len(), MOST_OF_ONE_NAME);
    assert_eq!(
        (nine.cut, whys(&nine)),
        (true, vec![(None, Unasked::OverBound)])
    );

    let mut names: Vec<_> = all[..64]
        .chunks(8)
        .enumerate()
        .map(|(at, of)| own(at, of))
        .collect();
    names.push(own(8, &all[..8]));
    let full = found(&namespace, &names).await;
    assert_eq!((full.cut, whys(&full)), (false, vec![]));
    names.push(own(9, &all[64..65]));
    let over = found(&namespace, &names).await;
    assert_eq!(
        (over.cut, whys(&over)),
        (true, vec![(None, Unasked::OverBound)])
    );
    assert!(over.servers[9].is_empty());

    let same = |count: usize| -> Vec<_> { (0..count).map(|at| own(at, &all[..1])).collect() };
    let most = found(&namespace, &same(MOST_NAMES)).await;
    assert_eq!((most.cut, whys(&most)), (false, vec![]));
    let more = found(&namespace, &same(MOST_NAMES + 9)).await;
    assert_eq!(
        (more.cut, whys(&more)),
        (true, vec![(None, Unasked::OverBound)])
    );
    assert_eq!(more.servers.len(), MOST_NAMES + 9);
}

/// Breaks: a lookup that the end of the budget cut reads as a name with no address. It does not say
/// that addresses can be left out.
#[tokio::test]
async fn the_end_of_the_budget_is_said() {
    let namespace = usual(parent()).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    let names = [outside("ns1.parent.test", &[v4(9)])];
    let budget = LookBudget::new(1);
    let found = namespace
        .walk
        .zone_addresses(&names, &budget, deadline)
        .await;
    assert_eq!(found.servers, [set(&[v4(9)])]);
    assert_eq!(
        (found.cut, whys(&found)),
        (true, vec![(None, Unasked::Spent)])
    );
}

/// A reply with twelve addresses is read up to the ninth. Where two of the nine are not asked, seven
/// are left, and the list still says that a bound cut it.
/// Breaks: only the addresses that are asked count for the bound, of a lookup or of the glue. A lookup
/// counts the addresses of each family, or of both together.
#[tokio::test]
async fn a_bound_that_a_reader_met_is_said_after_the_filter() {
    let loopback = |last: u8| IpAddr::from(Ipv4Addr::new(127, 0, 0, last));
    let mut twelve = vec![loopback(1), loopback(2)];
    twelve.extend(many(10));
    let mut crowd = parent();
    let records = twelve.iter().map(|ip| address("ns9.parent.test", *ip));
    crowd.records.extend(records);
    let namespace = usual(crowd).await;
    let glue = inside("ns.child.parent.test", &twelve[..9], &[]);
    for server in [outside("ns9.parent.test", &[]), glue] {
        let found = found(&namespace, &[server]).await;
        assert_eq!(found.servers[0].len(), 7);
        let unsendable = |last| (Some(loopback(last)), Unasked::Unsendable);
        let expected = [unsendable(1), unsendable(2), (None, Unasked::OverBound)];
        assert_eq!((found.cut, whys(&found)), (true, expected.to_vec()));
    }

    // Nine in one answer, one of them an IPv4 address in the form of IPv6, and eight are asked.
    let mapped = Ipv4Addr::new(192, 0, 2, 200).to_ipv6_mapped();
    let mut ten = vec![mapped.into(), IpAddr::V6(Ipv6Addr::LOCALHOST)];
    ten.extend((1..=8).map(v6));
    let mut mixed = parent();
    let records = ten.iter().map(|ip| address("ns7.parent.test", *ip));
    mixed.records.extend(records);
    let namespace = usual(mixed).await;
    let listed = found(&namespace, &[outside("ns7.parent.test", &[])]).await;
    assert_eq!(
        (listed.servers[0].len(), listed.cut),
        (MOST_OF_ONE_NAME, true)
    );

    // Five of each family are no more than the bound of one family, and the setting leaves five out.
    let mut both = parent();
    let four = many(5).into_iter().chain((1..=5).map(v6));
    both.records
        .extend(four.map(|ip| address("ns8.parent.test", ip)));
    let mut namespace = usual(both).await;
    namespace.walk = namespace.walk.clone().with_family(Family::Disabled);
    let found = found(&namespace, &[outside("ns8.parent.test", &[])]).await;
    assert_eq!((found.servers[0].len(), found.cut), (5, false));
}
