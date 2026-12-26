//! A DS question of a client at the apex of a signed zone of this server, whose zone above is
//! elsewhere. `c.example` is the zone here, and `example` is above it.

use super::*;
use crate::tests::signed_zone::signed_at;
use RecordType as T;

const TEXT: &str = "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\n\
                    ns IN A 192.0.2.1\nnas IN A 192.0.2.10\n";

/// The settings `settings` with the signed zone `c.example` and `more` beside it.
fn holding(settings: Settings, more: Vec<zone::Zone>) -> Settings {
    let mut zones = vec![signed_at("c.example", TEXT)];
    zones.extend(more);
    Settings {
        zones: Arc::new(zone::Zones::new(zones, zone::Served::Locally).unwrap()),
        ..settings
    }
}

fn wire(owner: &str) -> Vec<u8> {
    wire_of(owner.trim_end_matches('.'))
}

/// A question with RD and DO.
fn question(owner: &str, qtype: T) -> Vec<u8> {
    query_with_dnssec(&wire(owner), qtype)
}

fn with_cd(mut query: Vec<u8>) -> Vec<u8> {
    query[3] |= 0x10;
    query
}

fn rd_clear(mut query: Vec<u8>) -> Vec<u8> {
    query[2] &= !0x01;
    query
}

async fn ds_from(settings: Settings) -> Message<'static> {
    answer_from(
        &DnsService::new().built_with(settings),
        &question(CHILD, T::DS),
    )
    .await
}

fn types(records: &[Record<'_>]) -> Vec<T> {
    records.iter().map(Record::record_type).collect()
}

fn heard(asked: &Asked, owner: &str, qtype: T) -> usize {
    let asked = asked.lock().unwrap();
    let same = |key: &&Key| key.0 == owner && key.1 == qtype;
    asked.iter().filter(same).count()
}

/// `reply` holds the DS set of `world` for the child, from the zone above.
fn assert_ds(reply: &Message<'_>, world: &World, what: &str) {
    assert_eq!(reply.rcode(), Rcode::NOERROR, "{what}");
    let ds = world.child.ds();
    let same = |record: &Record<'_>| record.name == ds.name && record.rdata == ds.rdata;
    assert!(reply.answers.iter().any(same), "{what}: {reply:?}");
    assert!(!reply.flags.authoritative(), "{what}");
}

/// `reply` is the NODATA of the zone here, whose SOA it holds.
fn assert_own_row(reply: &Message<'_>, what: &str) {
    assert_eq!(reply.rcode(), Rcode::NOERROR, "{what}");
    assert!(reply.answers.is_empty(), "{what}: {reply:?}");
    assert!(reply.flags.authoritative(), "{what}");
    let soa = &reply.authorities[0];
    assert_eq!(soa.record_type(), T::SOA, "{what}");
    assert_eq!(soa.name, name(CHILD), "{what}");
}

/// `reply` is a SERVFAIL that says nothing about a DS set.
fn assert_failed(reply: &Message<'_>, what: &str) {
    assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{what}: {reply:?}");
    assert!(reply.answers.is_empty(), "{what}");
    assert!(reply.authorities.is_empty(), "{what}");
    assert!(!reply.flags.authoritative(), "{what}");
}

/// The codes of the Extended DNS Errors of `reply`.
fn codes(reply: &Message<'_>) -> Vec<u16> {
    let errors = reply.edns.iter().flat_map(|edns| edns.extended_errors());
    errors.map(|error| error.unwrap().code().value()).collect()
}

/// Code 22, No Reachable Authority: this server has nobody to ask.
const NOBODY: [u16; 1] = [22];

/// An upstream that answers a DS question for `owner` with an alias to the apex and a DS set that is
/// not the one of the zone above.
async fn stray(owner: &str) -> (World, SocketAddr) {
    let mut world = World::new();
    let alias = record(owner, RData::Cname(name(CHILD)));
    world.put(owner, T::DS, Says::answer(vec![alias, old_ds()]));
    let (server, _) = world.serve().await;
    (world, server)
}

/// The denial by `example` of a name that is not there, with its proof.
fn no_such_name(world: &World) -> Says {
    let mut denial = world.example.sign(vec![soa("example")]);
    let types = [T::SOA, T::NS, T::RRSIG, T::NSEC];
    let nsec = nsec("example", "d.example", 300, &types);
    denial.extend(world.example.sign(vec![nsec]));
    Says::denial(denial).with(Rcode::NXDOMAIN)
}

/// The proof of the zone above that the child has no DS set.
fn no_ds(world: &World) -> Says {
    let mut denial = world.example.sign(vec![soa("example")]);
    denial.extend(world.example.sign(vec![nsec(CHILD, "d.example", 300, CUT)]));
    Says::denial(denial)
}

/// The DS set of the zone above goes out on the route of the forwarders and of a forward, with AD
/// where the route validates. The second question is one of the cache there, and a route that
/// validates nothing keeps no answer of a client with DO, as for every name.
#[tokio::test]
async fn the_ds_set_comes_from_the_zone_above() {
    let world = World::new();
    let (server, asked) = world.serve().await;
    let ordinary = holding(world.settings(server), Vec::new());
    let on_forward = |validates| Settings {
        forwards: forward("example", server, validates),
        ..ordinary.clone()
    };
    for (settings, what, ad) in [
        (ordinary.clone(), "ordinary", true),
        (on_forward(true), "a forward", true),
        (on_forward(false), "a forward with no validation", false),
    ] {
        asked.lock().unwrap().clear();
        let service = DnsService::new().built_with(settings);
        for _ in 0..2 {
            let reply = answer_from(&service, &question(CHILD, T::DS)).await;
            assert_ds(&reply, &world, what);
            assert_eq!(types(&reply.answers), [T::DS, T::RRSIG], "{what}");
            assert_eq!(reply.flags.authentic_data(), ad, "{what}");
        }
        assert_eq!(
            heard(&asked, CHILD, T::DS),
            if ad { 1 } else { 2 },
            "{what}"
        );
    }
}

/// The same on the walk from the root and on a stub of the zone above. A stub with no servers
/// fails.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_walk_gives_the_ds_set_of_the_zone_above() {
    let world = World::new();
    let (server, _) = world.serve().await;
    let root = Settings {
        walk: Some(crate::WalkBase::Root(
            walk(server).with_hints(vec![SERVER.into()]),
        )),
        forwarding: crate::Forwarding::to(Vec::new()),
        ..world.settings(server)
    };
    assert_ds(&ds_from(holding(root, Vec::new())).await, &world, "root");

    let text = format!("example. 300 IN NS ns.example.\nns.example. 300 IN A {SERVER}\n");
    let servers = zone::StubServers::read(&name("example"), &text).unwrap();
    let stub = with_stub(&world, server, zone::StubSource::Static(servers), true);
    assert_ds(&ds_from(holding(stub, Vec::new())).await, &world, "stub");

    let source = zone::StubSource::Learned {
        primaries: vec![server],
    };
    let empty = with_stub(&world, server, source, true);
    let reply = ds_from(holding(empty, Vec::new())).await;
    assert_failed(&reply, "no servers");
    assert_eq!(codes(&reply), NOBODY);
}

/// The proof of the zone above that there is no DS set goes out as it is.
#[tokio::test]
async fn the_proof_of_the_zone_above_goes_out() {
    let world = World::saying(no_ds);
    let (server, _) = world.serve().await;
    let reply = ds_from(holding(world.settings(server), Vec::new())).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert!(reply.answers.is_empty() && reply.flags.authentic_data());
    assert_eq!(reply.authorities, no_ds(&world).authorities);
}

/// What the client sets and what the server validates: with CD set or no validation, the answer
/// goes out as it came, a wrong one too. With no DO, no signature goes out.
#[tokio::test]
async fn the_bits_of_the_client_count_as_on_the_route() {
    let world = World::saying(|world| {
        let mut signed = world.example.sign(vec![old_ds()]);
        signed[0] = world.child.ds();
        Says::answer(signed)
    });
    let (server, _) = world.serve().await;
    let settings = holding(world.settings(server), Vec::new());
    assert_failed(&ds_from(settings.clone()).await, "a wrong signature");
    let service = DnsService::new().built_with(settings.clone());
    let unchecked = answer_from(&service, &with_cd(question(CHILD, T::DS))).await;
    assert_ds(&unchecked, &world, "CD");
    let off = Settings {
        dnssec: None,
        ..settings
    };
    let reply = ds_from(off).await;
    assert_ds(&reply, &world, "no validation");
    assert!(!reply.flags.authentic_data());

    let world = World::new();
    let (server, _) = world.serve().await;
    let service = DnsService::new().built_with(holding(world.settings(server), Vec::new()));
    let plain = answer_from(&service, &query_for(&wire(CHILD), T::DS)).await;
    assert_ds(&plain, &world, "no DO");
    assert_eq!(types(&plain.answers), [T::DS]);
}

/// A zone above that fails, that says nothing, and that nobody can be asked about gives SERVFAIL.
/// The zone here never says "no DS" in its place.
#[tokio::test]
async fn a_zone_above_that_does_not_answer_is_no_denial() {
    let failing = World::saying(|_| Says::default().with(Rcode::SERVFAIL));
    let (server, asked) = failing.serve().await;
    let settings = holding(failing.settings(server), Vec::new());
    assert_failed(&ds_from(settings.clone()).await, "SERVFAIL");
    assert!(heard(&asked, CHILD, T::DS) > 0);

    // A refusal is an answer of the route, and goes out as it is. It never turns into "no DS".
    let refusing = World::saying(|_| Says::default().with(Rcode::REFUSED));
    let (server, _) = refusing.serve().await;
    let service = DnsService::new().built_with(holding(refusing.settings(server), Vec::new()));
    for turn in 0..2 {
        let reply = answer_from(&service, &question(CHILD, T::DS)).await;
        assert_ne!(reply.rcode(), Rcode::NOERROR, "{reply:?}");
        assert!(turn > 0 || reply.rcode() == Rcode::REFUSED, "{reply:?}");
        assert!(reply.answers.is_empty() && reply.authorities.is_empty());
    }

    let deaf = with_dead_upstream(DnsService::new().built_with(settings.clone())).await;
    let reply = answer_from(&deaf, &question(CHILD, T::DS)).await;
    assert_failed(&reply, "a timeout");

    let world = World::new();
    let (server, asked) = world.serve().await;
    let nobody = Settings {
        forwarding: crate::Forwarding::to(Vec::new()),
        forwards: forward("other.test", server, false),
        ..settings
    };
    let service = DnsService::new().built_with(nobody);
    let reply = answer_from(&service, &question(CHILD, T::DS)).await;
    assert_failed(&reply, "nobody to ask");
    assert_eq!(codes(&reply), NOBODY);
    assert!(asked.lock().unwrap().is_empty());
}

/// A client with no recursion gets the NODATA of the zone here, and no question leaves: with RD
/// clear, outside the list of its transport, and on a server that resolves nothing.
#[tokio::test]
async fn a_client_with_no_recursion_gets_the_row_of_the_zone() {
    let world = World::new();
    let (server, asked) = world.serve().await;
    let settings = holding(world.settings(server), Vec::new());
    let service = DnsService::new().built_with(settings.clone());
    let query = question(CHILD, T::DS);
    let reply = answer_from(&service, &rd_clear(query.clone())).await;
    assert_own_row(&reply, "RD clear");
    let expected = [T::SOA, T::RRSIG, T::NSEC, T::RRSIG];
    assert_eq!(types(&reply.authorities), expected);

    let outside = Settings {
        recursion: allowing(Vec::new()),
        ..settings.clone()
    };
    assert_own_row(&ds_from(outside).await, "outside the list");

    let encrypted = Settings {
        encrypted_recursion: allowing(Vec::new()),
        ..settings.clone()
    };
    let service = DnsService::new().built_with(encrypted);
    let mut out = Vec::new();
    let ctx = context(Transport::Tls);
    service.handle(&query, ctx, &mut out).await;
    let reply = Message::parse(&out).unwrap().into_owned();
    assert_own_row(&reply, "outside the encrypted list");
    assert!(asked.lock().unwrap().is_empty());
    assert_ds(&answer_from(&service, &query).await, &world, "over UDP");

    let nothing = Settings {
        forwarding: crate::Forwarding::to(Vec::new()),
        ..settings
    };
    assert_own_row(&ds_from(nothing).await, "no recursion at all");
}

/// A zone here above the apex answers as before: with a cut there and without one. A zone of this
/// build above it keeps the question on this machine. A zone that is not signed answers for
/// itself, and so does a stopped one.
#[tokio::test]
async fn what_the_rule_leaves_as_it_was() {
    let world = World::new();
    let (server, asked) = world.serve().await;
    let settings = world.settings(server);
    let RData::Ds(ds) = world.child.ds().rdata else {
        panic!("a DS record");
    };
    let cut = held_zone("example", &format!("{CUT_TEXT}c IN DS {ds}\n"));
    let reply = ds_from(holding(settings.clone(), vec![cut])).await;
    assert_eq!(types(&reply.answers), [T::DS]);
    assert!(reply.flags.authoritative(), "the zone above is here");
    let no_cut = vec![held_zone("example", "")];
    let reply = ds_from(holding(settings.clone(), no_cut)).await;
    assert_own_row(&reply, "a zone above with no cut");

    let of = |zone: zone::Zone| Settings {
        zones: Arc::new(zone::Zones::new(vec![zone], zone::Served::Locally).unwrap()),
        ..settings.clone()
    };
    let reverse = signed_at("1.10.in-addr.arpa", TEXT);
    let service = DnsService::new().built_with(of(reverse));
    let reply = answer_from(&service, &question("1.10.in-addr.arpa", T::DS)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(reply.authorities[0].name, name("1.10.in-addr.arpa"));

    let service = DnsService::new().built_with(of(signed_at("c.example", TEXT)));
    let below = answer_from(&service, &question("nas.c.example", T::DS)).await;
    assert_own_row(&below, "a name below the apex");

    let plain = ds_from(of(held_zone("c.example", ""))).await;
    assert_own_row(&plain, "a zone that is not signed");
    let stopped = signed_at("c.example", TEXT).with_stopped("journal".into());
    assert_failed(&ds_from(of(stopped)).await, "a stopped zone");
    assert!(asked.lock().unwrap().is_empty());
}

/// Only the route of the parent name is asked: a forward at the apex is not, and past a cut of a
/// zone here the route behind the cut is.
#[tokio::test]
async fn the_route_is_that_of_the_parent_name() {
    let world = World::new();
    let (server, _) = world.serve().await;
    let (below, asked) = World::saying(|_| Says::default()).serve().await;
    let at_apex = Settings {
        forwards: forward(CHILD, below, true),
        ..holding(world.settings(server), Vec::new())
    };
    assert_ds(&ds_from(at_apex).await, &world, "a forward at the apex");
    assert!(asked.lock().unwrap().is_empty());

    let mut world = World::new();
    let far = "c.b.example.";
    let ds = Record {
        name: name(far),
        ..old_ds()
    };
    world.put(far, T::DS, Says::answer(vec![ds.clone()]));
    let (server, _) = world.serve().await;
    let zones = vec![
        held_zone("example", "b IN NS ns.b\nns.b IN A 192.0.2.8\n"),
        signed_at("c.b.example", TEXT),
    ];
    let settings = Settings {
        dnssec: None,
        ..with_zones(&world, server, zones)
    };
    let service = DnsService::new().built_with(settings);
    let reply = answer_from(&service, &question(far, T::DS)).await;
    assert_eq!(reply.answers, [ds]);
}

/// An alias that leads to the apex takes the DS set from the zone above, from a zone here and from
/// an answer of another route. The alias stays in front. With nobody to ask, the alias fails.
#[tokio::test]
async fn an_alias_to_the_apex_takes_the_same_rule() {
    let world = World::new();
    let (server, _) = world.serve().await;
    let alias = || vec![held_zone("alias.test", "a IN CNAME c.example.\n")];
    let settings = holding(world.settings(server), alias());
    let service = DnsService::new().built_with(settings.clone());
    let reply = answer_from(&service, &question("a.alias.test", T::DS)).await;
    assert_eq!(types(&reply.answers), [T::CNAME, T::DS, T::RRSIG]);
    let (below, asked) = World::saying(|_| Says::default()).serve().await;
    let at_apex = Settings {
        forwards: forward(CHILD, below, true),
        ..settings.clone()
    };
    let service = DnsService::new().built_with(at_apex);
    let reply = answer_from(&service, &question("a.alias.test", T::DS)).await;
    assert_eq!(types(&reply.answers), [T::CNAME, T::DS, T::RRSIG]);
    assert!(asked.lock().unwrap().is_empty(), "a forward at the apex");
    let nobody = Settings {
        forwarding: crate::Forwarding::to(Vec::new()),
        forwards: forward("other.test", server, false),
        ..settings.clone()
    };
    let service = DnsService::new().built_with(nobody);
    let reply = answer_from(&service, &question("a.alias.test", T::DS)).await;
    assert_eq!(reply.rcode(), Rcode::SERVFAIL);
    assert_eq!(types(&reply.answers), [T::CNAME]);
    assert_eq!(codes(&reply), NOBODY);

    // The ordinary route has a DS set of its own for the apex, which is not the one of the forward.
    let (public, ordinary) = stray("a.other.").await;
    let split = Settings {
        dnssec: None,
        forwards: forward("example", server, false),
        ..holding(public.settings(ordinary), Vec::new())
    };
    assert_parent_set(split, &world, "a forward above").await;
}

/// The DS set behind the alias `a.other` is the one of `world`, and not the one of [`stray`].
async fn assert_parent_set(settings: Settings, world: &World, what: &str) {
    let service = DnsService::new().built_with(settings);
    let reply = answer_from(&service, &question("a.other", T::DS)).await;
    let sets: Vec<_> = reply.answers.iter().map(|record| &record.rdata).collect();
    assert!(sets.contains(&&world.child.ds().rdata), "{what}: {reply:?}");
    assert!(!sets.contains(&&old_ds().rdata), "{what}: {reply:?}");
}

/// A whole chain of one route that ends at the apex loses what it says there: the zone above is
/// asked on its own route, the ordinary one and a stub.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_whole_chain_of_another_route_is_cut_at_the_apex() {
    let world = World::new();
    let (server, asked) = world.serve().await;
    let (public, other) = stray("a.other.").await;
    let ordinary = Settings {
        dnssec: None,
        forwards: forward("other", other, false),
        ..holding(world.settings(server), Vec::new())
    };
    assert_parent_set(ordinary, &world, "ordinary").await;
    assert_eq!(heard(&asked, CHILD, T::DS), 1);

    // No forward is here: the ordinary route answers the alias, and a stub holds the zone above.
    let text = format!("example. 300 IN NS ns.example.\nns.example. 300 IN A {SERVER}\n");
    let servers = zone::StubServers::read(&name("example"), &text).unwrap();
    let stub = with_stub(&world, server, zone::StubSource::Static(servers), false);
    let ordinary = public.settings(other);
    let above = Settings {
        dnssec: None,
        forwarding: ordinary.forwarding,
        ..holding(stub, Vec::new())
    };
    assert_parent_set(above, &world, "a stub above").await;
}

/// The walk from the root follows the alias to the apex itself. A stub holds the zone above, so what
/// the walk says there goes, a Bogus set too, and the stub is asked, twice. The alias keeps its own
/// state: Secure gives AD, and a wrong signature fails the answer.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_walk_from_the_root_is_cut_at_the_apex() {
    let mut world = World::new();
    let (server, asked) = world.serve().await;
    let stub_server = std::net::Ipv4Addr::new(192, 0, 2, 54);
    let alias = record("a.other.", RData::Cname(name(CHILD)));
    let good = world.root.sign(vec![alias.clone()]);
    let mut wrong = world
        .root
        .sign(vec![record("a.other.", RData::Cname(name("elsewhere.")))]);
    wrong[0] = alias;
    let public = world.example.sign(vec![old_ds()]);
    for (alias, set, passes, what) in [
        (&good, public.clone(), true, "another set"),
        (&good, vec![old_ds()], true, "a set with no signature"),
        (&wrong, public.clone(), false, "a wrong alias"),
    ] {
        world.put("a.other.", T::DS, Says::answer(alias.clone()));
        world.put(CHILD, T::DS, Says::answer(set));
        let (root, _) = world.serve().await;
        let text = format!("example. 300 IN NS ns.example.\nns.example. 300 IN A {stub_server}\n");
        let servers = zone::StubServers::read(&name("example"), &text).unwrap();
        let stub = with_stub(&world, root, zone::StubSource::Static(servers), true);
        let walk = walk(root)
            .with_route(stub_server.into(), server)
            .with_hints(vec![SERVER.into()]);
        let settings = Settings {
            walk: Some(crate::WalkBase::Root(walk)),
            forwarding: crate::Forwarding::to(Vec::new()),
            ..holding(stub, Vec::new())
        };
        let service = DnsService::new().built_with(settings);
        asked.lock().unwrap().clear();
        for _ in 0..2 {
            let reply = answer_from(&service, &question("a.other", T::DS)).await;
            if !passes {
                assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{what}: {reply:?}");
                continue;
            }
            assert_ds(&reply, &world, what);
            let expected = [T::CNAME, T::RRSIG, T::DS, T::RRSIG];
            assert_eq!(types(&reply.answers), expected, "{what}: {reply:?}");
            assert!(reply.flags.authentic_data(), "{what}: {reply:?}");
        }
        assert_eq!(heard(&asked, CHILD, T::DS), usize::from(passes), "{what}");
        if passes {
            let page = tadoru_core::cached::Page::new(100, None).unwrap();
            let seen = service.survey(&name("a.other"), &page, Instant::now());
            assert!(seen.entries.is_empty(), "{what}: {seen:?}");
        }
    }
}

/// A client that `query_from` of the zone refuses never reaches the route of the zone above, by an
/// alias neither: the forward at the apex answers it, with an ordinary route and with none.
#[tokio::test]
async fn a_client_that_the_zone_refuses_stays_with_the_forward_at_the_apex() {
    let world = World::new();
    let (server, asked) = world.serve().await;
    let mut inside = World::new();
    inside.put(CHILD, T::DS, Says::answer(vec![old_ds()]));
    let (at_apex, _) = inside.serve().await;
    let nobody = vec![dns_proto::IpNet::parse("198.51.100.0/24").unwrap()];
    let narrow =
        signed_at("c.example", TEXT).with_overrides(zone::Overrides::new(None, None, Some(nobody)));
    let alias = held_zone("alias.test", "a IN CNAME c.example.\n");
    let settings = Settings {
        dnssec: None,
        forwards: forward(CHILD, at_apex, false),
        ..with_zones(&world, server, vec![narrow, alias])
    };
    let alone = Settings {
        forwarding: crate::Forwarding::to(Vec::new()),
        ..settings.clone()
    };
    for (settings, what) in [(settings, "ordinary"), (alone, "no ordinary route")] {
        let service = DnsService::new().built_with(settings);
        for owner in ["c.example", "a.alias.test"] {
            let reply = answer_from(&service, &question(owner, T::DS)).await;
            let last = reply.answers.last().map(|record| &record.rdata);
            assert_eq!(last, Some(&old_ds().rdata), "{what}, {owner}: {reply:?}");
        }
    }
    assert!(asked.lock().unwrap().is_empty(), "the ordinary route");
}

/// An alias of one route that is Secure and a DS set of another one that is Secure make a Secure
/// answer.
#[tokio::test]
async fn a_proved_alias_to_a_proved_ds_set_is_secure() {
    let mut world = World::new();
    let alias = record("a.f.example.", RData::Cname(name(CHILD)));
    let signed = world.example.sign(vec![alias]);
    world.put("a.f.example.", T::DS, Says::answer(signed));
    let (server, _) = world.serve().await;
    let settings = Settings {
        forwards: forward("f.example", server, true),
        ..holding(world.settings(server), Vec::new())
    };
    let service = DnsService::new().built_with(settings);
    let reply = answer_from(&service, &question("a.f.example", T::DS)).await;
    let expected = [T::CNAME, T::RRSIG, T::DS, T::RRSIG];
    assert_eq!(types(&reply.answers), expected, "{reply:?}");
    assert!(reply.flags.authentic_data(), "{reply:?}");
}

/// The part of the cache that a page reads for the DS set of the apex is the part of the route that
/// keeps it.
#[tokio::test]
async fn the_page_of_the_cache_reads_the_part_of_the_zone_above() {
    let world = World::new();
    let (server, _) = world.serve().await;
    let settings = Settings {
        forwards: forward("example", server, true),
        ..holding(world.settings(server), Vec::new())
    };
    let service = DnsService::new().built_with(settings);
    let policy = service.inner.policy.load_full();
    let clock = crate::stop::Clock::new();
    let part = |owner: &str, qtype| policy.part_of(&name(owner), qtype, &clock);
    assert!(part(CHILD, T::DS) == part("example", T::A));
    assert!(part(CHILD, T::DS) != part(CHILD, T::A));
    assert_ds(
        &answer_from(&service, &question(CHILD, T::DS)).await,
        &world,
        "a forward",
    );
    let page = tadoru_core::cached::Page::new(100, None).unwrap();
    let seen = service.survey(&name(CHILD), &page, Instant::now());
    assert!(
        seen.entries.iter().any(|entry| entry.rtype == T::DS),
        "{seen:?}"
    );
}

/// The zone above says that the name is not there. That answer goes out with its proof, and it
/// changes no other answer of the zone here: at the apex and below it, twice, with DO, without it
/// and with CD, on a server whose cache holds the denial.
#[tokio::test]
async fn a_name_that_the_zone_above_denies_stays_in_the_zone_here() {
    let world = World::saying(no_such_name);
    let (server, asked) = world.serve().await;
    let ordinary = holding(world.settings(server), Vec::new());
    let on_forward = Settings {
        forwards: forward("example", server, true),
        ..ordinary.clone()
    };
    for settings in [ordinary, on_forward] {
        let service = DnsService::new().built_with(settings);
        asked.lock().unwrap().clear();
        for _ in 0..2 {
            for query in [question(CHILD, T::DS), with_cd(question(CHILD, T::DS))] {
                let reply = answer_from(&service, &query).await;
                assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
                let mut proof = types(&reply.authorities);
                proof.sort_by_key(|rtype| rtype.value());
                assert_eq!(proof, [T::SOA, T::RRSIG, T::RRSIG, T::NSEC]);
            }
            for (owner, qtype) in [
                ("c.example", T::SOA),
                ("c.example", T::NS),
                ("nas.c.example", T::A),
            ] {
                for query in [
                    question(owner, qtype),
                    query_for(&wire(owner), qtype),
                    with_cd(question(owner, qtype)),
                    with_cd(query_for(&wire(owner), qtype)),
                ] {
                    let reply = answer_from(&service, &query).await;
                    assert_eq!(reply.rcode(), Rcode::NOERROR, "{owner} {qtype}");
                    assert_eq!(reply.answers[0].record_type(), qtype, "{owner}");
                    assert!(reply.flags.authoritative(), "{owner} {qtype}");
                }
            }
        }
        // One question for the denial, so the cache held it while the zone answered.
        assert_eq!(heard(&asked, CHILD, T::DS), 1);
        assert_eq!(heard(&asked, "nas.c.example.", T::A), 0);
    }
}
