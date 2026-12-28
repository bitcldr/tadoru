//! The mark of what the list of the servers of a zone comes from.

use dns_proto::Name;

use super::looks::looked_at;
use super::*;
use crate::command::signing::looks::keyed_mark_of_sources;

/// The mark is another one once a server of the zone can be another one: a NOTIFY target, a name at the
/// apex, its address in the zone, or the address of a name that the parent alone gives. No other change of
/// the zone changes it. The step of a rollover compares the same three lists, and it says the same.
/// Breaks: the targets are left out. The names at the apex are. The addresses are. The names that the look
/// asked for are. The mark is one of the version.
#[test]
fn the_mark_of_the_sources_changes_with_each_server_alone() {
    let targets = format!(
        "{PLAIN}notify = [\"192.0.2.77\"]\n[signing]\nenabled = true\nsignature_days = 14\n"
    );
    let with = |serial, more: &str| replace(RECORDS, &(records_at(APEX, serial, 1) + more));
    for (what, changes) in [
        ("target", true),
        ("name", true),
        ("address", true),
        ("parent", true),
        ("another record", false),
        ("another serial", false),
    ] {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        let seen = looked_at(&server);
        let name = |text| Name::from_text(text).unwrap();
        let named = vec![name("ns9.example.test"), name("ns.example.net")];
        seen.named.set(named.clone()).unwrap();
        let signing = server.manager.zones().signing();
        let now = |named: &[Name<'static>]| signing.sources_mark(&id(), named).unwrap();
        let mark = seen.sources_mark();
        assert_eq!(now(&named), mark, "{what}");
        let again = [&named[1], &named[0], &named[1]].map(Clone::clone);
        assert_eq!(now(&again), mark, "{what}: the order of the names");
        assert_ne!(now(&[]), mark, "{what}: the names count");

        let payload = match what {
            "target" => replace(META, &targets),
            "name" => with(serial + 1, "@ IN NS ns.example.net.\n"),
            "address" => replace(RECORDS, &records_at(APEX, serial + 1, 9)),
            "parent" => with(serial + 1, "ns9 IN A 192.0.2.9\n"),
            "another record" => with(serial + 1, "www7 IN A 192.0.2.9\n"),
            _ => with(serial + 1, ""),
        };
        server.save(&what.replace(' ', "-"), payload).unwrap();
        assert_eq!(now(&named) != mark, changes, "{what}");
        let published = server.live.snapshot();
        let zone = published.zones.operator_zone(&id());
        let defaults = published.server.zone_defaults();
        let same = seen.has_sources_of(zone.unwrap(), defaults);
        assert_eq!(same, !changes, "{what}");
    }
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let other = zone::ZoneId::new("none").unwrap();
    let signing = server.manager.zones().signing();
    assert_eq!(signing.sources_mark(&other, &[]), None);
}

/// Two links can have the same address, and each one has a server of its own. So the mark is another one for
/// a NOTIFY target on another link.
/// Break: the link is left out.
#[test]
fn the_mark_of_the_sources_knows_the_link_of_a_target() {
    let to = |link: u8| {
        let target = format!("[fe80::53%{link}]:53");
        let signing = "[signing]\nenabled = true\nsignature_days = 14\n";
        replace(META, &format!("{PLAIN}notify = [\"{target}\"]\n{signing}"))
    };
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    server.save("first", to(2)).unwrap();
    let seen = looked_at(&server);
    let signing = server.manager.zones().signing();
    let now = || signing.sources_mark(&id(), &[]).unwrap();
    assert_eq!(now(), seen.sources_mark());
    server.save("second", to(3)).unwrap();
    assert_ne!(now(), seen.sources_mark());
    server.save("third", to(2)).unwrap();
    assert_eq!(now(), seen.sources_mark());
}

/// A person who cannot see each server can get the mark, so it is no plain digest of what the person can
/// guess: another process has another mark for the same servers.
/// Break: the part of the process is left out.
#[test]
fn nobody_finds_a_server_by_the_mark() {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let seen = looked_at(&server);
    let of = |own: [u8; 32]| keyed_mark_of_sources(&own, &seen.version, &seen.targets, &[]);
    assert_eq!(of([1; 32]), of([1; 32]));
    assert_ne!(of([1; 32]), of([2; 32]));
    let guess = [[0; 32], [1; 32], [2; 32]];
    assert!(!guess.map(of).contains(&seen.sources_mark()));
}

/// A zone with no list of its own has the targets of the server, and a person who can change the zone cannot
/// see each of them. The person writes a guess into the zone, and the mark does not say that it is right. The
/// servers are the same ones, so the step of a rollover goes on.
/// Break: the mark says nothing of where the targets come from.
#[test]
fn nobody_tries_a_target_of_the_server_in_the_zone() {
    let target = "notify = [\"192.0.2.77\"]\n";
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    let of_server = replace("server.toml", &format!("[zones]\n{target}"));
    server.save("server", of_server).unwrap();
    let seen = looked_at(&server);
    assert_eq!(
        seen.targets,
        [std::net::SocketAddr::from(([192, 0, 2, 77], 53))]
    );
    let signing = server.manager.zones().signing();
    let now = || signing.sources_mark(&id(), &[]).unwrap();
    let mark = seen.sources_mark();
    assert_eq!(now(), mark);
    let own = format!("{PLAIN}{target}[signing]\nenabled = true\nsignature_days = 14\n");
    server.save("guess", replace(META, &own)).unwrap();
    let guessed = looked_at(&server);
    assert_eq!(guessed.targets, seen.targets);
    assert_ne!(now(), mark);
    assert_eq!(now(), guessed.sources_mark());
    let published = server.live.snapshot();
    let zone = published.zones.operator_zone(&id()).unwrap();
    assert!(seen.has_sources_of(zone, published.server.zone_defaults()));
}
