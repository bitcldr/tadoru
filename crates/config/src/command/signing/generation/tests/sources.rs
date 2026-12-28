//! The mark of what the list of the servers of a zone comes from.

use dns_proto::Name;

use super::looks::looked_at;
use super::*;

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
