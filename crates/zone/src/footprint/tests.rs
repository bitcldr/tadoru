#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::mem::size_of;
use std::sync::Arc;

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, IpNet, Name, RData, Record, RecordType, Ttl, heap_block,
};

use super::{map, records, sum};

use crate::{
    NamePattern, Overrides, TransferRule, TransferRules, UpdatePolicy, UpdateRule, UpdateTypes,
    Zone, ZoneId, ZoneWarning,
};

const HEAD: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                    ns IN A 192.0.2.1\n";

fn zone(body: &str) -> Zone {
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &format!("{HEAD}{body}"),
    )
    .unwrap()
}

/// `count` lines of `line`, each with its number in place of `#`.
fn lines(count: usize, line: &str) -> String {
    (0..count)
        .map(|n| line.replace('#', &n.to_string()) + "\n")
        .collect()
}

/// How far `changed` charges past `base`. Each is read from its text, never cloned: a clone of a
/// vector drops its spare room, so a clone costs less than its original.
fn more(changed: &Zone, base: &Zone) -> usize {
    changed.footprint().saturating_sub(base.footprint())
}

const RECORD: usize = size_of::<Record<'static>>();

/// The same text gives the same charge, and a charge holds at least the block of the zone itself.
#[test]
fn the_same_zone_is_charged_the_same() {
    assert_eq!(
        zone("a IN A 192.0.2.9\n").footprint(),
        zone("a IN A 192.0.2.9\n").footprint()
    );
    assert!(zone("").footprint() >= size_of::<Zone>() + 16);
}

/// A record of 1,004 octets of data costs its octets more than one of 2 octets, less the 32 of the
/// smallest block that the short one takes.
#[test]
fn a_larger_record_costs_its_octets() {
    let strings = vec![format!("\"{}\"", "x".repeat(250)); 4].join(" ");
    let long = zone(&format!("t IN TXT {strings}\n"));
    let short = zone("t IN TXT \"x\"\n");
    assert!(more(&long, &short) >= 1_004 - 32, "{}", more(&long, &short));
}

/// A name costs its key, its owner and the vector of its records, so 100 owners of one record
/// each cost more than 100 records at one owner: two blocks of 32 for each name at least.
#[test]
fn a_name_costs_its_key_its_owner_and_its_vector() {
    let spread = zone(&lines(100, "h# IN A 192.0.2.1"));
    let together = zone(&lines(100, "h IN TXT \"#\""));
    assert!(
        more(&spread, &together) >= 99 * 64,
        "{}",
        more(&spread, &together)
    );
}

/// Each time costs a slot of the table of times and the two keys of its record, two blocks of 32
/// at least.
#[test]
fn the_times_count() {
    let plain = zone(&lines(50, "h# IN A 192.0.2.1"));
    let timed = zone(&lines(
        50,
        "h# IN A 192.0.2.1 ;refreshed=2026-10-21T12:00:00Z",
    ));
    let slot = size_of::<(crate::RecordKey, crate::Refreshed)>();
    let floor = 50 * (64 + slot);
    assert!(
        more(&timed, &plain) >= floor,
        "{} for {floor}",
        more(&timed, &plain)
    );
}

/// Each record turned off costs a slot of a record.
#[test]
fn the_records_turned_off_count() {
    let plain = zone("");
    let off = zone(&lines(50, ";off h# IN A 198.51.100.1"));
    assert!(more(&off, &plain) >= 50 * RECORD, "{}", more(&off, &plain));
}

/// A DNAME is held twice, in its name and in the map of DNAME owners, so it costs more than a PTR
/// of the same target: a slot of a record and a key at least.
#[test]
fn the_copy_of_a_dname_counts() {
    let dname = zone("old IN DNAME elsewhere.example.\n");
    let ptr = zone("old IN PTR elsewhere.example.\n");
    assert!(more(&dname, &ptr) >= RECORD + 32, "{}", more(&dname, &ptr));
}

/// Each target of an ANAME costs its name.
#[test]
fn the_targets_of_an_aname_count() {
    let one = zone("edge IN ANAME t0.example.net.\n");
    let eight = zone(&lines(8, "edge IN ANAME t#.example.net."));
    assert!(more(&eight, &one) >= 7 * 32, "{}", more(&eight, &one));
}

/// A cut costs its key, its name, the vector of its NS set and the NS record, here 20 times.
#[test]
fn the_cuts_count() {
    let cuts = zone(&lines(20, "c# IN NS ns.c#.example.net."));
    let floor = 20 * (32 + 32 + dns_proto::heap_block(RECORD) + 32 + 48);
    assert!(
        more(&cuts, &zone("")) >= floor,
        "{} for {floor}",
        more(&cuts, &zone(""))
    );
}

/// The glue of 20 cuts costs a key, the shared block of the set and the owner of each record,
/// beside 20 cuts whose servers sit outside the zone and need none.
#[test]
fn the_glue_counts() {
    let outside = zone(&lines(20, "c# IN NS ns.c#.example.net."));
    let inside = zone(&(lines(20, "c# IN NS ns.c#") + &lines(20, "ns.c# IN A 192.0.2.1")));
    let floor = 20 * (32 + dns_proto::heap_block(16 + RECORD) + 32);
    assert!(
        more(&inside, &outside) >= floor,
        "{} for {floor}",
        more(&inside, &outside)
    );
}

/// Warnings, the policy, the values of `zone.toml` and the reason of a stop each count what they
/// hold. The base for each is the same zone without it.
#[test]
fn the_warnings_the_policy_the_overrides_and_a_stop_count() {
    let base = zone("");
    let mut warned = zone("");
    let file = "f".repeat(1_000);
    warned.warnings = vec![ZoneWarning::Unread {
        id: ZoneId::new("home-arpa").unwrap(),
        file,
    }];
    assert!(more(&warned, &base) >= 1_000, "a warning");

    let names: Vec<NamePattern> = (0..30)
        .map(|n| NamePattern::parse(&format!("h{n}.home.arpa")).unwrap())
        .collect();
    let rule = UpdateRule::new(
        vec![IpNet::parse("10.0.0.0/8").unwrap()],
        names,
        UpdateTypes::Every,
        false,
    )
    .unwrap();
    let policed = zone("").with_policy(UpdatePolicy::new(vec![rule]));
    assert!(more(&policed, &base) >= 30 * 32, "a policy");
    // The keys of 16 rules of updates, each a name of 20 octets in wire format.
    let names = vec![NamePattern::parse("*.home.arpa").unwrap()];
    let update_keys: Vec<dns_proto::Name<'static>> = (0..8)
        .map(|n| dns_proto::Name::from_text(&format!("k{n}.upd.example.com")).unwrap())
        .collect();
    let keyed_rule =
        UpdateRule::with_keys(Vec::new(), update_keys, names, UpdateTypes::Every, false).unwrap();
    let keyed_policy = zone("").with_policy(UpdatePolicy::new(vec![keyed_rule; 16]));
    let name = size_of::<dns_proto::Name<'static>>();
    assert!(
        more(&keyed_policy, &base) >= 16 * 8 * (name + 20),
        "the keys of the rules of updates"
    );

    let networks: Vec<IpNet> = (0..64u8)
        .map(|n| IpNet::new([10, 0, 0, n].into(), 32).unwrap())
        .collect();
    let rules = TransferRules::new(vec![TransferRule::new(networks.clone()).unwrap(); 16]).unwrap();
    let overrides = Overrides::new(None, None, Some(networks)).with_transfer(Some(rules));
    let net = size_of::<IpNet>();
    let opened = zone("").with_overrides(overrides.clone());
    assert!(more(&opened, &base) >= 17 * 64 * net, "the overrides");
    // The keys of a rule, each a name of 20 octets in wire format.
    let keys: Vec<dns_proto::Name<'static>> = (0..8)
        .map(|n| dns_proto::Name::from_text(&format!("k{n}.xfr.example.com")).unwrap())
        .collect();
    let keyed = TransferRules::new(vec![TransferRule::with_keys(Vec::new(), keys).unwrap(); 16]);
    let keyed = zone("").with_overrides(Overrides::new(None, None, None).with_transfer(keyed));
    // Each name holds its 20 wire octets on the heap, beside its slot in the list.
    let name = size_of::<dns_proto::Name<'static>>();
    assert!(
        more(&keyed, &base) >= 16 * 8 * (name + 20),
        "the keys of the rules and their names"
    );
    let targets: Vec<std::net::SocketAddr> = (1..=16u8)
        .map(|n| std::net::SocketAddr::new([192, 0, 2, n].into(), 53))
        .collect();
    let notifying = zone("").with_overrides(
        overrides
            .clone()
            .with_notify(Some(crate::NotifyTargets::new(targets.clone()).unwrap())),
    );
    assert!(
        more(&notifying, &opened) >= 16 * size_of::<std::net::SocketAddr>(),
        "the notify list"
    );
    // The key of the NOTIFY, a name of 128 octets in wire format on the heap.
    let long = format!("{}.{}.", "k".repeat(63), "l".repeat(62));
    let signing = zone("").with_overrides(
        overrides
            .clone()
            .with_notify_key(Some(dns_proto::Name::from_text(&long).unwrap())),
    );
    assert!(more(&signing, &opened) >= 128, "the key of the NOTIFY");
    // The primaries and the networks of a secondary, each on their own, so a charge that dropped
    // either list falls below its bound.
    let addresses = 8 * size_of::<std::net::SocketAddr>();
    let primaries = || targets[..8].to_vec();
    let secondary = zone("").with_overrides(
        overrides
            .clone()
            .with_notifiers(crate::Notifiers::new(primaries(), None)),
    );
    assert!(more(&secondary, &opened) >= addresses, "the primaries");
    let from: Vec<IpNet> = (0..64u8)
        .map(|n| IpNet::new([10, 1, 0, n].into(), 32).unwrap())
        .collect();
    let notified = zone("").with_overrides(
        overrides
            .clone()
            .with_notifiers(crate::Notifiers::new(primaries(), Some(from))),
    );
    assert!(more(&notified, &secondary) >= 64 * net, "the notify_from");
    // The key that must sign a NOTIFY in, a name of 128 octets, on the notifiers.
    let keyed =
        zone("").with_overrides(overrides.with_notifiers(
            crate::Notifiers::new(primaries(), None).map(|notifiers| {
                notifiers.with_key(Some(dns_proto::Name::from_text(&long).unwrap()))
            }),
        ));
    assert!(more(&keyed, &secondary) >= 128, "the key of the primaries");

    let mut stopped = zone("");
    stopped.stopped = Some(Arc::from("r".repeat(1_000)));
    assert!(more(&stopped, &base) >= 1_000, "a reason");
}

/// The warnings of a copy each count the names that they hold. Each warning is charged with its
/// names about 200 octets long, against the same warning with names of 12 octets, so a warning that
/// dropped one of its names from the charge would fall below the bound.
#[test]
fn the_warnings_of_a_copy_count_their_names() {
    let long = |first: &str| {
        let labels = vec!["a".repeat(60); 3].join(".");
        Name::from_text(&format!("{first}.{labels}.home.arpa")).unwrap()
    };
    let short = |first: &str| Name::from_text(&format!("{first}.home.arpa")).unwrap();
    let id = || ZoneId::new("home-arpa").unwrap();
    let warnings = |name: &dyn Fn(&str) -> Name<'static>| {
        [
            ZoneWarning::NoGlue {
                id: id(),
                cut: name("c"),
            },
            ZoneWarning::TargetIsAlias {
                id: id(),
                name: name("n"),
                rtype: dns_proto::RecordType::MX,
                target: name("t"),
            },
            ZoneWarning::TargetBelowDname {
                id: id(),
                name: name("n"),
                rtype: dns_proto::RecordType::MX,
                target: name("t"),
                dname: name("d"),
            },
            ZoneWarning::NullMxBeside {
                id: id(),
                name: name("m"),
            },
            ZoneWarning::AliasModeBeside {
                id: id(),
                name: name("s"),
                rtype: dns_proto::RecordType::HTTPS,
            },
            ZoneWarning::DsDigestLength {
                id: id(),
                name: name("ds"),
                digest_type: dns_proto::DigestType::SHA256,
                bytes: 5,
                expected: 32,
            },
            ZoneWarning::MixedLifetimes {
                id: id(),
                name: name("mixed"),
                rtype: dns_proto::RecordType::A,
                signatures: false,
            },
        ]
    };
    let charged = |warning: &ZoneWarning| {
        let mut warned = zone("");
        warned.warnings = vec![warning.clone()];
        warned.footprint()
    };
    for ((long, short), names) in warnings(&long)
        .iter()
        .zip(&warnings(&short))
        .zip([1, 2, 3, 1, 1, 1, 1])
    {
        let more = charged(long).saturating_sub(charged(short));
        assert!(more >= names * 170, "{long}: {more}");
    }
}

/// A map counts its capacity, not its entries: room for 10,000 names is charged though none is
/// there. Compiling leaves such room where it moves names to the cuts.
#[test]
fn the_room_of_a_map_counts() {
    let base = zone("");
    let mut roomy = zone("");
    roomy.names.reserve(10_000);
    let floor = 10_000 * size_of::<(Vec<u8>, crate::Held)>();
    assert!(
        more(&roomy, &base) >= floor,
        "{} for {floor}",
        more(&roomy, &base)
    );
}

/// A stopped zone keeps its name and drops its records, so it costs less than its live version,
/// and still the block of the zone and its reason.
#[test]
fn a_stopped_zone_costs_less_than_its_live_version() {
    let live = zone(&lines(100, "h# IN A 192.0.2.1"));
    let stopped = live.with_stopped(Arc::from("a test"));
    assert!(stopped.footprint() < zone(&lines(100, "h# IN A 192.0.2.1")).footprint());
    assert!(stopped.footprint() >= size_of::<Zone>() + 16 + 32);
}

/// A table of std reports 3 entries for 4 buckets, 7 for 8, and 7/8 of its buckets past that, and a
/// table with tombstones can report less. The charge is the fewest buckets for the capacity, with
/// one control octet each and 16 more, as a block, and a table holds 4 buckets at least.
#[test]
fn a_table_is_charged_by_its_buckets() {
    use super::table;
    let block = dns_proto::heap_block;
    assert_eq!(table::<u64>(0), 0);
    assert_eq!(
        table::<u64>(1),
        block(4 * 9 + 16),
        "a table holds 4 buckets at least"
    );
    assert_eq!(table::<u64>(3), block(4 * 9 + 16));
    assert_eq!(table::<u64>(5), block(8 * 9 + 16));
    assert_eq!(table::<u64>(7), block(8 * 9 + 16));
    assert_eq!(table::<u64>(14), block(16 * 9 + 16));
    assert_eq!(table::<u64>(896), block(1024 * 9 + 16));
    let map: std::collections::HashMap<u64, ()> = (0..900).map(|key| (key, ())).collect();
    assert!(table::<(u64, ())>(map.capacity()) >= block(1024 * 9 + 16));
}

/// A zone whose compile took most names out of its map for the cuts holds settled maps: no more
/// room than a fresh map of the same entries, so its capacity is the charge of its buckets. The
/// map of names held about 7/8 of 32,768 buckets while it read the file, before the cuts took 2 of
/// each 3 names out.
#[test]
fn a_zone_that_compile_cut_down_holds_settled_maps() {
    let cut = zone(&lines(
        9_550,
        "c# IN NS ns.c#\nns.c# IN A 192.0.2.1\nh# IN A 192.0.2.2",
    ));
    assert_eq!(cut.cuts.len(), 9_550);
    let fresh =
        |len: usize| std::collections::HashMap::<Vec<u8>, ()>::with_capacity(len).capacity();
    assert!(
        cut.names.len() < 10_000,
        "the cuts took the names of the cuts and of the glue"
    );
    assert!(
        cut.names.capacity() <= fresh(cut.names.len()),
        "{}",
        cut.names.capacity()
    );
    assert!(cut.glue.capacity() <= fresh(cut.glue.len()));
}

/// Times stored after removals hold no room for them: a map of 896 times emptied of all gives a
/// zone with no table of times. Its control, a zone that keeps one time, holds a table.
#[test]
fn times_stored_after_removals_hold_no_room() {
    let mut zone = zone("h IN A 192.0.2.1 ;refreshed=2026-10-21T12:00:00Z\n");
    let kept = zone.times.clone();
    let mut emptied = kept.clone();
    emptied.reserve(896);
    emptied.clear();
    zone.keep_times(emptied);
    assert_eq!(zone.times.capacity(), 0);
    zone.keep_times(kept);
    assert!(zone.times.capacity() >= 1);
}

/// The index of a signed zone has heap blocks of its own, beside the records of the overlay.
///
/// Break: leave the index out of the sum of the overlay.
#[test]
fn the_index_of_a_signed_zone_counts() {
    let owners: Vec<String> = (0..50)
        .map(|at| format!("{}{at:02}", "n".repeat(60)))
        .collect();
    let body: String = owners
        .iter()
        .map(|owner| format!("{owner} IN A 192.0.2.1\n"))
        .collect();
    let source = zone(&body);
    let soa = source
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let ttl = Ttl::new(3_600).unwrap();
    let apex = source.apex().clone();
    let dnskey = Record::new(apex, Class::IN, ttl, RData::Dnskey(key));
    // Each key of the fifty names has more than 60 octets and each has its offset, and each hash
    // has 20 octets.
    for (chain, least) in [
        (
            crate::fixtures::signed_chain(&source, 1, 2),
            owners.len() * (60 + 4),
        ),
        (
            crate::fixtures::signed_nsec3_chain(&source, 1, 2),
            owners.len() * 20,
        ),
    ] {
        let mut overlay = vec![dnskey.clone()];
        overlay.extend(chain);
        let signed = source.clone().with_signed(soa.clone(), overlay).unwrap();
        let held = signed.signed().unwrap();
        let index = held.index_heap_bound();
        assert!(index >= least, "{index}");
        let rest = sum([
            heap_block(16 + size_of::<crate::Signed>()),
            held.soa.heap_bound(),
            held.fields.mname.heap_bound(),
            held.fields.rname.heap_bound(),
            map(&held.owners, records),
            records(&held.apex_any),
        ]);
        assert_eq!(super::signed(held), rest + index);
    }
}
