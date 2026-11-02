//! The incremental answers of `docs/12-zone-replication/03-ixfr.md`. Each run of differences reads
//! back through `Reader` and applies through `zone::testing::apply_strict`, which takes a deletion
//! of a record only where the copy holds it in that exact form. Every zone is padded: a zone of
//! three records holds no difference, and its tests would pass for the wrong reason.

use super::*;
use crate::transfer::{TransferKind, Transfers, run_footprint};
use zone::testing::{Secondary, apply_strict};
use zone::{Fresh, Publish, Published};

/// The client of every test, which the rules of [`kept`] allow.
const CLIENT: &str = "192.0.2.1";

/// `example.test.` at `serial`: its SOA, its NS and `ns`, and the hosts `h00` to `h23` at
/// `192.0.2.100` to `192.0.2.123`, each of `moved` at its own last octet in place, and each of
/// `added` as a new host.
fn padded(serial: u32, moved: &[(u8, u8)], added: &[&str]) -> zone::Zone {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
         @ IN NS ns.example.test.\nns IN A 192.0.2.53\n"
    );
    for host in 0..24u8 {
        let last = moved
            .iter()
            .find(|(moved, _)| *moved == host)
            .map_or(100 + host, |(_, last)| *last);
        text.push_str(&format!("h{host:02} IN A 192.0.2.{last}\n"));
    }
    for name in added {
        text.push_str(&format!("{name} IN A 192.0.2.250\n"));
    }
    zone_of("example.test.", &text, None, None)
}

/// The versions of the tests: 2, then 3 with `h03` moved, then 4 with `h07` moved and `new` added.
fn versions() -> [zone::Zone; 3] {
    [
        padded(2, &[], &[]),
        padded(3, &[(3, 203)], &[]),
        padded(4, &[(3, 203), (7, 207)], &["new"]),
    ]
}

/// The set that serves the last of `versions`, with the list that publishing each of them in turn
/// gives: the first one fresh for `fresh`, each next one a generation over every owner.
fn listed_from(fresh: Fresh, versions: &[zone::Zone]) -> Arc<zone::Zones> {
    let id = versions[0].id().clone();
    let mut before = zone::Zones::new(Vec::new(), zone::Served::Upstream).expect("no zone");
    for (at, version) in versions.iter().enumerate() {
        let after = if at == 0 {
            zone::Zones::new(vec![version.clone()], zone::Served::Upstream).expect("one zone")
        } else {
            before.with_zone(version.clone()).expect("the same apex")
        };
        let how = match at {
            0 => Publish::Fresh(fresh),
            _ => Publish::Generation,
        };
        let published = [Published { id: &id, how }];
        before = after
            .with_published(&before, &published)
            .expect("a publish of the zone of the set")
            .zones;
    }
    Arc::new(before)
}

/// [`listed_from`] after a start.
fn listed(versions: &[zone::Zone]) -> Arc<zone::Zones> {
    listed_from(Fresh::Start, versions)
}

/// The operator's zone of `set`, behind its `Arc`.
fn served(set: &zone::Zones) -> &Arc<zone::Zone> {
    set.at_apex(&Name::from_text("example.test.").expect("a name"))
        .expect("the zone")
}

/// The run of `set` from `serial`, with the SOA record that ends it.
fn run_of(
    set: &zone::Zones,
    serial: u32,
) -> (Record<'static>, Vec<Arc<dns_proto::transfer::Difference>>) {
    let list = set.differences(served(set)).expect("a list");
    let run = list
        .since(serial)
        .expect("a difference from the serial")
        .to_vec();
    (list.soa().clone(), run)
}

/// The counts of a transfer for [`CLIENT`], which has started one.
fn counts(limits: super::super::TransferLimits) -> Arc<Transfers> {
    let counts = Arc::new(Transfers::new(limits));
    counts.start(CLIENT.parse().expect("an address"), Instant::now());
    counts
}

/// The incremental transfer of the run of `set` from `serial`, admitted by `counts`.
fn incremental(set: &zone::Zones, serial: u32, counts: &Arc<Transfers>) -> Transfer {
    let (soa, run) = run_of(set, serial);
    let footprint = run_footprint(&soa, &run);
    let place = counts
        .place(CLIENT.parse().expect("an address"), Instant::now())
        .expect("a place");
    let held = place.with_run(footprint).expect("room for the run");
    let ctx = context(CLIENT, Transport::Tcp);
    Transfer::incremental(served(set), (soa, run), &ixfr(serial), &ctx, held)
}

/// The stream of `transfer`, an answer to an IXFR from `serial`, reads back whole, to the
/// records of `zone`.
fn reads_whole_from(transfer: &Transfer, serial: u32, zone: &zone::Zone) {
    let mode = Mode::Ixfr {
        serial,
        datagram: false,
    };
    let Transferred::Whole { soa, records } = read_back(transfer, mode) else {
        panic!("not a whole zone");
    };
    let mut got = records;
    got.push(soa);
    let order: Vec<&Record<'static>> = zone.transfer_order().collect();
    assert_eq!(
        sorted(&got),
        sorted(order[..order.len() - 1].iter().copied())
    );
}

/// The differences of a stream that reads back as incremental from `serial`, applied strictly to
/// the copy of `from`.
fn applied(transfer: &Transfer, serial: u32, from: &zone::Zone) -> Secondary {
    let Transferred::Incremental { differences, .. } = read_back(
        transfer,
        Mode::Ixfr {
            serial,
            datagram: false,
        },
    ) else {
        panic!("not an incremental answer");
    };
    apply_strict(&Secondary::of(from), differences.iter()).expect("a strict apply")
}

/// An incremental transfer sends the SOA of the zone, the records of each difference of its run,
/// and the SOA again, so the reader reads it as incremental, and the strict apply of its
/// differences to the copy at the serial of the client gives the zone that serves. The control:
/// the same set as a whole transfer reads back whole. Break: a body without its closing SOA gives
/// a stream that the reader ends early.
#[test]
fn an_incremental_transfer_sends_the_soa_its_differences_and_the_soa() {
    let versions = versions();
    let set = listed(&versions);
    let counts = counts(roomy());
    for (serial, from) in [(2, &versions[0]), (3, &versions[1])] {
        let transfer = incremental(&set, serial, &counts);
        assert_eq!(transfer.kind(), TransferKind::IxfrIncremental);
        assert_eq!(
            applied(&transfer, serial, from),
            Secondary::of(&versions[2])
        );
    }
    let held = counts
        .admit(
            CLIENT.parse().expect("an address"),
            served(&set),
            Instant::now(),
        )
        .expect("room");
    let ctx = context(CLIENT, Transport::Tcp);
    let whole = Transfer::whole(served(&set), &ixfr(2), &ctx, TransferKind::IxfrWhole, held);
    reads_whole_from(&whole, 2, &versions[2]);
}

/// An incremental transfer holds no version of its zone: the counts hold no version, its run is
/// in the budget while it runs, and both go back when it drops. The control: a whole transfer of
/// the same zone holds one version. Break: a run held as `Retained::Version` counts a version.
#[test]
fn an_incremental_transfer_holds_no_version_of_its_zone() {
    let set = listed(&versions());
    let counts = counts(roomy());
    let zone = Arc::clone(served(&set));
    let before = Arc::strong_count(&zone);
    let transfer = incremental(&set, 2, &counts);
    let (soa, run) = run_of(&set, 2);
    assert_eq!(counts.holding(), (0, 1));
    assert_eq!(
        counts.reserved(),
        (run_footprint(&soa, &run), run_footprint(&soa, &run))
    );
    assert_eq!(Arc::strong_count(&zone), before);
    drop(transfer);
    assert_eq!(counts.holding(), (0, 0));
    assert_eq!(counts.reserved(), (0, 0));
    let held = counts
        .admit(CLIENT.parse().expect("an address"), &zone, Instant::now())
        .expect("room");
    assert_eq!(counts.holding(), (1, 1));
    drop(held);
}

/// The gate of incremental answers is shut by default: a set that holds a list still gets the
/// whole zone for a client behind it, as `02-axfr.md` answers. The control: the set holds the run
/// that a client at 2 would get. Break: `Incremental` as the default sends the run.
#[tokio::test]
async fn the_gate_is_whole_by_default() {
    assert_eq!(crate::Settings::default().ixfr, crate::Ixfr::Whole);
    let set = listed(&versions());
    assert_eq!(run_of(&set, 2).1.len(), 2);
    let service = DnsService::new()
        .with_transfer_limits(roomy())
        .with_zones(Arc::clone(&set));
    let settings = crate::Settings {
        zone_transfer: rules(&[&[CLIENT]]),
        ..service.settings()
    };
    let service = service.built_with(settings);
    let whole = transfer(ask(&service, &ixfr(2), context(CLIENT, Transport::Tcp)).await);
    assert_eq!(whole.kind(), TransferKind::IxfrWhole);
    reads_whole_from(&whole, 2, served(&set));
}
