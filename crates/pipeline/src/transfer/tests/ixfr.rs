//! The incremental answers. Each run of differences reads back through `Reader` and applies through
//! `zone::testing::apply_strict`, which takes a deletion of a record only where the copy holds it
//! in that exact form. Every zone is padded: a zone of three records holds no difference, and its
//! tests would pass for the wrong reason.

use super::*;
use crate::transfer::{TransferKind, Transfers, WholeReason, run_footprint};
use dns_proto::Serial;
use zone::testing::{Secondary, apply_strict};
use zone::{Fresh, Publish, Published};

/// The client of every test, which the rules of [`kept`] allow.
const CLIENT: &str = "192.0.2.1";

/// `example.test.` at `serial`: its SOA, its NS and `ns`, and the hosts `h00` to `h23` at
/// `192.0.2.100` to `192.0.2.123`, each of `moved` at its own last octet in place, and each of
/// `added` as a new host.
fn padded(serial: u32, moved: &[(u8, u8)], added: &[&str]) -> zone::Zone {
    padded_with(serial, moved, added, "")
}

/// [`padded`], with the lines `tail` after its records.
fn padded_with(serial: u32, moved: &[(u8, u8)], added: &[&str], tail: &str) -> zone::Zone {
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
    text.push_str(tail);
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
    listed_beside(fresh, versions, &[])
}

/// [`listed_from`], with the zones `others` in the set beside it.
fn listed_beside(fresh: Fresh, versions: &[zone::Zone], others: &[zone::Zone]) -> Arc<zone::Zones> {
    let id = versions[0].id().clone();
    let mut before = zone::Zones::new(Vec::new(), zone::Served::Upstream).expect("no zone");
    for (at, version) in versions.iter().enumerate() {
        let after = if at == 0 {
            let mut zones = vec![version.clone()];
            zones.extend(others.iter().cloned());
            zone::Zones::new(zones, zone::Served::Upstream).expect("the zones")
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
        .since(Serial::new(serial))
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
    let channel = zone::Channel::Plain;
    Transfer::incremental(served(set), (soa, run), &ixfr(serial), &ctx, held, channel)
}

/// The stream of `transfer`, an answer to an IXFR from `serial`, reads back whole, to the
/// records of `zone`.
fn reads_whole_from(transfer: &Transfer, serial: u32, zone: &zone::Zone) {
    let mode = Mode::Ixfr {
        serial: Serial::new(serial),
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
            serial: Serial::new(serial),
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
    let whole = Transfer::whole(
        served(&set),
        &ixfr(2),
        &ctx,
        (TransferKind::IxfrWhole, None),
        held,
        zone::Channel::Plain,
    );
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

/// The gate of incremental answers is shut by default: a set that holds a list still gets the whole
/// zone for a client behind it, as an AXFR answers. The control: the set holds the run that a
/// client at 2 would get. Break: `Incremental` as the default sends the run.
#[tokio::test]
async fn the_gate_is_whole_by_default() {
    assert_eq!(crate::Settings::default().ixfr, crate::Ixfr::Whole);
    let set = listed(&versions());
    assert_eq!(run_of(&set, 2).1.len(), 2);
    let service = DnsService::new()
        .with_transfer_limits(roomy())
        .with_zones(Arc::clone(&set))
        .open_to_every_address();
    let settings = crate::Settings {
        zone_transfer: rules(&[&[CLIENT]]),
        ..service.settings()
    };
    let service = service.built_with(settings);
    let whole = transfer(ask(&service, &ixfr(2), context(CLIENT, Transport::Tcp)).await);
    assert_eq!(whole.kind(), TransferKind::IxfrWhole);
    reads_whole_from(&whole, 2, served(&set));
}

/// A service over `set` with the rules of [`CLIENT`] and the gate `ixfr`.
fn gated(set: &Arc<zone::Zones>, ixfr: crate::Ixfr) -> DnsService {
    gated_under(set, ixfr, roomy())
}

/// [`gated`] under the limits `limits`.
fn gated_under(
    set: &Arc<zone::Zones>,
    ixfr: crate::Ixfr,
    limits: super::super::TransferLimits,
) -> DnsService {
    let service = DnsService::new()
        .with_transfer_limits(limits)
        .with_zones(Arc::clone(set))
        .open_to_every_address();
    let settings = crate::Settings {
        zone_transfer: rules(&[&[CLIENT]]),
        ixfr,
        ..service.settings()
    };
    service.built_with(settings)
}

/// What `service` answers an IXFR from `serial` of `client` over TCP.
async fn ask_from(service: &DnsService, client: &str, serial: u32) -> (Streamed, Vec<u8>) {
    ask(service, &ixfr(serial), context(client, Transport::Tcp)).await
}

/// How many times this thread read a list, by `Zones::differences`.
fn reads() -> usize {
    zone::testing::DIFFERENCES_READ.with(std::cell::Cell::get)
}

/// Under the gate `Incremental`, a client that no rule allows gets its refusal, REFUSED with code
/// 18 and no record, and no list is read for it. The control: the client that the rules allow
/// gets the run, and its decision reads the list. Break: a list read before the check of the
/// client moves the count for the stranger.
#[tokio::test]
async fn a_stranger_gets_its_refusal_and_no_record_under_the_gate() {
    let service = gated(&listed(&versions()), crate::Ixfr::Incremental);
    let before = reads();
    let refused = ask_from(&service, "198.51.100.7", 2).await;
    assert_eq!(coded(&refused), prohibited());
    assert!(single(&refused).0.answers.is_empty());
    assert_eq!(reads(), before);
    let allowed = transfer(ask_from(&service, CLIENT, 2).await);
    assert_eq!(allowed.kind(), TransferKind::IxfrIncremental);
    assert_eq!(reads(), before + 1);
}

/// A client at each start of the list gets the differences from it, which apply strictly to its
/// copy and give the zone that serves. The control: a client at the serial of the zone gets one
/// SOA. Break: the whole list in place of `since(C)` sends the client at 3 the difference from 2
/// too, which the strict apply refuses.
#[tokio::test]
async fn a_client_at_a_start_of_the_list_gets_the_differences_from_it() {
    let versions = versions();
    let service = gated(&listed(&versions), crate::Ixfr::Incremental);
    for (serial, from) in [(2, &versions[0]), (3, &versions[1])] {
        let run = transfer(ask_from(&service, CLIENT, serial).await);
        assert_eq!(run.kind(), TransferKind::IxfrIncremental, "{serial}");
        assert_eq!(run.reason(), None);
        assert_eq!(applied(&run, serial, from), Secondary::of(&versions[2]));
    }
    let current = ask_from(&service, CLIENT, 4).await;
    assert_eq!(single(&current).0.answers.len(), 1);
}

/// A signed IXFR from a start of the list gets its differences in a stream with a seal. Every
/// message carries a TSIG record and checks in order through `StreamCheck`, and what `Reader` reads
/// of the checked messages applies strictly to the copy at the serial of the client.
///
/// Break: a signed IXFR that needs a stream gets a signed REFUSED with code 21.
#[tokio::test]
async fn a_signed_ixfr_streams_its_differences_signed() {
    let versions = versions();
    let service = super::signed::keyed(gated(&listed(&versions), crate::Ixfr::Incremental));
    let (bytes, asked) = super::signed::signed(&ixfr(2), 0x5500);
    let mut out = Vec::new();
    let streamed = service
        .handle_stream(&bytes, context(CLIENT, Transport::Tcp), &mut out)
        .await;
    let run = transfer((streamed, out));
    assert_eq!(run.kind(), TransferKind::IxfrIncremental);
    let messages = super::signed::checked(&asked, &super::signed::sealed(&run));
    let mut reader = Reader::new(
        0x5500,
        Name::from_text("example.test.").expect("a name"),
        Mode::Ixfr {
            serial: Serial::new(2),
            datagram: false,
        },
        Limits {
            records: 1_000,
            messages: 1_000,
            octets: 1 << 20,
        },
    );
    let mut done = None;
    for message in &messages {
        match reader.read(message).expect("a message that reads") {
            Step::More(next) => reader = next,
            Step::Done(read) => {
                done = Some(read);
                break;
            }
        }
    }
    let Some(Transferred::Incremental { differences, .. }) = done else {
        panic!("not an incremental answer");
    };
    assert_eq!(
        apply_strict(&Secondary::of(&versions[0]), differences.iter()).expect("a strict apply"),
        Secondary::of(&versions[2])
    );
}

/// A client at a serial that the list does not start at gets the whole zone: before the list
/// (`not-held`), at a serial behind the zone that it never served (`not-held`), and exactly 2^31
/// away (`undefined`). Each stream reads back whole. The control: a client at the first serial of
/// the same list gets the run. Break: `since` by the nearest older serial sends the client at 2 a
/// run from 3.
#[tokio::test]
async fn a_client_where_no_difference_starts_gets_the_whole_zone_with_its_reason() {
    let versions = versions();
    // A start at 3 emptied the list there, so it holds the difference from 3 alone.
    let service = gated(&listed(&versions[1..]), crate::Ixfr::Incremental);
    let half = 4u32.wrapping_add(1 << 31);
    for (serial, reason) in [
        (2, WholeReason::NotHeld),
        (1, WholeReason::NotHeld),
        (half, WholeReason::Undefined),
    ] {
        let whole = transfer(ask_from(&service, CLIENT, serial).await);
        assert_eq!(
            (whole.kind(), whole.reason()),
            (TransferKind::IxfrWhole, Some(reason)),
            "{serial}"
        );
        reads_whole_from(&whole, serial, &versions[2]);
    }
    let run = transfer(ask_from(&service, CLIENT, 3).await);
    assert_eq!(applied(&run, 3, &versions[1]), Secondary::of(&versions[2]));
}

/// A zone whose list holds no difference, after a start, and a zone with no list at all, each give
/// the whole zone with the reason `empty`. The control: one change later, the client at the old
/// head gets one difference. Break: no list read as `not-held` gives another reason.
#[tokio::test]
async fn an_empty_list_or_none_gets_the_whole_zone_empty() {
    let versions = versions();
    let none = Arc::new(
        zone::Zones::new(vec![versions[1].clone()], zone::Served::Upstream).expect("one zone"),
    );
    for set in [listed(&versions[1..2]), none] {
        let service = gated(&set, crate::Ixfr::Incremental);
        let whole = transfer(ask_from(&service, CLIENT, 2).await);
        assert_eq!(whole.reason(), Some(WholeReason::Empty));
        reads_whole_from(&whole, 2, &versions[1]);
    }
    let service = gated(&listed(&versions[1..]), crate::Ixfr::Incremental);
    let run = transfer(ask_from(&service, CLIENT, 3).await);
    assert_eq!(applied(&run, 3, &versions[1]), Secondary::of(&versions[2]));
}

/// A transfer keeps the run that its decision took: a publish of the zone at 5 after the decision
/// does not change what it sends, which ends at 4 and applies strictly to the zone at 4. The
/// control: a new query after the publish gets the run to 5. Break: a transfer that reads the
/// live set at each message ends at 5.
#[tokio::test]
async fn a_zone_that_changes_after_the_decision_sends_the_old_differences_whole() {
    let versions = versions();
    let service = gated(&listed(&versions), crate::Ixfr::Incremental);
    let run = transfer(ask_from(&service, CLIENT, 2).await);
    let mut five = versions.to_vec();
    five.push(padded(5, &[(3, 203), (7, 207), (9, 209)], &["new"]));
    service.reload_zones(listed(&five), None);
    assert_eq!(applied(&run, 2, &versions[0]), Secondary::of(&versions[2]));
    let after = transfer(ask_from(&service, CLIENT, 2).await);
    assert_eq!(applied(&after, 2, &versions[0]), Secondary::of(&five[3]));
}

/// Under the gate `Whole`, the answers of an AXFR: the whole zone with no reason, and no list read,
/// for a client at each start of the list. The control: the same set under the gate `Incremental`
/// sends the run. Break: the list read under `Whole` moves the count.
#[tokio::test]
async fn under_the_gate_whole_no_list_is_read() {
    let set = listed(&versions());
    let service = gated(&set, crate::Ixfr::Whole);
    let before = reads();
    for serial in [2, 3] {
        let whole = transfer(ask_from(&service, CLIENT, serial).await);
        assert_eq!(
            (whole.kind(), whole.reason()),
            (TransferKind::IxfrWhole, None)
        );
    }
    assert_eq!(reads(), before);
    let open = gated(&set, crate::Ixfr::Incremental);
    let run = transfer(ask_from(&open, CLIENT, 2).await);
    assert_eq!(run.kind(), TransferKind::IxfrIncremental);
}

/// How many times this thread priced a run of differences.
fn priced() -> usize {
    crate::transfer::FOOTPRINTS.with(std::cell::Cell::get)
}

/// A client that finds every place of its address taken gets the SERVFAIL of a limit, and its IXFR
/// from behind costs no read of the list and no walk of a run: the place comes first. The control:
/// once one of its transfers ends, the same IXFR reads the list once, prices its run once, and gets
/// it. Break: the place taken after the list is read moves both counts for the refused client.
#[tokio::test]
async fn a_client_with_no_place_left_costs_no_read_of_the_list() {
    let versions = versions();
    let service = gated(&listed(&versions), crate::Ixfr::Incremental);
    let first = transfer(ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await);
    let second = transfer(ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await);
    let (read, walked) = (reads(), priced());
    let refused = ask_from(&service, CLIENT, 2).await;
    assert_eq!(coded(&refused), (Rcode::SERVFAIL, Vec::new()));
    assert_eq!((reads(), priced()), (read, walked));
    drop(first);
    let run = transfer(ask_from(&service, CLIENT, 2).await);
    assert_eq!((reads(), priced()), (read + 1, walked + 1));
    assert_eq!(applied(&run, 2, &versions[0]), Secondary::of(&versions[2]));
    drop((second, run));
}

/// The delegation of `lab.example.test`, with its glue.
const CUT: &str = "lab IN NS ns.lab\nns.lab IN A 192.0.2.54\n";

/// Under the gate, a hosted zone below the zone keeps its secrets from an IXFR as from
/// an AXFR, at a cut of the zone, below a cut and with no cut: a client outside its `query_from`
/// gets REFUSED with the text of the descendant, and no list is read for it. The control: a client
/// that the hosted zone allows gets the run, which applies strictly. Break: the check of the
/// descendants skipped for an IXFR sends the run.
#[tokio::test]
async fn a_descendant_that_refuses_the_client_refuses_an_ixfr_too() {
    let versions: Vec<zone::Zone> = [(2, vec![]), (3, vec![(3, 203)])]
        .into_iter()
        .map(|(serial, moved)| padded_with(serial, &moved, &[], CUT))
        .collect();
    for apex in [
        "lab.example.test.",
        "x.lab.example.test.",
        "www.example.test.",
    ] {
        for (list, refused) in [(&["10.1.0.0/24"], true), (&["192.0.2.0/24"], false)] {
            let set = listed_beside(Fresh::Start, &versions, &[hosted(apex, list)]);
            let service = gated(&set, crate::Ixfr::Incremental);
            let asked = ask_from(&service, CLIENT, 2).await;
            match refused {
                true => assert_eq!(
                    coded(&asked),
                    (
                        Rcode::REFUSED,
                        vec![(18, super::super::DESCENDANT.to_owned())]
                    ),
                    "{apex}"
                ),
                false => {
                    let run = transfer(asked);
                    assert_eq!(run.kind(), TransferKind::IxfrIncremental, "{apex}");
                    assert_eq!(applied(&run, 2, &versions[0]), Secondary::of(&versions[1]));
                }
            }
        }
    }
}

/// The versions of a cut that only the differences hold: 3 delegates `lab.example.test`, and 4
/// no longer does.
fn cut_between() -> [zone::Zone; 3] {
    [
        padded(2, &[], &[]),
        padded_with(3, &[], &[], CUT),
        padded(4, &[(3, 203)], &[]),
    ]
}

/// A hosted zone at a cut that a difference adds and a later one removes is a descendant too: a
/// client that it refuses gets REFUSED from 2 and from 3, though the zone at 4 holds no cut. The
/// control: a client that it allows gets the run from 2, whose differences add and remove the NS
/// of `lab`, and the run applies strictly. Break: the check of the descendants skipped for an
/// IXFR leaves the second guard alone, which gives the whole zone in place of REFUSED.
#[tokio::test]
async fn a_cut_that_only_the_differences_hold_is_a_descendant_too() {
    let versions = cut_between();
    for (list, refused) in [(&["10.1.0.0/24"], true), (&["192.0.2.0/24"], false)] {
        let below = hosted("lab.example.test.", list);
        let set = listed_beside(Fresh::Start, &versions, &[below]);
        let service = gated(&set, crate::Ixfr::Incremental);
        for serial in [2, 3] {
            let asked = ask_from(&service, CLIENT, serial).await;
            match refused {
                true => assert_eq!(coded(&asked).0, Rcode::REFUSED, "{serial}"),
                false => {
                    let run = transfer(asked);
                    let from = &versions[usize::try_from(serial - 2).expect("small")];
                    assert_eq!(applied(&run, serial, from), Secondary::of(&versions[2]));
                }
            }
        }
        let cuts: Vec<String> = run_of(&set, 2)
            .1
            .iter()
            .flat_map(|difference| difference.cuts().iter().map(ToString::to_string))
            .collect();
        assert_eq!(cuts, ["lab.example.test.", "lab.example.test."]);
    }
}

/// The second guard alone: a hosted zone at an owner of an NS record of the run that
/// refuses the client gives `child`, from the run that adds the cut and from the one that removes
/// it. The control: the same zone that allows the client, and a run whose cut has no hosted zone,
/// give nothing. No test through the decision reaches it, since the descendants refuse such a
/// client first. Break: a guard that never refuses gives nothing for the refused client.
#[test]
fn the_check_of_the_owners_alone_gives_child() {
    let versions = cut_between();
    let client: IpAddr = CLIENT.parse().expect("an address");
    for (list, refuses) in [(&["10.1.0.0/24"], true), (&["192.0.2.0/24"], false)] {
        let set = listed_beside(
            Fresh::Start,
            &versions,
            &[hosted("lab.example.test.", list)],
        );
        for serial in [2, 3] {
            let run = run_of(&set, serial).1;
            assert_eq!(
                super::super::child_refuses(&set, &[], &run, client),
                refuses
            );
        }
    }
    let alone = listed(&versions);
    let run = run_of(&alone, 2).1;
    assert!(!super::super::child_refuses(&alone, &[], &run, client));
}

/// With the zone held by a whole transfer, differences that fit the room left in the retained
/// budget exactly go as a run, and one octet less gives the whole zone with the reason `budget`,
/// which the version already held lets through. The control is the exact boundary. Break: a
/// refusal of the run answered as a limit gives SERVFAIL in place of the whole zone.
#[tokio::test]
async fn a_run_past_the_room_of_the_budget_gets_the_whole_zone() {
    let versions = versions();
    let set = listed(&versions);
    let (soa, run) = run_of(&set, 2);
    let room = served(&set).footprint() + run_footprint(&soa, &run);
    for (less, kind) in [
        (0, TransferKind::IxfrIncremental),
        (1, TransferKind::IxfrWhole),
    ] {
        let limits = super::super::TransferLimits {
            budget: room - less,
            ..roomy()
        };
        let service = gated_under(&set, crate::Ixfr::Incremental, limits);
        let held = transfer(ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await);
        let asked = transfer(ask_from(&service, CLIENT, 2).await);
        assert_eq!(asked.kind(), kind, "{less}");
        match kind {
            TransferKind::IxfrWhole => {
                assert_eq!(asked.reason(), Some(WholeReason::Budget));
                reads_whole_from(&asked, 2, &versions[2]);
            }
            _ => assert_eq!(
                applied(&asked, 2, &versions[0]),
                Secondary::of(&versions[2])
            ),
        }
        drop((held, asked));
    }
}

/// Inside the whole-zone time of its apex, every IXFR over TCP gets the whole zone with the reason
/// `whole-zone-time`, a client at the serial of the zone and one ahead of it too, since a new
/// history can reuse the serial of an old content. The control: the same zone after a start answers
/// the client at its serial or ahead with one SOA, and the one behind with the whole zone and
/// `empty`. Breaks: the check of the whole-zone time after the check of a current serial gives one
/// SOA, and a reason that does not read why the list started empty gives `empty`.
#[tokio::test]
async fn inside_the_whole_zone_time_every_ixfr_gets_the_whole_zone() {
    let versions = versions();
    let at = versions[1].soa().serial;
    for (fresh, quarantined) in [(Fresh::WholeZoneTime, true), (Fresh::Start, false)] {
        let service = gated(
            &listed_from(fresh, &versions[1..2]),
            crate::Ixfr::Incremental,
        );
        for serial in [at, at.plus(5), at.minus(1)] {
            let asked = ask_from(&service, CLIENT, serial.value()).await;
            match (quarantined, at.is_ahead_of(serial)) {
                (true, _) => {
                    let whole = transfer(asked);
                    assert_eq!(whole.reason(), Some(WholeReason::WholeZoneTime), "{serial}");
                    reads_whole_from(&whole, serial.value(), &versions[1]);
                }
                (false, true) => assert_eq!(transfer(asked).reason(), Some(WholeReason::Empty)),
                (false, false) => assert_eq!(single(&asked).0.answers.len(), 1, "{serial}"),
            }
        }
    }
    // The first change after the whole-zone time adds a difference, and the time is over.
    let set = listed_from(Fresh::WholeZoneTime, &versions[1..]);
    assert!(!set.in_whole_zone_time(served(&set)));
    let service = gated(&set, crate::Ixfr::Incremental);
    let run = transfer(ask_from(&service, CLIENT, 3).await);
    assert_eq!(run.kind(), TransferKind::IxfrIncremental);
}

// IXFR over UDP.
mod udp;
// What an operator sees of an answer: its counts, its lines and the gauges.
mod answers;
