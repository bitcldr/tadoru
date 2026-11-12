//! The expiry sweep (task 19 of `11-console-parity/01-zone-editing.md`, decision 496), each case
//! with its zone, its times and what goes and stays written out. Each serial is written by hand.

use super::*;
use crate::journal::{Noted, Removal, Transaction};
use crate::{Files, Notes, Refreshed, ReplayError, ZoneError, ZoneId};
use dns_proto::Name;
use std::time::{Duration, SystemTime};

/// 2027-01-15T08:00:00Z, the limit of most sweeps here.
const T: u64 = 1_800_000_000;

/// A day.
const DAY: u64 = 86_400;

/// The head of each zone here: a SOA at serial 1 and the NS of the apex at `ns`, with no time.
const HEAD: &str = "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\nns A 192.0.2.53\n";

/// The mark of the expiry time `seconds`.
fn mark(seconds: u64) -> String {
    format!(" ;expires={}", crate::civil::moment_text(seconds))
}

/// The zone `home.arpa` of `text`, read with `record_expiry` where `keyed` says so.
fn read(text: &str, keyed: bool) -> Zone {
    Zone::read_files(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &Files::one(text).with_record_expiry(keyed),
    )
    .unwrap()
}

/// The zone of `lines` after [`HEAD`], with the key. `{t}` is the mark of [`T`], and `{t+1}`,
/// `{t-10}` and `{t+day}` the marks of those times.
fn zone(lines: &str) -> Zone {
    let lines = lines
        .replace("{t}", &mark(T))
        .replace("{t+1}", &mark(T + 1))
        .replace("{t-10}", &mark(T - 10))
        .replace("{t+day}", &mark(T + DAY));
    read(&format!("{HEAD}{lines}"), true)
}

fn at(seconds: u64) -> Expiry {
    Expiry::new(seconds).unwrap()
}

/// The sweep of `zone` at `limit`, with the scheme `Increment`.
fn sweep(zone: &Zone, limit: u64) -> ExpirySweep {
    zone.remove_expired(at(limit), SerialScheme::Increment, SystemTime::UNIX_EPOCH)
        .unwrap()
}

fn removes(sweep: &ExpirySweep) -> (&Change, &Zone) {
    match &sweep.outcome {
        SweepOutcome::Removes { change, zone } => (change, zone),
        other => panic!("a sweep that removes, not {other:?}"),
    }
}

fn refused(sweep: &ExpirySweep) -> (&ZoneError, &Change) {
    match &sweep.outcome {
        SweepOutcome::Refused { error, change } => (error, change),
        other => panic!("a refused sweep, not {other:?}"),
    }
}

/// `owner TYPE`, the owner in lower case.
fn text(record: &Record<'_>) -> String {
    format!(
        "{} {}",
        record.name.to_string().to_ascii_lowercase(),
        record.record_type()
    )
}

/// What a change removes past its SOA, sorted: the served records, and `off owner TYPE` for each
/// record turned off.
fn gone(change: &Change) -> Vec<String> {
    let mut all: Vec<String> = change
        .removed
        .iter()
        .filter(|record| record.record_type() != RecordType::SOA)
        .map(text)
        .chain(
            change
                .off_removed
                .iter()
                .map(|record| format!("off {}", text(record))),
        )
        .collect();
    all.sort();
    all
}

/// What the sweep of `zone` at `limit` removes, as [`gone`] gives it, where it removes.
fn removed(zone: &Zone, limit: u64) -> Vec<String> {
    gone(removes(&sweep(zone, limit)).0)
}

/// The record that `zone` holds, served or off, as `owner TYPE`, where one such record is there.
fn held(zone: &Zone, wanted: &str) -> Option<Record<'static>> {
    let mut found = zone
        .holds()
        .chain(zone.turned_off())
        .filter(|record| text(record) == wanted);
    let record = found.next().cloned();
    assert!(found.next().is_none(), "{wanted} is one record");
    record
}

/// The frame of `change` from the serial `from` to `to`.
fn frame(change: &Change, (from, to): (u32, u32)) -> Transaction {
    Transaction::change(1, (from, to), 0, [0; 16], change).unwrap()
}

/// A record due at the limit goes, and one a second after it stays, with its notes; a sweep a
/// second before the first time removes nothing. The change removes the SOA at serial 1 and adds
/// it at 2, and the replay of its frame is the zone after. The record that goes loses its notes.
/// Break: `time < limit` for `time <= limit` in `due`.
#[test]
fn a_record_due_at_the_limit_goes_and_one_a_second_later_stays() {
    let before = zone("a TXT \"a\"{t} the first\nb TXT \"b\"{t+1} the second\n");
    let a = held(&before, "a.home.arpa. TXT").unwrap();
    let b = held(&before, "b.home.arpa. TXT").unwrap();
    let b_notes = before.notes_of(&b).cloned();
    assert_eq!(before.expiry_of(&a).map(Expiry::get), Some(T));

    let swept = sweep(&before, T);
    let (change, after) = removes(&swept);
    assert_eq!(gone(change), ["a.home.arpa. TXT"]);
    assert_eq!(swept.left, 0);
    let serials: Vec<u32> = change
        .removed
        .iter()
        .chain(&change.added)
        .filter_map(|record| match &record.rdata {
            RData::Soa(soa) => Some(soa.serial),
            _ => None,
        })
        .collect();
    assert_eq!(serials, [1, 2]);
    assert_eq!(change.added.len(), 1);
    assert!(change.notes().is_empty() && change.times().is_empty());
    assert_eq!(after.soa().serial, 2);
    assert!(held(after, "a.home.arpa. TXT").is_none());
    assert!(after.notes_of(&a).is_none() && after.expiry_of(&a).is_none());
    assert_eq!(after.notes_of(&b).cloned(), b_notes);
    assert_eq!(after.expiry_of(&b).map(Expiry::get), Some(T + 1));
    assert_eq!(&before.replay(&frame(change, (1, 2))).unwrap(), after);

    assert_eq!(sweep(&before, T - 1).outcome, SweepOutcome::Nothing);
    assert_eq!(
        removed(&before, T + 1),
        ["a.home.arpa. TXT", "b.home.arpa. TXT"]
    );
}

/// The serial moves once, by the scheme of the zone, from the SOA as the zone holds it, and the
/// comment of the SOA follows it: `Increment` gives 2, `UnixTime` at 1,800,000,000 seconds gives
/// that number, and `Date` on 2027-01-15 gives 2027011500. Break: move the serial twice
/// (`scheme.next` of `scheme.next`).
#[test]
fn a_sweep_moves_the_serial_once_by_its_scheme() {
    let text = format!(
        "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300 ; the soa\n@ NS ns\nns A 192.0.2.53\n\
         a TXT \"a\"{}\n",
        mark(T)
    );
    let before = read(&text, true);
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(T);
    for (scheme, serial) in [
        (SerialScheme::Increment, 2),
        (SerialScheme::UnixTime, 1_800_000_000),
        (SerialScheme::Date, 2_027_011_500),
    ] {
        let swept = before.remove_expired(at(T), scheme, now).unwrap();
        let (change, after) = removes(&swept);
        assert_eq!(after.soa().serial, serial, "{scheme:?}");
        let RData::Soa(added) = &change.added[0].rdata else {
            panic!("the SOA after");
        };
        assert_eq!(added.serial, serial);
        assert_eq!(after.soa_comment().map(|c| c.as_str()), Some("the soa"));
    }
}

/// The oldest go first, and a tie goes in canonical DNS order, across the bound of 1,000 records:
/// 998 records at T-10, `y` at T-5, then `z.a` and `a.z` at T. Canonical order puts `z.a` before
/// `a.z`, the order of the zone the other way. So the sweep takes the 998, `y` and `z.a`, and
/// leaves `a.z`, which the next sweep takes. A record at T+1 is not due. Breaks: sort the groups
/// by `zone_order`; sort the newest first; a bound of 1,001 records.
#[test]
fn the_oldest_go_first_and_a_tie_goes_in_canonical_order_across_the_bound() {
    let mut lines: String = (0..998)
        .map(|at| format!("g{at} TXT \"g\"{}\n", mark(T - 10)))
        .collect();
    lines.push_str(&format!("y TXT \"y\"{}\n", mark(T - 5)));
    lines.push_str(&format!(
        "a.z TXT \"a\"{}\nz.a TXT \"z\"{}\n",
        mark(T),
        mark(T)
    ));
    lines.push_str(&format!("w TXT \"w\"{}\n", mark(T + 1)));
    let before = zone(&lines);

    let first = sweep(&before, T);
    let (change, after) = removes(&first);
    assert_eq!(change.removed.len(), 1_001, "the SOA and 1,000 records");
    let names = gone(change);
    assert!(names.contains(&"y.home.arpa. TXT".to_owned()));
    assert!(names.contains(&"z.a.home.arpa. TXT".to_owned()));
    assert!(names.contains(&"g997.home.arpa. TXT".to_owned()));
    assert!(!names.contains(&"a.z.home.arpa. TXT".to_owned()));
    assert_eq!(first.left, 1);
    assert!(held(after, "a.z.home.arpa. TXT").is_some());
    assert!(held(after, "w.home.arpa. TXT").is_some());

    let second = sweep(after, T);
    let (change, after) = removes(&second);
    assert_eq!(gone(change), ["a.z.home.arpa. TXT"]);
    assert_eq!(second.left, 0);
    assert_eq!(after.soa().serial, 3);
    assert_eq!(sweep(after, T).outcome, SweepOutcome::Nothing);
}

/// A TXT record of 230 strings of 255 octets.
fn big(owner: &str, time: u64) -> String {
    format!(
        "{owner} TXT {}{}\n",
        format!("\"{}\" ", "x".repeat(255)).repeat(230),
        mark(time)
    )
}

/// The bound of 1 MiB stops at the first group that does not fit: 17 large records at T-10 fill
/// the frame to 1,001,635 octets, so the large record at T-5 does not fit, and the small record at
/// T-1 after it stays too, though it fits. Breaks: `continue` past a group that does not fit in
/// `select`; a size of 0 for each group.
#[test]
fn the_bound_of_one_mib_stops_at_the_first_group_that_does_not_fit() {
    let mut lines: String = (0..17).map(|at| big(&format!("b{at}"), T - 10)).collect();
    lines.push_str(&big("big", T - 5));
    lines.push_str(&format!("small TXT \"s\"{}\n", mark(T - 1)));
    let before = zone(&lines);
    let swept = sweep(&before, T);
    let (change, after) = removes(&swept);
    assert_eq!(change.removed.len(), 18, "the SOA and the 17");
    assert!(gone(change).iter().all(|name| name.starts_with('b')));
    assert_eq!(swept.left, 2);
    assert!(held(after, "big.home.arpa. TXT").is_some());
    assert!(held(after, "small.home.arpa. TXT").is_some());
    let mut bytes = Vec::new();
    frame(change, (1, 2)).write(&mut bytes).unwrap();
    assert_eq!(bytes.len(), 1_001_635);
}

/// A record turned off goes at its time, as a removal while off, with its notes. One turned off
/// with a later time stays. The replay of the frame is the zone after. Break: skip the records
/// turned off in `due`.
#[test]
fn a_record_turned_off_goes_while_off() {
    let before = zone(";off old TXT \"o\"{t} before the move\n;off later TXT \"l\"{t+1}\n");
    let old = held(&before, "old.home.arpa. TXT").unwrap();
    let swept = sweep(&before, T);
    let (change, after) = removes(&swept);
    assert_eq!(gone(change), ["off old.home.arpa. TXT"]);
    let written = frame(change, (1, 2));
    let hows: Vec<Removal> = written.removed.iter().map(|removed| removed.how).collect();
    assert_eq!(hows, [Removal::Deleted, Removal::DeletedWhileOff]);
    assert_eq!(text(&written.removed[1].record), "old.home.arpa. TXT");
    assert_eq!(after.turned_off().len(), 1);
    assert_eq!(text(&after.turned_off()[0]), "later.home.arpa. TXT");
    assert!(after.notes_of(&old).is_none());
    assert_eq!(&before.replay(&written).unwrap(), after);
}

/// A record with a time of aging and an expiry time goes at its expiry time, and its time of aging
/// goes with it. A record with a stale time of aging and a later expiry time stays, and so does a
/// record with a time of aging alone: the expiry sweep reads no time of aging. Breaks: read
/// `time_of` in place of `expiry_of` in `due`; drop the times of every record after the sweep.
#[test]
fn a_record_with_a_time_of_aging_and_an_expiry_time() {
    let aged = " ;refreshed=2026-10-01T00:00:00Z";
    let before = zone(&format!(
        "a TXT \"a\"{aged}{{t}}\nb TXT \"b\"{aged}{{t+day}}\nc TXT \"c\"{aged}\n"
    ));
    let a = held(&before, "a.home.arpa. TXT").unwrap();
    let b = held(&before, "b.home.arpa. TXT").unwrap();
    let c = held(&before, "c.home.arpa. TXT").unwrap();
    let old = Refreshed::new(1_790_812_800).unwrap();
    assert_eq!(before.time_of(&a), Some(old));
    let swept = sweep(&before, T);
    let (change, after) = removes(&swept);
    assert_eq!(gone(change), ["a.home.arpa. TXT"]);
    assert!(after.time_of(&a).is_none() && after.expiry_of(&a).is_none());
    assert_eq!(after.time_of(&b), Some(old));
    assert_eq!(after.expiry_of(&b).map(Expiry::get), Some(T + DAY));
    assert_eq!(after.time_of(&c), Some(old));
}

/// Every NS of the apex with an expiry time can go, the last one included, and the NS with none
/// stays, so the rule of the apex holds after. A zone that breaks the rule, read under the hook,
/// would lose every NS of the apex: the sweep is refused with `NoApexNs` and removes nothing.
/// Break: answer `Removes` with the zone before where the rebuild refuses.
#[test]
fn every_timed_ns_of_the_apex_can_go_and_the_untimed_one_stays() {
    let before = zone("@ NS ns2{t}\n@ NS ns3{t}\nns2 A 192.0.2.2\nns3 A 192.0.2.3\n");
    let swept = sweep(&before, T);
    let (change, after) = removes(&swept);
    assert_eq!(gone(change), ["home.arpa. NS", "home.arpa. NS"]);
    let apex: Vec<String> = after
        .holds()
        .filter(|record| record.record_type() == RecordType::NS)
        .map(|record| record.rdata.to_string())
        .collect();
    assert_eq!(apex, ["ns.home.arpa."]);

    let alone = format!(
        "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns{}\nns A 192.0.2.53\n",
        mark(T)
    );
    let broken = crate::notes::without_apex_ns_expiry(|| read(&alone, true));
    let swept = sweep(&broken, T);
    let (error, change) = refused(&swept);
    assert!(matches!(error, ZoneError::NoApexNs { .. }), "{error:?}");
    assert_eq!(gone(change), ["home.arpa. NS"]);
}

/// 999 records at T-10 and a cut with its NS, its DS and its glue at T: the delegation goes whole
/// or waits. The first sweep takes the 999 and leaves the 3, and the second takes the delegation.
/// Split, the 1,000th record is the NS and the DS stays at a name with no cut, which `DsPlace`
/// refuses at each try (ZE-P-001). Control: with 997 records first, one sweep takes all. Break:
/// `delegations` gives no delegation.
#[test]
fn a_delegation_with_its_ds_goes_whole_across_the_bound() {
    let cut = "lab NS ns.lab{t}\n\
               lab DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF{t}\n\
               ns.lab A 192.0.2.54{t}\n";
    let older = |count: usize| -> String {
        (0..count)
            .map(|at| format!("g{at} TXT \"g\"{}\n", mark(T - 10)))
            .collect()
    };
    let before = zone(&format!("{}{cut}", older(999)));
    let first = sweep(&before, T);
    let (change, after) = removes(&first);
    assert_eq!(change.removed.len(), 1_000, "the SOA and the 999");
    assert_eq!(first.left, 3);
    let second = sweep(after, T);
    let (change, _) = removes(&second);
    assert_eq!(
        gone(change),
        [
            "lab.home.arpa. DS",
            "lab.home.arpa. NS",
            "ns.lab.home.arpa. A"
        ]
    );

    let fits = zone(&format!("{}{cut}", older(997)));
    let swept = sweep(&fits, T);
    let (change, _) = removes(&swept);
    assert_eq!(change.removed.len(), 1_001);
    assert_eq!(swept.left, 0);
}

/// A cut with two NS records, each with its own glue, all at T, after 999 records at T-10. Split
/// between the two NS records, the glue of the first sits below the cut with no NS that names it,
/// which `BelowCut` refuses at each try (ZE-P-001). Whole, the four wait for the next sweep, which
/// takes them. Break: `delegations` gives no delegation.
#[test]
fn two_ns_records_of_a_cut_and_their_glue_go_together() {
    let mut lines: String = (0..999)
        .map(|at| format!("g{at} TXT \"g\"{}\n", mark(T - 10)))
        .collect();
    lines.push_str(
        "lab NS ns1.lab{t}\nlab NS ns2.lab{t}\nns1.lab A 192.0.2.61{t}\nns2.lab A 192.0.2.62{t}\n",
    );
    let before = zone(&lines);
    let first = sweep(&before, T);
    let (_, after) = removes(&first);
    assert_eq!(first.left, 4);
    assert_eq!(
        removed(after, T),
        [
            "lab.home.arpa. NS",
            "lab.home.arpa. NS",
            "ns1.lab.home.arpa. A",
            "ns2.lab.home.arpa. A"
        ]
    );
}

/// The glue of a cut that expires a day before its NS waits for it, and both go at the time of the
/// NS. Alone, the glue would go first, and `NoGlue` would refuse every sweep of the zone until the
/// NS is due. A plain record due at T goes at T all the same. Break: give a delegation the earliest
/// time of its members in place of the latest.
#[test]
fn the_glue_of_a_cut_waits_for_its_ns() {
    let before = zone("lab NS ns.lab{t+day}\nns.lab A 192.0.2.54{t}\nnote TXT \"n\"{t}\n");
    let first = sweep(&before, T);
    let (change, after) = removes(&first);
    assert_eq!(gone(change), ["note.home.arpa. TXT"]);
    assert_eq!(sweep(after, T + DAY - 1).outcome, SweepOutcome::Nothing);
    assert_eq!(
        removed(after, T + DAY),
        ["lab.home.arpa. NS", "ns.lab.home.arpa. A"]
    );
}

/// Two cuts tied by one glue record are one delegation: `a` and `b` both name `ns.b`, which sits
/// below `b`. The glue and the NS of `a` are due at T, and the NS of `b` a day later, so all three
/// wait for it. Taken with `a`, the glue would leave `b` with no address (`NoGlue`). Break: join no
/// two cuts in `delegations`.
#[test]
fn cuts_that_share_glue_are_one_delegation() {
    let before = zone("a NS ns.b{t}\nb NS ns.b{t+day}\nns.b A 192.0.2.70{t}\n");
    assert_eq!(sweep(&before, T).outcome, SweepOutcome::Nothing);
    assert_eq!(
        removed(&before, T + DAY),
        ["a.home.arpa. NS", "b.home.arpa. NS", "ns.b.home.arpa. A"]
    );
}

/// A delegation that the operator timed against a rule of a cut: an NS with a time whose glue has
/// none. The sweep is refused with `BelowCut`, its change names the NS, and the same sweep again
/// gives the same refusal, since nothing left the zone. Control: the delegation with both timed
/// goes. Break: answer `Removes` with the zone before where the rebuild refuses.
#[test]
fn a_sweep_that_breaks_a_rule_removes_nothing() {
    let before =
        zone("lab NS ns.lab{t}\nlab NS ns2.lab\nns.lab A 192.0.2.54\nns2.lab A 192.0.2.55\n");
    let swept = sweep(&before, T);
    let (error, change) = refused(&swept);
    assert!(matches!(error, ZoneError::BelowCut { .. }), "{error:?}");
    assert_eq!(gone(change), ["lab.home.arpa. NS"]);
    assert_eq!(sweep(&before, T), swept);

    let control =
        zone("lab NS ns.lab{t}\nlab NS ns2.lab\nns.lab A 192.0.2.54{t}\nns2.lab A 192.0.2.55\n");
    assert_eq!(
        removed(&control, T),
        ["lab.home.arpa. NS", "ns.lab.home.arpa. A"]
    );
}

/// A zone that no sweep takes is refused before any record is read: a zone of this build, one
/// turned off, a stopped zone, a frozen zone, and a zone without `record_expiry`. Without the key,
/// a mark is comment text, and a zone that holds an expiry time from a replay of a frame is refused
/// all the same. Control: the same frame onto the zone with the key, which the sweep takes. Break:
/// drop the check of `record_expiry`.
#[test]
fn a_zone_that_no_sweep_takes_is_refused() {
    let lines = format!("{HEAD}a TXT \"a\"{}\n", mark(T));
    let keyed = read(&lines, true);
    let refusal = |zone: &Zone| {
        zone.remove_expired(at(T), SerialScheme::Increment, SystemTime::UNIX_EPOCH)
            .unwrap_err()
    };
    let mut built_in = keyed.clone();
    built_in.origin = Origin::BuiltIn;
    assert_eq!(refusal(&built_in), NotSwept::BuiltIn);
    assert_eq!(refusal(&keyed.clone().with_enabled(false)), NotSwept::Off);
    assert_eq!(
        refusal(&keyed.clone().with_stopped("damaged".into())),
        NotSwept::Stopped
    );
    let frozen = keyed.clone().with_frozen(Some(crate::journal::Frozen {
        sequence: 1,
        serial: 1,
        since: 0,
    }));
    assert_eq!(refusal(&frozen), NotSwept::Frozen);
    assert_eq!(refusal(&read(&lines, false)), NotSwept::ExpiryOff);

    let plain = format!("{HEAD}a TXT \"a\"\n");
    let record = held(&read(&plain, false), "a.home.arpa. TXT").unwrap();
    let noted = Change::default()
        .with_notes(vec![Noted {
            record,
            notes: Notes::new(None, Expiry::new(T)),
        }])
        .unwrap();
    let note = frame(&noted, (1, 1));
    let unkeyed = read(&plain, false).replay(&note).unwrap();
    assert_eq!(
        unkeyed.expiry_of(&noted.notes()[0].record).map(Expiry::get),
        Some(T)
    );
    assert_eq!(refusal(&unkeyed), NotSwept::ExpiryOff);
    let keyed = read(&plain, true).replay(&note).unwrap();
    assert_eq!(removed(&keyed, T), ["a.home.arpa. TXT"]);
}

/// A replay of a frame of a sweep is refused as the sweep is, so the writer of task 20 can trust
/// either. Here the change of a refused sweep, replayed, breaks the same rule.
#[test]
fn the_replay_of_a_refused_change_breaks_the_same_rule() {
    let before =
        zone("lab NS ns.lab{t}\nlab NS ns2.lab\nns.lab A 192.0.2.54\nns2.lab A 192.0.2.55\n");
    let swept = sweep(&before, T);
    let (error, change) = refused(&swept);
    let Err(ReplayError::Broken { error: broken, .. }) = before.replay(&frame(change, (1, 2)))
    else {
        panic!("the replay breaks a rule");
    };
    assert_eq!(&broken, error);
}

/// The zone of most seeds of `record_expiry`: a server of the apex with no time and one with a
/// time, a delegation with its DS and glue at one time, a cut whose glue expires before its NS,
/// a record with a time of aging and an expiry time, a record turned off with an expiry time, a
/// record at the limit of the seed `edge`, and a static address.
const SEED_ZONE: &str = "$TTL 300\n@ SOA ns admin 1 3600 600 604800 30 ; the soa\n@ NS ns\n\
    @ NS ns2 ;expires=2026-09-20T00:00:00Z\nns A 192.0.2.53\nns2 A 192.0.2.52\n\
    lab NS ns.lab ;expires=2026-09-02T00:00:00Z\n\
    lab DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF \
    ;expires=2026-09-02T00:00:00Z\n\
    ns.lab A 192.0.2.54 ;expires=2026-09-02T00:00:00Z\n\
    far NS ns.far ;expires=2026-10-01T00:00:00Z\n\
    ns.far A 192.0.2.55 ;expires=2026-09-05T00:00:00Z\n\
    pc A 192.0.2.10 ;refreshed=2026-09-03T00:00:00Z ;expires=2026-09-10T00:00:00Z the pc\n\
    ;off old TXT \"o\" ;expires=2026-09-04T00:00:00Z before the move\n\
    edge TXT \"e\" ;expires=2026-09-10T22:00:00Z\n\
    static A 192.0.2.99\n";

/// A zone of a seed whose sweep a rule refuses: a timed NS of a cut whose glue has no time.
const SEED_REFUSED: &str = "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\n\
    ns A 192.0.2.53\nlab NS ns.lab ;expires=2026-09-02T00:00:00Z\nlab NS ns2.lab\n\
    ns.lab A 192.0.2.54\nns2.lab A 192.0.2.55\n";

/// The seeds of the fuzz target `record_expiry`: twelve bytes of choices, then a zone. The choices
/// are the scheme, the limit, the time of the serial, the count and the pattern of the generated
/// lines, and the key. Here a sweep at a time before every mark and after each, each scheme, the
/// bound of 1,000 records by generated lines of many times and of one, the bound of 1 MiB, lines
/// turned off and lines with a time of aging, generated cuts across the bound, a refusal, a limit
/// far from the marks, and the key off. Written by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone
/// seeds`, and held to that writer here.
#[test]
fn seeds_for_the_record_expiry_target() {
    let autumn = |days: u32| (days * 86_400) << 1 | 1;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/record_expiry");
    let bare = "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\nns A 192.0.2.53\n";
    // The label, the scheme, the limit, the time of the serial, then the count, the pattern and
    // the key.
    type Seed<'a> = (&'a str, u8, u32, u32, [u8; 3], &'a str);
    let seeds: [Seed<'_>; 14] = [
        ("before", 0, autumn(0), 0, [0, 0, 0], SEED_ZONE),
        ("sweep", 0, autumn(30), 0, [0, 0, 0], SEED_ZONE),
        ("edge", 0, autumn(9) + 2 * 79_200, 0, [0, 0, 0], SEED_ZONE),
        (
            "unix-time",
            1,
            autumn(60),
            2_000_000_000,
            [0, 0, 0],
            SEED_ZONE,
        ),
        ("date", 2, autumn(60), 1_790_812_800, [0, 0, 0], SEED_ZONE),
        ("bound", 0, autumn(120), 0, [200, 3, 0], bare),
        ("one-time", 0, autumn(120), 0, [200, 0x83, 0], bare),
        ("octets", 0, autumn(120), 0, [30, 0x45, 0], bare),
        ("off", 0, autumn(45), 0, [40, 0x27, 0], SEED_ZONE),
        ("aging", 0, autumn(45), 0, [40, 0x15, 0], SEED_ZONE),
        ("cuts", 0, autumn(120), 0, [140, 0x89, 0], bare),
        ("refused", 0, autumn(30), 0, [0, 0, 0], SEED_REFUSED),
        ("far", 0, 0x2000_0000, 0, [2, 1, 0], SEED_ZONE),
        ("key-off", 0, autumn(30), 0, [8, 3, 1], SEED_ZONE),
    ];
    for (label, scheme, limit, serial, [count, pattern, key], text) in seeds {
        let mut bytes = vec![scheme];
        bytes.extend_from_slice(&limit.to_be_bytes());
        bytes.extend_from_slice(&serial.to_be_bytes());
        bytes.extend_from_slice(&[count, pattern, key]);
        bytes.extend_from_slice(text.as_bytes());
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}
