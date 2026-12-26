//! The way out of a stop of the witness at the apex of a signed zone: `accept`, `raise` and `reset`,
//! and each text that names one of them. The node has a zone with a policy, a held zone with none,
//! and a plain zone beside them, whose texts and writes stay as they are for every server.

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, RecordType, Rrsig, Ttl,
};
use zone::ZoneId;
use zone::signed_file::{Base, Change, Denial, Encoded, Made, Policy};

use super::commands::{listed, stopped};
use super::restore_frozen::{FAR, HEAD, damage_tail, frozen_node, lab_journal, preflight_of};
use super::restore_frozen::{checked, revision_of};
use super::*;
use crate::command::signing::guard::tests::{adopted, hold, serve_signed, signed_meta};
use crate::command::signing::guard::{Candidate, Protected};
use crate::command::signing::lost::tests::{Keys, lose};
use crate::command::witness::command::raise_room;
use crate::command::witness::gate::row_stop_text;
use crate::command::witness::way_out::needs_max_expire;
use crate::command::witness::{
    HeldRow, RestoreOutcome, WitnessAccepted, WitnessCommandDone, WitnessCommandError,
    restore_judgments,
};

/// The largest serial that a raise from the first serial 0 takes.
const LAST: u32 = (1 << 31) - 2;

const PLAIN: &str = "kind = \"primary\"\n";

/// The three zones: `example.test` with a policy at serial 1, `held.test` with none and a hold, and
/// the plain `lab.test`, each of the two at serial 100. The server is stopped.
fn node() -> tempfile::TempDir {
    let meta = |name: &str| format!("name = \"{name}.test\"\n{PLAIN}");
    let records = |name: &str| {
        format!(
            "$TTL 300\n@ IN SOA ns.{name}.test. admin.{name}.test. (100 3600 600 604800 300)\n\
             @ IN NS ns.{name}.test.\nns IN A 192.0.2.7\n"
        )
    };
    let files = ["held", "lab"].map(|name| {
        [
            (format!("zones/{name}-test/zone.toml"), meta(name)),
            (format!("zones/{name}-test/records.zone"), records(name)),
        ]
    });
    let files: Vec<(&str, &str)> = files
        .iter()
        .flatten()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let dir = adopted(&signed_meta(), &files);
    hold(&dir, "held.test");
    dir
}

/// The row of `apex` in the store of `dir`, from the first serial 0.
pub(super) fn put_row(dir: &tempfile::TempDir, apex: &str, serial: u32, state: WitnessState) {
    let mut put = row(&rows_of(dir), "lab.test").unwrap().clone();
    put.apex = wire(apex);
    put.zone_id = Some(apex.replace('.', "-"));
    put.first = Serial::new(0);
    put.serial = Serial::new(serial);
    put.state = state;
    let store = state::testing::witness(&state_root(dir)).unwrap();
    store.write_row_as_is(&put).unwrap();
}

/// [`node`] after a restore, with a fenced row of each zone.
fn fenced_node() -> tempfile::TempDir {
    let dir = node();
    put_row(&dir, "example.test", 500, WitnessState::Fenced);
    put_row(&dir, "held.test", 600, WitnessState::Fenced);
    put_row(&dir, "lab.test", 50, WitnessState::Fenced);
    dir
}

/// [`node`] after a loss of its witness, which takes the hold too, so the hold comes again.
fn lost_node() -> tempfile::TempDir {
    let dir = node();
    state::testing::witness_dropped(&state_root(&dir)).unwrap();
    drop(started(&dir, NOW + 20, |_| {}));
    let held = rows_of(&dir).signing.holds;
    if !held.iter().any(|hold| hold.apex == wire("held.test")) {
        hold(&dir, "held.test");
    }
    dir
}

/// Write that a change of the signing of `apex` did not end: the end of its signing, which no start
/// of this build carries out.
pub(super) fn open_step(dir: &tempfile::TempDir, apex: &str) {
    let file = state_root(dir).join(state::STATE_FILE);
    let connection = rusqlite::Connection::open(file).unwrap();
    connection
        .execute(
            "INSERT INTO signing_decisions (command, kind, decided_at) VALUES ('d1', 'leave', 1)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO signing_targets
             (command, apex, name, zone_id, row, fact, ends_hold, audit, cleanup, state)
             VALUES ('d1', ?1, ?2, 'z', 'stays', 'end', 0, ?3, 'none', 'owed')",
            rusqlite::params![wire(apex), apex, [7_u8; 16]],
        )
        .unwrap();
}

pub(super) fn accept(dir: &tempfile::TempDir) -> WitnessAccepted {
    stopped(dir)
        .witness()
        .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 30))
        .unwrap()
}

pub(super) fn raise(
    dir: &tempfile::TempDir,
    apex: &str,
    serial: Serial,
    max_expire: Option<u32>,
) -> Result<WitnessCommandDone, WitnessCommandError> {
    stopped(dir).witness().raise_witness(
        apex,
        serial,
        max_expire,
        None,
        "uid:1000",
        UnixSeconds::new(NOW + 40),
    )
}

/// The text of a refusal.
fn refused<T>(done: Result<T, WitnessCommandError>) -> String {
    match done {
        Err(WitnessCommandError::Refused(words)) => words,
        Err(error) => panic!("{error}"),
        Ok(_) => panic!("no refusal"),
    }
}

/// Why `accept` left out the zone `id`.
pub(super) fn left_out<'a>(accepted: &'a WitnessAccepted, id: &str) -> Option<&'a str> {
    let zone = |(zone, _): &&(ZoneId, String)| zone.as_str() == id;
    let found = accepted.left_out.iter().find(zone);
    found.map(|(_, why)| why.as_str())
}

/// Write the signed version `serial` of the zone `id` at `apex` to its file `at`, which is the
/// committed one or the next one.
fn write_version(dir: &tempfile::TempDir, id: &str, apex: &str, serial: u32, at: &str) {
    let id = ZoneId::new(id).unwrap();
    let name = Name::from_text(apex).unwrap();
    let text = "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let zone = zone::Zone::read(id.clone(), name.clone(), text).unwrap();
    let mut soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let RData::Soa(fields) = &mut soa.rdata else {
        panic!("no SOA");
    };
    fields.serial = Serial::new(serial);
    let algorithm = Algorithm::ECDSAP256SHA256;
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        algorithm,
        vec![1; 64],
    );
    let tag = key.key_tag();
    let signature = Rrsig::new(
        RecordType::SOA,
        algorithm,
        2,
        300,
        2_000_000_000,
        1_900_000_000,
        tag,
        name.clone(),
        vec![2; 64],
    );
    let record = |rdata| Record::new(name.clone(), Class::IN, Ttl::new(300).unwrap(), rdata);
    let mut overlay = vec![record(RData::Dnskey(key)), record(RData::Rrsig(signature))];
    overlay.extend(zone::fixtures::signed_chain(&zone, tag, 2));
    let encoded = Encoded::of(&zone.with_signed(soa, overlay).unwrap()).unwrap();
    let made = Made {
        key: [3; 32],
        policy: Policy {
            algorithm,
            split_keys: false,
            denial: Denial::Nsec,
            signature_days: 30,
        },
        base: Base::NoRow,
        change: Change::Renewal,
    };
    let directory = state_root(dir).join(crate::ZONES_DIR).join(id.as_str());
    std::fs::create_dir_all(&directory).unwrap();
    let mut file = std::fs::File::create(directory.join(at)).unwrap();
    encoded.write_to(&made, &mut file).unwrap();
}

/// `accept` writes the row of the plain zone alone, with the text and the write of today, and names
/// the raise of each signed zone from its row, the estimate and the last serial with room. The
/// serial of the source takes no part: one of the two sources is behind its row, and a source far
/// past it changes nothing. Break: the policy asked alone, so the held zone is accepted at the
/// serial of its source.
#[test]
fn accept_writes_no_row_of_a_signed_zone() {
    let _open = settings::open_signing_for_tests();
    let dir = fenced_node();
    let before = rows_of(&dir);
    let accepted = accept(&dir);
    let written = accepted.written.as_ref().unwrap();
    assert_eq!(written.rows.len(), 1);
    let rows = rows_of(&dir);
    for (id, apex, lowest, serial) in [
        ("example-test", "example.test", 501, 10_500),
        ("held-test", "held.test", 601, 10_600),
    ] {
        assert_eq!(row(&rows, apex), row(&before, apex));
        let why = left_out(&accepted, id).unwrap();
        for part in [
            format!("zone {id} is signed, so its files do not say which serial"),
            format!("run `tadoru zone witness raise {apex}. {serial}`"),
            format!("takes a serial from {lowest} to {LAST}"),
            String::from("Then start the server"),
        ] {
            assert!(why.contains(&part), "{part}: {why}");
        }
        assert!(!why.contains("accept"), "{why}");
        raise(&dir, apex, Serial::new(serial), None).unwrap();
    }
    assert_eq!(left_out(&accepted, "lab-test"), None);
    let lab = row(&rows, "lab.test").unwrap();
    assert_eq!(
        (lab.state, lab.serial),
        (WitnessState::Served, Serial::new(100))
    );
}

/// [`fenced_node`] after a loss of the facts of the signing and before the next start, so no hold is
/// there yet. The row of `held.test` is behind its source, so `accept` can write that zone.
fn facts_lost() -> tempfile::TempDir {
    let dir = fenced_node();
    put_row(&dir, "held.test", 60, WitnessState::Fenced);
    rusqlite::Connection::open(state_root(&dir).join(state::STATE_FILE))
        .unwrap()
        .execute("DELETE FROM signing_holds", [])
        .unwrap();
    lose(&dir);
    dir
}

fn accept_with(dir: &tempfile::TempDir, keys: &Keys) -> WitnessAccepted {
    let manager = keys.clone().given(stopped(dir));
    let witness = manager.witness();
    let accepted = witness.accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 30));
    accepted.unwrap()
}

/// The state and the serial of the row of `apex`.
fn stands(dir: &tempfile::TempDir, apex: &str) -> (WitnessState, u32) {
    let rows = rows_of(dir);
    let row = row(&rows, apex).unwrap();
    (row.state, row.serial.value())
}

/// After a loss of the facts, the key file of a name says that it was served signed, so `accept`
/// leaves its zone out with the raise and accepts the plain zone. A prepared file alone says it too,
/// and the case of the name plays no part. It writes no hold. The control: with no key file, the
/// zone gets the serial of its source, and with no loss no key file is opened. Break: the names of
/// the store alone.
#[cfg(debug_assertions)]
#[test]
fn accept_asks_the_key_files_after_a_loss() {
    let _open = settings::open_signing_for_tests();
    let (prepared, _) = crate::command::witness::restore_keys::tests::key("held.test");
    // The directory of a key file can have the id of another zone.
    for (case, keys, is_known) in [
        ("none", Keys::default(), false),
        ("a key", Keys::default().of("any-zone", "HELD.test"), true),
        (
            "prepared",
            Keys::default().prepared("any-zone", Ok(prepared)),
            true,
        ),
    ] {
        let dir = facts_lost();
        let before = rows_of(&dir).signing;
        let accepted = accept_with(&dir, &keys);
        let why = left_out(&accepted, "held-test");
        assert_eq!(why.is_some(), is_known, "{case}");
        let raise = "run `tadoru zone witness raise held.test. 10060`";
        assert!(why.is_none_or(|why| why.contains(raise)), "{case}: {why:?}");
        let held = match is_known {
            true => (WitnessState::Fenced, 60),
            false => (WitnessState::Served, 100),
        };
        assert_eq!(stands(&dir, "held.test"), held, "{case}");
        assert_eq!(stands(&dir, "lab.test"), (WitnessState::Served, 100));
        assert_eq!(rows_of(&dir).signing, before, "{case}");
    }
    let dir = fenced_node();
    let keys = Keys::default().damaged("any-zone");
    accept_with(&dir, &keys);
    assert_eq!(keys.opened(), 0);
}

/// Where key files do not say their names, `accept` leaves each stopped primary out and names each
/// file, because no log does. It also says what comes before the move of a file: the raise of its
/// zone, whose row a later `accept` then leaves as it is. Breaks: the first file alone, and no word
/// of the raise.
#[test]
fn accept_names_each_key_file_that_does_not_read() {
    let _open = settings::open_signing_for_tests();
    let dir = facts_lost();
    let before = rows_of(&dir);
    let damaged = Keys::default().damaged("held-test").damaged("other-zone");
    let accepted = accept_with(&dir, &damaged);
    assert!(accepted.written.is_none());
    assert_eq!(accepted.exit(), 1);
    for id in ["held-test", "lab-test"] {
        let why = left_out(&accepted, id).unwrap();
        for part in [
            "so accept wrote no row of it",
            "secrets/dnssec/held-test/keys.toml does not say which zone was signed",
            "secrets/dnssec/other-zone/keys.toml does not say which zone was signed",
            "Before you move a key file away, run `tadoru zone witness raise` for its zone",
        ] {
            assert!(why.contains(part), "{part}: {why}");
        }
        assert!(!why.contains("The log"), "{why}");
    }
    assert_eq!(rows_of(&dir), before);

    raise(&dir, "held.test", Serial::new(600), None).unwrap();
    accept_with(&dir, &Keys::default());
    assert_eq!(stands(&dir, "held.test"), (WitnessState::Served, 600));
    assert_eq!(stands(&dir, "lab.test"), (WitnessState::Served, 100));
}

/// A key file that does not read stops no copy at the next start, so `accept` still takes the copy of
/// a secondary and leaves the primary beside it out. Where the witness stops no zone, `accept` opens
/// no key file and leaves nothing out. Breaks: the refusal of the whole command, and the look at the
/// key files with no zone to judge.
#[test]
fn a_damaged_key_file_leaves_the_copies_to_accept() {
    let (dir, manager, _live) = super::copies::secondary();
    super::copies::load(&manager, super::copies::copy_of(5, ""), NOW + 200).unwrap();
    drop(manager);
    lose(&dir);
    let keys = Keys::default().damaged("any-zone");
    let accepted = accept_with(&dir, &keys);
    assert_eq!((accepted.exit(), keys.opened()), (0, 0));

    let store = state::testing::witness(&state_root(&dir)).unwrap();
    for apex in ["example.test", "copy.test"] {
        let mut fenced = row(&rows_of(&dir), apex).unwrap().clone();
        fenced.state = WitnessState::Fenced;
        store.write_row_as_is(&fenced).unwrap();
    }
    drop(store);
    let accepted = accept_with(&dir, &keys);
    assert_eq!(stands(&dir, "copy.test"), (WitnessState::Served, 5));
    assert_eq!(stands(&dir, "example.test").0, WitnessState::Fenced);
    assert_eq!(accepted.left_out.len(), 1);
    assert!(left_out(&accepted, "example-test").is_some());
}

/// With no row, nothing says a serial, so `accept` prints a place for it and the way to find it, and
/// names each serial that this node wrote for the apex, on both sides of the wrap, as it is. Breaks:
/// the larger of the two as a number for the command, and the serial of a version of another apex.
#[test]
fn a_signed_zone_with_no_row_gets_no_number() {
    let _open = settings::open_signing_for_tests();
    let dir = lost_node();
    write_version(
        &dir,
        "example-test",
        "example.test",
        4_294_967_290,
        "signed.zone",
    );
    write_version(&dir, "example-test", "example.test", 5, "signed.next");
    write_version(&dir, "held-test", "other.test", 777, "signed.zone");
    let accepted = accept(&dir);
    let why = left_out(&accepted, "example-test").unwrap();
    for part in [
        "run `tadoru zone witness raise example.test. <serial>`",
        "Ask each secondary for its SOA",
        "This node wrote serial 4294967290 once",
        "This node wrote serial 5 once",
    ] {
        assert!(why.contains(part), "{part}: {why}");
    }
    let why = left_out(&accepted, "held-test").unwrap();
    assert!(why.contains("raise held.test. <serial>`"), "{why}");
    assert!(!why.contains("wrote serial"), "{why}");
    assert_eq!(accepted.written.unwrap().rows.len(), 1);
    assert_eq!(
        row(&rows_of(&dir), "lab.test").unwrap().serial,
        Serial::new(100)
    );
}

/// Every text about a stop of a signed zone has no `accept`, and every text for many zones says that
/// `accept` leaves the signed ones out: the reason of each stop, the log of the start and the list.
/// The control: the plain zone keeps its words, and a node with no signed zone has no such sentence.
/// Break: one of the texts as it is for a plain zone.
#[test]
fn each_text_after_a_loss_or_a_restore_names_the_raise() {
    const SENTENCE: &str = "`tadoru zone witness accept` writes no row of a signed zone";
    let _open = settings::open_signing_for_tests();
    for lost in [false, true] {
        let dir = if lost { lost_node() } else { fenced_node() };
        let mut live = None;
        let logs = super::operator::seen(|| live = Some(started(&dir, NOW + 50, |_| {}).1)).0;
        assert_eq!(logs.contains(SENTENCE), lost, "{logs}");
        let live = live.unwrap();
        for id in ["example-test", "held-test", "lab-test"] {
            let reason = stop_in(&live, id).unwrap().unwrap();
            assert_eq!(reason.contains("accept`"), id == "lab-test", "{reason}");
            let apex = id.replace('-', ".");
            let raises = reason.contains(&format!("tadoru zone witness raise {apex}. "));
            assert!(raises, "{reason}");
        }
        let lines = listed(&dir).unwrap().lines().join("\n");
        assert_eq!(lines.contains(SENTENCE), lost, "{lines}");
    }
    let dir = super::commands::lost_pair();
    let logs = super::operator::seen(|| drop(started(&dir, NOW + 50, |_| {}))).0;
    let lines = listed(&dir).unwrap().lines().join("\n");
    for said in [logs, lines] {
        assert!(!said.contains(SENTENCE), "{said}");
    }
}

/// The words of the stops of a plain zone, as they were before a zone could be signed. Break: the
/// words of a signed zone for each zone.
#[test]
fn the_stops_of_a_plain_zone_keep_their_words() {
    let zone = zone::Zone::read(
        ZoneId::new("lab-test").unwrap(),
        Name::from_text("lab.test").unwrap(),
        "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap();
    let dir = node_with_fenced_lab();
    let rows = rows_of(&dir);
    let text = |row| {
        let candidate = Candidate::Zone(&zone);
        row_stop_text(zone.apex(), candidate, row, &Protected::default())
    };
    assert_eq!(
        text(row(&rows, "lab.test")),
        "witness-fenced: the row of lab.test. in the serial witness came from a restore, and nothing \
         says which serials its secondaries hold. Stop the server, and run `tadoru zone witness \
         accept`, or `tadoru zone witness raise lab.test. <serial>` with the serial that its \
         secondaries hold"
    );
    assert_eq!(
        text(None),
        "witness-history-lost: the serial witness was lost, so nothing says which serials lab.test. \
         served. Stop the server, and run `tadoru zone witness raise lab.test. <serial>` with the \
         serial that its secondaries hold, or `tadoru zone witness accept` where none holds a serial \
         ahead of the one that the zone serves now"
    );
}

/// A node whose only row is a fenced one of `lab.test`.
fn node_with_fenced_lab() -> tempfile::TempDir {
    let dir = super::freeze::seeded_pair();
    put_row(&dir, "lab.test", 7, WitnessState::Fenced);
    dir
}

/// A frozen journal ends at a serial of the source, so it bounds no raise of a signed zone: one past
/// the reach of a thaw from the head is taken, one behind the head too, and one where the journal
/// does not read. A key file says the same as the store after a loss of the facts, and one that does
/// not read blocks nothing. The control: the same zone unsigned is refused, as before. Breaks: the
/// head in the room of each raise, and the names of the store alone.
#[test]
fn a_raise_of_a_signed_zone_counts_from_its_row_alone() {
    for known_by in [
        "nothing",
        "the store",
        "a key file",
        "the store beside a damaged file",
    ] {
        for case in ["past", "behind", "damaged"] {
            let dir = frozen_node();
            let (from, to) = match case {
                "behind" => (
                    Serial::new(HEAD).plus(u32::MAX - 999),
                    HEAD.wrapping_sub(500),
                ),
                _ => (Serial::new(HEAD + 100), FAR + 5),
            };
            let to = Serial::new(to);
            let mut put = row(&rows_of(&dir), "lab.test").unwrap().clone();
            (put.first, put.serial) = (from, from);
            put.state = WitnessState::Fenced;
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            store.write_row_as_is(&put).unwrap();
            drop(store);
            if known_by.starts_with("the store") {
                serve_signed(&dir, "lab.test");
            }
            let keys = match known_by {
                "a key file" => Some(Keys::default().of("any-zone", "lab.test")),
                "the store beside a damaged file" => Some(Keys::default().damaged("any-zone")),
                _ => None,
            };
            let mut manager = stopped(&dir);
            if let Some(keys) = keys {
                lose(&dir);
                manager = keys.given(manager);
            }
            if case == "damaged" {
                std::fs::write(lab_journal(&dir), b"not a journal").unwrap();
            }
            let at = UnixSeconds::new(NOW + 40);
            let witness = manager.witness();
            let done = witness.raise_witness("lab.test", to, None, None, "uid:1000", at);
            let case = format!("{known_by}, {case}");
            if known_by != "nothing" {
                done.unwrap_or_else(|error| panic!("{case}: {error}"));
                assert_eq!(row(&rows_of(&dir), "lab.test").unwrap().serial, to);
                continue;
            }
            let words = refused(done);
            let why = match case.ends_with("damaged") {
                true => "does not read",
                false => "Thaw the zone first",
            };
            assert!(words.contains(why), "{case}: {words}");
        }
    }
}

/// An apex with a step of its signing that did not end gets the way out of that step from each
/// command and in each text, and no command of the witness, which the store refuses. The plain zone
/// beside it is accepted. Breaks: the raise or the reset with no look at the step, and the zone in
/// the write of `accept`, which then refuses the whole write.
#[test]
fn an_apex_with_an_open_step_gets_no_command_of_the_witness() {
    let _open = settings::open_signing_for_tests();
    let dir = fenced_node();
    open_step(&dir, "held.test");
    let says = |text: &str| {
        assert!(
            text.contains("A step of the signing of held.test. did not end"),
            "{text}"
        );
        assert!(
            text.contains("with the build that signed the zone"),
            "{text}"
        );
        for command in ["witness raise", "witness reset", "witness accept"] {
            assert!(!text.contains(command), "{command}: {text}");
        }
    };
    let before = rows_of(&dir);
    says(&refused(raise(&dir, "held.test", Serial::new(700), None)));
    let reset =
        stopped(&dir)
            .witness()
            .reset_witness("held.test", "uid:1000", UnixSeconds::new(NOW + 41));
    says(&refused(reset));
    let accepted = accept(&dir);
    says(left_out(&accepted, "held-test").unwrap());
    assert_eq!(accepted.written.as_ref().unwrap().rows.len(), 1);
    let rows = rows_of(&dir);
    assert_eq!(row(&rows, "held.test"), row(&before, "held.test"));
    let apex = Name::from_text("held.test").unwrap();
    let protected = Protected::of(&rows.signing);
    let (first, last) = (Serial::new(0), Serial::new(1 << 31));
    says(&past_bound_reason(&apex, first, last, &protected));
    says(&spent_reason(&apex, first, last, &protected));
    for row in [row(&rows, "held.test"), None] {
        says(&row_stop_text(&apex, Candidate::Copy, row, &protected));
    }
}

/// The number that a step prints is one that the raise takes, for each first serial and each row,
/// also over the wrap. Where the estimate has no room it is the last serial that fits, and only a row
/// with no room gets the reset. Breaks: the estimate with no look at the room, and the reset where
/// one serial is left.
#[test]
fn each_printed_raise_is_one_that_the_command_takes() {
    let firsts = [0, 1, 7, 1 << 31, u32::MAX - 20_000, u32::MAX - 3, u32::MAX];
    let pasts = [
        0,
        1,
        9_999,
        1 << 30,
        LAST - 10_001,
        LAST - 10_000,
        LAST - 2,
        LAST - 1,
        LAST,
    ];
    for first in firsts.map(Serial::new) {
        for past in pasts {
            let witness = first.plus(past);
            let content = zone::Witnessed::new(first, witness, None, 1, zone::RowState::Fenced);
            let step = HeldRow::of(Some(&content.unwrap()), false, false).step("a.test.", false);
            let step = step.unwrap();
            let printed = step
                .split_once("raise a.test. ")
                .map(|(_, rest)| rest.split('`').next().unwrap().parse().unwrap());
            let room = raise_room(first, witness, None);
            let case = format!("{first} {witness}: {step}");
            assert_eq!(printed.is_some(), room.is_some(), "{case}");
            let (Some(printed), Some((lowest, highest))) = (printed.map(Serial::new), room) else {
                assert!(
                    step.contains("run `tadoru zone witness reset a.test.`"),
                    "{case}"
                );
                continue;
            };
            assert!(
                printed.distance_from(lowest) <= highest.distance_from(lowest),
                "{case}"
            );
            let estimate = past <= LAST - 10_000;
            let wanted = if estimate {
                witness.plus(10_000)
            } else {
                highest
            };
            assert_eq!(printed, wanted, "{case}");
            assert_eq!(step.contains("is an estimate"), estimate, "{case}");
        }
    }
}

/// The last serial with room is printed and taken, and one later the reset. Break: a step that
/// `raise_witness` refuses.
#[test]
fn the_raise_of_a_row_near_its_bound_runs() {
    let dir = node_with_fenced_lab();
    serve_signed(&dir, "lab.test");
    for (serial, wanted) in [
        (LAST - 1, format!("raise lab.test. {LAST}`")),
        (LAST, String::from("reset lab.test.`")),
    ] {
        put_row(&dir, "lab.test", serial, WitnessState::Fenced);
        let accepted = accept(&dir);
        let why = left_out(&accepted, "lab-test").unwrap();
        assert!(why.contains(&wanted), "{why}");
        let done = raise(&dir, "lab.test", Serial::new(serial + 1), None);
        assert_eq!(done.is_ok(), serial < LAST, "{serial}");
    }
}

/// The step has `--max-expire` where the raise refuses without it: for a zone turned off, and for no
/// zone. Break: the flag left out.
#[test]
fn a_step_has_the_largest_expire_where_the_raise_needs_it() {
    let dir = node_with_fenced_lab();
    let live = started(&dir, NOW + 5, |_| {}).1;
    let snapshot = live.load();
    let of = |id: &str| snapshot.zones.iter().find(|zone| zone.id().as_str() == id);
    let on = of("example-test").unwrap();
    assert!(!needs_max_expire(Candidate::Zone(on)));
    let off = on.clone().with_enabled(false);
    for candidate in [Candidate::Zone(&off), Candidate::Nothing] {
        assert!(needs_max_expire(candidate));
    }
    let row = HeldRow::Missing {
        wrote: [None, None],
    };
    let step = row.step("gone.test.", true).unwrap();
    assert!(step.contains("raise gone.test. <serial> --max-expire <seconds>`"));
    assert!(step.contains("As <seconds>, give the largest SOA EXPIRE"));
    let words = refused(raise(&dir, "gone.test", Serial::new(9), None));
    assert!(words.contains("--max-expire"), "{words}");
    raise(&dir, "gone.test", Serial::new(9), Some(60)).unwrap();
}

/// A preflight of a restore that leaves `rows`, fenced, and a hold of `held.test`.
fn preflight_with_hold(rows: &[(&str, u32)]) -> crate::command::witness::WitnessPreflight {
    let mut preflight = preflight_of(rows);
    for row in preflight.rows.values_mut() {
        row.content.state = WitnessState::Fenced;
    }
    preflight.signing = Some(state::RestoredSigning {
        held: vec![state::SigningHold {
            apex: wire("held.test"),
            word: state::HoldWord::None,
            restore: None,
            since: UnixSeconds::new(1),
        }],
        ended: Vec::new(),
        lost: false,
    });
    preflight
}

/// The judgment of a restore says nothing of a held zone, whose steps say all, gives the raise of a
/// zone with a policy, and keeps the words of a plain zone. The line about `accept` comes where a
/// signed zone has no row after a loss. Breaks: a line about the source of a held zone or of one with a
/// policy, and the words of a plain zone for one with a policy.
#[test]
fn a_restore_judges_no_signed_zone_by_its_source() {
    let _open = settings::open_signing_for_tests();
    let dir = node();
    let restored = revision_of(&dir);
    let rows = [("example.test", 500), ("held.test", 600), ("lab.test", 50)];
    let mut preflight = preflight_with_hold(&rows);
    let now = UnixSeconds::new(NOW + 60);
    let judged = restore_judgments(&restored, &preflight, now);
    let said: Vec<(&str, &str)> = judged
        .iter()
        .map(|judged| match &judged.outcome {
            RestoreOutcome::Stops(why) => (judged.zone.as_str(), why.as_str()),
            other => panic!("{other:?}"),
        })
        .collect();
    let [("example-test", signed), ("lab-test", plain)] = said.as_slice() else {
        panic!("{said:?}");
    };
    assert!(signed.contains("raise example.test. 10500`"), "{signed}");
    assert!(!signed.contains("accept"), "{signed}");
    assert!(plain.contains("`tadoru zone witness accept`"), "{plain}");
    // A served row ahead of the source moves a plain zone, and says nothing of a signed one.
    for apex in ["example.test", "lab.test"] {
        let row = preflight.rows.get_mut(&wire(apex)).unwrap();
        row.content.state = WitnessState::Served;
        row.content.serial = Serial::new(500);
    }
    let judged = restore_judgments(&restored, &preflight, now);
    let zones: Vec<&str> = judged.iter().map(|judged| judged.zone.as_str()).collect();
    assert_eq!(zones, ["lab-test"], "{judged:?}");
    assert_eq!(preflight.signed_line(&restored), None);
    preflight.lost = true;
    assert_eq!(preflight.signed_line(&restored), None);
    preflight.rows.remove(&wire("held.test"));
    assert!(preflight.signed_line(&restored).is_some());
    preflight.signing = None;
    assert_eq!(preflight.signed_line(&restored), None);
}

/// A frozen journal out of the reach of a thaw refuses a restore for a plain zone, and for a held
/// zone with no policy, which nothing thaws by its source alone. A zone with a policy passes with a
/// whole journal, whose thaw counts from its source, and with one that does not read, which a remake
/// takes. A damaged frame after the freeze refuses it too, because no command brings that journal back
/// after the restore. Breaks: each held zone passes, and each journal of a zone with a policy passes.
#[test]
fn a_zone_with_a_policy_is_refused_for_a_damaged_frozen_journal_alone() {
    let _open = settings::open_signing_for_tests();
    for damaged in [false, true] {
        for case in ["plain", "held", "policy"] {
            let dir = frozen_node();
            if damaged {
                damage_tail(&dir);
            }
            let mut preflight = preflight_of(&[("lab.test", FAR)]);
            if case != "plain" {
                preflight.signing = preflight_with_hold(&[]).signing;
                preflight.signing.as_mut().unwrap().held[0].apex = wire("lab.test");
            }
            let mut restored = revision_of(&dir);
            if case == "policy" {
                restored = with_policy(restored, "lab-test");
            }
            let refusals =
                super::super::frozen_past_restore(&state_root(&dir), &restored, &preflight, None);
            assert_eq!(
                refusals.is_empty(),
                case == "policy" && !damaged,
                "{case}, damaged {damaged}: {refusals:?}"
            );
            std::fs::write(lab_journal(&dir), b"not a journal").unwrap();
            let refusals =
                super::super::frozen_past_restore(&state_root(&dir), &restored, &preflight, None);
            assert_eq!(
                refusals.is_empty(),
                case == "policy",
                "{case}: {refusals:?}"
            );
        }
    }
    assert!(!checked(&frozen_node(), &preflight_of(&[("lab.test", FAR)]), false).is_empty());
}

/// `restored` with the default policy at the zone `id`.
fn with_policy(mut restored: settings::Unserved, id: &str) -> settings::Unserved {
    let zone = restored
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .unwrap()
        .clone();
    let policy = zone::SigningPolicy::new(
        zone::PolicyAlgorithm::EcdsaP256Sha256,
        Denial::Nsec,
        14,
        false,
    );
    let overrides = zone.overrides().clone().with_signing(Some(policy));
    restored.zones = restored
        .zones
        .with_zones(vec![zone.with_overrides(overrides)])
        .unwrap();
    restored
}

/// Each command of the witness with an apex comes from the type that quotes its arguments. A string
/// that goes on over a line is joined first. Break: such a command in the text itself.
#[test]
fn no_text_writes_an_apex_into_a_command() {
    for (file, source) in [
        ("witness.rs", include_str!("../../witness.rs")),
        ("gate.rs", include_str!("../gate.rs")),
        ("command.rs", include_str!("../command.rs")),
        ("secondaries.rs", include_str!("../command/secondaries.rs")),
        ("restore.rs", include_str!("../restore.rs")),
        ("lines.rs", include_str!("../lines.rs")),
    ] {
        let mut text = String::new();
        for line in source.lines() {
            match line.strip_suffix('\\') {
                Some(line) if !text.is_empty() => text.push_str(line.trim_start()),
                Some(line) => text.push_str(line),
                None => {
                    text.push_str(line.trim_start());
                    text.push('\n');
                }
            }
        }
        for command in ["witness raise {", "witness reset {"] {
            assert!(!text.contains(command), "{file}: {command}");
        }
    }
}

/// The serials that a step says that the zone can serve after its raise.
fn can_serve(step: &str) -> (Serial, Serial) {
    let range = step.split_once("so the zone can serve ").unwrap().1;
    let (lowest, rest) = range.split_once(" to ").unwrap();
    let highest: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let serial = |text: &str| Serial::new(text.parse().unwrap());
    (serial(lowest), serial(&highest))
}

/// The raise is judged by the serial that the zone serves after it, one past its argument. With
/// secondaries at 0 and at the last serial with room, the raise to that last serial is right, and the
/// step names no reset for them. Breaks: a reset named for a secondary at the last serial with room, and
/// a range of the arguments in the place of the served serials.
#[test]
fn a_step_judges_the_serial_that_the_zone_serves_after_the_raise() {
    const RULE: &str = "After a raise the zone serves the serial one past the one that you give, and \
                        that one has to be ahead of the serial of each secondary";
    let dir = node_with_fenced_lab();
    serve_signed(&dir, "lab.test");
    put_row(&dir, "lab.test", LAST - 1, WitnessState::Fenced);
    let accepted = accept(&dir);
    let why = left_out(&accepted, "lab-test").unwrap();
    assert!(why.contains(RULE), "{why}");
    let (_, highest) = can_serve(why);
    for secondary in [0, LAST].map(Serial::new) {
        assert!(highest.is_ahead_of(secondary), "{secondary}: {why}");
    }
    assert!(why.contains(&format!("raise lab.test. {LAST}`")), "{why}");
    assert!(
        why.contains("Only if none of these is right, first run"),
        "{why}"
    );
    assert!(!why.contains("holds"), "{why}");
    raise(&dir, "lab.test", Serial::new(LAST), None).unwrap();
    // This build serves no signed zone, so a plain one at the same row shows what a start serves.
    let dir = node_with_fenced_lab();
    put_row(&dir, "lab.test", LAST - 1, WitnessState::Fenced);
    raise(&dir, "lab.test", Serial::new(LAST), None).unwrap();
    let (manager, live, ..) = started(&dir, NOW + 50, |_| {});
    let now = UnixSeconds::new(NOW + 50);
    manager.witness().run_serial_moves(now);
    let snapshot = live.load();
    let lab = (snapshot.zones.iter()).find(|zone| zone.id().as_str() == "lab-test");
    assert_eq!(lab.unwrap().soa().serial, highest);
    // A raise past it is ahead of one of the two and not of the other.
    assert!(!highest.plus(1).is_ahead_of(Serial::new(0)));

    // With no row, over the wrap: the smallest argument past both is wrong, and one before it right.
    let missing = HeldRow::Missing {
        wrote: [None, None],
    };
    let (step, wrapped) = (
        missing.step("a.test.", false).unwrap(),
        [u32::MAX, LAST - 1],
    );
    for part in [
        RULE,
        "1 to 2147483647 past it",
        "a secondary needs a fresh transfer",
    ] {
        assert!(step.contains(part), "{part}: {step}");
    }
    let right = |raise: u32, held: &[u32]| {
        let serves = Serial::new(raise).plus(1);
        held.iter().all(|held| {
            let past = serves.distance_from(Serial::new(*held));
            assert_eq!(
                serves.is_ahead_of(Serial::new(*held)),
                (1..=i32::MAX as u32).contains(&past)
            );
            serves.is_ahead_of(Serial::new(*held))
        })
    };
    assert!(!right(LAST, &wrapped) && right(LAST - 1, &wrapped));
    // Two serials half the circle apart have no common successor.
    assert!(
        [7, 8, LAST, LAST + 8, u32::MAX]
            .iter()
            .all(|raise| !right(*raise, &[7, 7 + (1 << 31)]))
    );
    let ended = HeldRow::Ended.step("a.test.", false).unwrap();
    assert!(
        ended.contains(RULE) && ended.contains("fresh transfer"),
        "{ended}"
    );
}

/// A held secondary with no copy gets the step of its row: the reset where no raise has room, and the
/// raise with its flag where one has. The plain zone beside it is accepted. The control is the secondary
/// with no hold, in the tests of the copies. Break: the raise to the serial of the primary for each.
#[test]
fn a_held_secondary_with_no_copy_gets_the_step_of_its_row() {
    for (serial, command) in [
        (LAST, "reset copy.test.`"),
        (500, "raise copy.test. 10500 --max-expire <seconds>`"),
    ] {
        let (dir, manager, _live) = super::copies::secondary();
        drop(manager);
        hold(&dir, "copy.test");
        for (apex, serial) in [("copy.test", serial), ("example.test", 1)] {
            let mut put = row(&rows_of(&dir), "example.test").unwrap().clone();
            put.apex = wire(apex);
            (put.first, put.serial) = (Serial::new(0), Serial::new(serial));
            put.state = WitnessState::Fenced;
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            store.write_row_as_is(&put).unwrap();
        }
        let accepted = accept(&dir);
        let why = left_out(&accepted, "copy-test").unwrap();
        assert!(why.contains(command), "{why}");
        assert!(!why.contains("dig soa"), "{why}");
        assert_eq!(accepted.written.unwrap().rows.len(), 1);
    }
}

/// The raise that `reset` prints after a loss runs once its places are filled in: with
/// `--max-expire` where the zone at the apex is turned off, and with none where one serves. Break: no
/// flag there.
#[test]
fn the_raise_that_a_reset_prints_runs() {
    let _open = settings::open_signing_for_tests();
    let meta = format!("name = \"held.test\"\n{PLAIN}enabled = false\n");
    for (enabled, held) in [(false, true), (false, false), (true, true)] {
        let dir = match enabled {
            true => lost_node(),
            false => {
                let text = "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\n\
                            ns IN A 192.0.2.1\n";
                let files = [
                    ("zones/held-test/zone.toml", meta.as_str()),
                    ("zones/held-test/records.zone", text),
                ];
                let dir = adopted(&format!("name = \"example.test\"\n{PLAIN}"), &files);
                state::testing::witness_dropped(&state_root(&dir)).unwrap();
                drop(started(&dir, NOW + 20, |_| {}));
                if held {
                    hold(&dir, "held.test");
                }
                dir
            }
        };
        let done = stopped(&dir).witness().reset_witness(
            "held.test",
            "uid:1000",
            UnixSeconds::new(NOW + 41),
        );
        let words = refused(done);
        let flag = words.contains("raise held.test. <serial> --max-expire <seconds>`");
        assert_eq!(flag, !enabled, "{words}");
        assert_eq!(words.contains("As <seconds>, give"), !enabled, "{words}");
        assert_eq!(
            words.contains("After a raise the zone serves"),
            held,
            "{words}"
        );
        raise(&dir, "held.test", Serial::new(9), flag.then_some(60)).unwrap();
    }
}
