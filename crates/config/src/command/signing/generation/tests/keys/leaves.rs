//! A name that leaves the signed state by a save: what the clients, the files, the row, the facts and
//! the ledger have after each end of it, in the same process and after a restart.

use std::path::PathBuf;

use state::{Permission, SigningRows, TargetState};

use super::*;
use crate::command::applying::owner::State;
use crate::command::signing::guard::STOP_OWED;
use crate::command::signing::guard::hooks::permit;
use crate::command::signing::walk::tests::{UNREAD, UNTOLD};
use state::CLEANUP_CANCELLED;

mod asked;
mod deleted;
mod ended;
mod held;
mod receipt;

/// The permission for `example.test` on this thread, until it drops.
pub(in crate::command::signing::generation::tests) struct Permitted;

impl Permitted {
    pub(in crate::command::signing::generation::tests) fn new() -> Self {
        permit(&name(APEX), Some(Permission::asked([7; 16])));
        Self
    }
}

impl Drop for Permitted {
    fn drop(&mut self) {
        permit(&name(APEX), None);
    }
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// What serves at the name after its signing ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    /// The zone that was there, with no signature.
    Zone,
    /// Another zone, whose serial first moves past the row.
    Other,
    /// A zone that is turned off, or one that has no records of its own.
    NoRecords,
    Nothing,
}

fn create(path: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: PathBuf::from(path),
        content: String::from(content),
    }
}

fn delete() -> [Payload; 2] {
    [META, RECORDS].map(|path| Payload::DeleteFile { path: path.into() })
}

/// Each way out of the signed state.
fn ways() -> Vec<(&'static str, Payload, After)> {
    let table_off = format!("{PLAIN}[signing]\nenabled = false\n");
    let zone_off = PLAIN.replace("kind =", "enabled = false\nkind =");
    let secondary = "name = \"example.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n";
    let [meta, records] = delete();
    let moved = [
        meta,
        records.clone(),
        create("zones/other/zone.toml", PLAIN),
        create("zones/other/records.zone", &records_at(APEX, 1, 9)),
    ];
    let renamed = [
        replace(META, &PLAIN.replace(APEX, "renamed.test")),
        replace(RECORDS, &records_at("renamed.test", 1, 9)),
    ];
    vec![
        ("no table", replace(META, PLAIN), After::Zone),
        ("the table is off", replace(META, &table_off), After::Zone),
        (
            "the zone is off",
            replace(META, &zone_off),
            After::NoRecords,
        ),
        ("deleted", Payload::Batch(delete().to_vec()), After::Nothing),
        ("another id", Payload::Batch(moved.to_vec()), After::Other),
        (
            "another name",
            Payload::Batch(renamed.to_vec()),
            After::Nothing,
        ),
        (
            "another kind",
            Payload::Batch(vec![replace(META, secondary), records]),
            After::NoRecords,
        ),
    ]
}

pub(in crate::command::signing::generation::tests) fn facts(disk: &Disk) -> SigningRows {
    let store = state::testing::witness(&state_root(&disk.dir)).unwrap();
    *store.read_all().unwrap().signing
}

/// The serial that the name serves with no signature.
pub(in crate::command::signing::generation::tests) fn plain_serial(
    server: &Server,
) -> Result<u32, String> {
    let zones = server.live.snapshot().zones.clone();
    let zone = zones.covering_query(&name(APEX));
    // A zone of the server itself is above each name of `test.`.
    let zone = zone.filter(|zone| *zone.apex() == name(APEX));
    let zone = zone.ok_or_else(|| String::from("nothing"))?;
    match zone.stopped() {
        Some(why) => Err(why.to_owned()),
        None if zone.signed().is_some() => Err(String::from("signed")),
        None => Ok(zone.served_soa().serial.value()),
    }
}

impl Zoned {
    /// Nothing of the signing of the name is left, and its last sentence is `last`.
    fn has_left(&self, server: &Server, (command, last): (&str, &str), case: &str) {
        let facts = facts(&self.disk);
        assert!(facts.served_signed.is_empty(), "{case}");
        assert!(facts.holds.is_empty() && facts.waits.is_empty(), "{case}");
        assert!(facts.targets.is_empty(), "{case}: {:?}", facts.targets);
        assert!(!self.disk.is_open(), "{case}");
        assert_eq!(self.disk.files(), (false, false), "{case}");
        assert!(held(server).is_empty(), "{case}");
        let row = server.row(command);
        assert_eq!(row.state, CommandState::Activated, "{case}");
        assert_eq!(row.problem.as_deref(), Some(last), "{case}");
    }

    fn serves_after(&self, server: &Server, after: After, case: &str) {
        if after == After::Other && self.disk.row(APEX).serial.value() == self.serial {
            let served = plain_serial(server);
            let waits = served.is_err_and(|why| why.starts_with("witness:"));
            assert!(waits, "{case}");
            server.manager.witness().run_serial_moves(at(99));
        }
        let served = plain_serial(server);
        match after {
            After::Zone | After::Other => {
                let serial = served.unwrap_or_else(|why| panic!("{case}: {why}"));
                assert!(serial > self.serial, "{case}: {serial}");
                assert_eq!(self.disk.row(APEX).serial.value(), serial, "{case}");
            }
            After::NoRecords => assert!(served.is_err(), "{case}: {served:?}"),
            After::Nothing => assert_eq!(served, Err(String::from("nothing")), "{case}"),
        }
        if matches!(after, After::NoRecords | After::Nothing) {
            assert_eq!(self.disk.row(APEX).serial.value(), self.serial, "{case}");
        }
    }
}

const RETIRED: &str = "keys.retired-1.toml";

fn sentence() -> String {
    format!(
        "zone example-test ended its signing. Its key file has the name \
         secrets/dnssec/example-test/{RETIRED}"
    )
}

/// Each way out, by a zone that serves and by one that is held. The zone that stays or comes serves a
/// serial past every signed one, with no signature. The old version is gone, the key file has its
/// retired name, no fact, no hold and no open change is left, and the ledger says where the key file
/// is. A restart changes nothing, and the zone takes an edit and can sign again with a new key.
/// Breaks: the serial stays the one of the files. The fact, the hold or the file stays. The key file
/// goes before the change is made. The last sentence is left out.
#[test]
fn each_way_out_ends_the_signing_of_the_name() {
    for is_held in [false, true] {
        for (way, payload, after) in ways() {
            let case = format!("{way}, {is_held}");
            let zoned = Zoned::copied();
            if is_held {
                hold(&zoned.disk.dir, APEX);
            }
            let server = zoned.start();
            let refused = server.save("early", payload.clone()).unwrap_err();
            let says = "this is not allowed yet";
            assert!(refused.to_string().contains(says), "{case}: {refused}");
            // An override ends the signing, and each refusal names it.
            let named = "override example.test. --leave";
            assert!(refused.to_string().contains(named), "{case}: {refused}");
            let deletes = refused.to_string().contains("`--delete-zone`");
            assert_eq!(deletes, way == "deleted", "{case}: {refused}");
            assert_eq!(zoned.keys.loaded(), [CURRENT], "{case}");

            let permitted = Permitted::new();
            let mut leave = command("leave", payload);
            leave.acting = tadoru_core::Acting::session("a-1", "ann", "s-1", None);
            let made = server.manager.submit(leave, at(20));
            made.unwrap_or_else(|error| panic!("{case}: {error}"));
            drop(permitted);
            let by_ann = |server: &Server| {
                let given = server
                    .manager
                    .control
                    .given(&CommandId::new("leave").unwrap());
                let given = given.unwrap().unwrap();
                assert_eq!(given.id.as_deref(), Some("a-1"), "{case}");
                assert_eq!(given.how, Some(tadoru_core::WayIn::Session), "{case}");
            };
            by_ann(&server);
            zoned.has_left(&server, ("leave", &sentence()), &case);
            assert_eq!(zoned.keys.names(), [RETIRED], "{case}");
            assert_eq!(zoned.keys.identity(RETIRED), Some(zoned.from), "{case}");
            zoned.serves_after(&server, after, &case);
            server.update("u1", 7).unwrap();
            let served = plain_serial(&server);
            drop(server);

            let server = zoned.start();
            zoned.has_left(&server, ("leave", &sentence()), &case);
            assert_eq!(plain_serial(&server), served, "{case}");
            by_ann(&server);
            if way == "no table" {
                let next = served.unwrap() + 1;
                server.edit("edit", next, 11).unwrap();
                assert_eq!(plain_serial(&server), Ok(next), "{case}");
                zoned.keys.put(CURRENT, key(APEX).0);
                server
                    .save("again", replace(META, &signed_for(14)))
                    .unwrap();
                assert!(server.serves().unwrap() > next, "{case}");
            }
        }
    }
}

/// How a change that ends a signing stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// Before the pointer.
    Decided,
    /// At the pointer, with a row that is not moved.
    Pointer,
    /// After the last row, before the proof of the end.
    Rows,
    /// The key file is not renamed.
    Key,
    /// The rename of the key file is done and not known.
    Renamed,
    /// The ledger does not take the end.
    Ledger,
}

const CUTS: [Cut; 6] = [
    Cut::Decided,
    Cut::Pointer,
    Cut::Rows,
    Cut::Key,
    Cut::Renamed,
    Cut::Ledger,
];

/// One test for each group of the cases of a sweep, so that the harness spreads them and a failure
/// names its group. `GROUPS` is made from the same lines, so it holds what the tests run.
macro_rules! grouped {
    ($run:ident($group:ty): $($name:ident = $of:expr,)+) => {
        pub(in crate::command::signing::generation::tests::keys::leaves) const GROUPS: &[$group] = &[$($of),+];
        $(
            #[test]
            fn $name() {
                $run($of);
            }
        )+
    };
}
use grouped;

/// The name of each way of [`ways`].
const WAYS: [&str; 7] = [
    "no table",
    "the table is off",
    "the zone is off",
    "deleted",
    "another id",
    "another name",
    "another kind",
];

fn way_of(name: &str) -> (Payload, After) {
    let mut all = ways().into_iter();
    let found = all.find(|(way, ..)| *way == name);
    let (_, payload, after) = found.unwrap_or_else(|| panic!("no way {name}"));
    (payload, after)
}

/// How often the server starts after the change, with the fault too where it is twice.
const STARTS: [usize; 3] = [0, 1, 2];

/// The cases of a way out that stops at `cut`.
fn stopped_at(cut: Cut) -> Vec<(Cut, &'static str, usize)> {
    let of_way = |way| STARTS.map(|starts| (cut, way, starts));
    WAYS.into_iter().flat_map(of_way).collect()
}

/// What brings the end that a start waits for.
const ENDERS: [&str; 3] = ["writer", "pass", "restart"];

/// The cases of a name that is withheld after `cut`, and that was held before it or not.
fn withheld_after((cut, is_held): (Cut, bool)) -> Vec<(Cut, bool, &'static str, &'static str)> {
    let of_way = |way| ENDERS.map(|by| (cut, is_held, way, by));
    WAYS.into_iter().flat_map(of_way).collect()
}

/// The groups of the sweeps hold each case once: each cut with each way and each number of starts, each
/// withheld name with each way and each end, and each seed. Each list of the test is written out here.
/// Break: a group, a way, a number of starts, an end or a seed is left out of a list.
#[test]
fn the_groups_hold_each_case_once() {
    let cuts = ["Decided", "Pointer", "Rows", "Key", "Renamed", "Ledger"];
    let ways_out = [
        "no table",
        "the table is off",
        "the zone is off",
        "deleted",
        "another id",
        "another name",
        "another kind",
    ];
    assert_eq!(
        ways().iter().map(|(way, ..)| *way).collect::<Vec<_>>(),
        ways_out
    );
    let sorted = |mut cases: Vec<String>| {
        cases.sort();
        cases
    };

    let groups = a_way_out_that_stops_ends_later::GROUPS.iter();
    let ran = groups
        .flat_map(|cut| stopped_at(*cut))
        .map(|case| format!("{case:?}"));
    let mut all = Vec::new();
    for cut in cuts {
        for way in ways_out {
            all.extend(["0", "1", "2"].map(|starts| format!("({cut}, {way:?}, {starts})")));
        }
    }
    assert_eq!(all.len(), 126);
    assert_eq!(sorted(ran.collect()), sorted(all));

    let groups = a_start_withholds_a_name_until_its_end_is_proven::GROUPS.iter();
    let ran = groups
        .flat_map(|group| withheld_after(*group))
        .map(|case| format!("{case:?}"));
    let mut all = Vec::new();
    for group in [
        "Rows, false",
        "Rows, true",
        "Pointer, false",
        "Decided, false",
    ] {
        for way in ways_out {
            let by = ["writer", "pass", "restart"];
            all.extend(by.map(|by| format!("({group}, {way:?}, {by:?})")));
        }
    }
    assert_eq!(all.len(), 84);
    assert_eq!(sorted(ran.collect()), sorted(all));

    let groups = no_order_of_ends_and_faults_leaves_a_debt::GROUPS.iter();
    let seeds: Vec<u64> = groups.cloned().flatten().collect();
    assert_eq!(seeds, (1..=24).collect::<Vec<u64>>());

    let groups = asked::each_cut_gives_the_override_the_end_of_its_change::GROUPS.iter();
    let ran = groups
        .flat_map(|starts| asked::ended_after(*starts))
        .map(|case| format!("{case:?}"));
    let mut all = Vec::new();
    for cut in cuts {
        for starts in ["0", "1", "2"] {
            all.extend(["false", "true"].map(|held| format!("({cut}, {starts}, {held})")));
        }
    }
    assert_eq!(all.len(), 36);
    assert_eq!(sorted(ran.collect()), sorted(all));
}

impl Zoned {
    fn cut(&self, cut: Cut) {
        match cut {
            Cut::Decided => stop_proofs(&self.disk, None),
            Cut::Pointer => BEFORE_POINTER.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
            }),
            Cut::Rows => self.disk.outside(
                "CREATE TRIGGER no_proof BEFORE UPDATE ON witness
                 WHEN EXISTS (SELECT 1 FROM signing_decisions)
                      AND NOT EXISTS (SELECT 1 FROM signing_targets WHERE state = 'owed')
                 BEGIN SELECT RAISE(ABORT, 'the disk takes no write, for a test'); END",
            ),
            Cut::Key => self.keys.fail("retire", STEP, usize::MAX),
            Cut::Renamed => self.keys.fail("retired", STEP, usize::MAX),
            Cut::Ledger => self.disk.outside(
                "CREATE TRIGGER no_end BEFORE UPDATE ON commands WHEN NEW.state = 'activated'
                 BEGIN SELECT RAISE(ABORT, 'the ledger takes no write, for a test'); END",
            ),
        }
    }

    fn repair(&self, cut: Cut) {
        match cut {
            Cut::Decided | Cut::Rows => let_proofs(&self.disk),
            Cut::Pointer => {
                BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
                fail_pointer_sync_for_tests(false);
            }
            Cut::Key | Cut::Renamed => self.keys.heal(),
            Cut::Ledger => self.disk.outside("DROP TRIGGER no_end"),
        }
    }
}

/// Each way out stops at each step. The key file has its name for as long as the change can still be
/// undone, and no client has an answer that the change takes back. Then a pass of the running server,
/// a start, or two starts bring the change to the same end.
/// Breaks: each step of the change is left out of the later try. The key file goes before the row.
mod a_way_out_that_stops_ends_later {
    use super::*;

    grouped! {
        ends_later(Cut):
        before_the_pointer = Cut::Decided,
        at_the_pointer = Cut::Pointer,
        before_the_proof = Cut::Rows,
        with_the_key_file_in_place = Cut::Key,
        with_the_rename_not_known = Cut::Renamed,
        with_no_end_in_the_ledger = Cut::Ledger,
    }
}

fn ends_later(cut: Cut) {
    for (cut, way, starts) in stopped_at(cut) {
        let (payload, after) = way_of(way);
        let case = format!("{cut:?}, {way}, {starts}");
        let zoned = Zoned::copied();
        let mut server = zoned.start();
        let permitted = Permitted::new();
        zoned.cut(cut);
        let saved = server.save("leave", payload);
        BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        drop(permitted);
        let key = zoned.keys.identity(CURRENT);
        assert_eq!(key.is_some(), cut != Cut::Renamed, "{case}");
        if matches!(cut, Cut::Key | Cut::Renamed) {
            // The end of the signing is made, and only the old files wait.
            saved.unwrap_or_else(|error| panic!("{case}: {error}"));
            zoned.serves_after(&server, after, &case);
            let last = server.row("leave").problem.unwrap();
            assert!(last.ends_with("Its key file is not retired yet"), "{last}");
            assert!(held(&server).is_empty(), "{case}");
            server.update("u0", 5).unwrap();
        } else {
            let refused = saved.unwrap_err();
            assert!(
                matches!(refused, CommandError::NotSettled { .. }),
                "{case}: {refused:?}"
            );
            assert!(!held(&server).is_empty(), "{case}");
            // Where only the ledger waits, each zone serves already and takes its edits.
            let edit = server.update("u0", 6);
            assert_eq!(edit.is_ok(), cut == Cut::Ledger, "{case}: {edit:?}");
        }
        // The ledger does not open with a trigger that is not its own.
        if starts == 2 && cut != Cut::Ledger {
            // One start with the fault too.
            drop(server);
            server = zoned.start();
        }
        zoned.repair(cut);
        if starts > 0 {
            drop(server);
            server = zoned.start();
        } else {
            super::super::starts::pass(&server, 90);
            if !facts(&zoned.disk).targets.is_empty() {
                server.manager.settle_signing(at(95));
            }
        }
        zoned.has_left(&server, ("leave", &sentence()), &case);
        assert_eq!(zoned.keys.names(), [RETIRED], "{case}");
        zoned.serves_after(&server, after, &case);
        server.update("u1", 7).unwrap();
    }
}

/// The end of a signing is in the store and its proof fails, as on a disk that takes no write. No start
/// lets the name answer then, nor a name below it, with each thing that can stand there, and a pass or a
/// writer that fails too changes nothing. Each other zone serves. Once the disk works, the next writer,
/// the next pass or the next start brings the end, with no restart where one is not asked for.
/// Breaks: the rows alone say what the name serves. A read of the store drops the name. The name goes
/// with the first try that fails, or it stays after the proof. A name with no zone counts as one that
/// this server does not have.
mod a_start_withholds_a_name_until_its_end_is_proven {
    use super::*;

    grouped! {
        is_withheld((Cut, bool)):
        before_the_proof = (Cut::Rows, false),
        before_the_proof_of_a_held_name = (Cut::Rows, true),
        at_the_pointer = (Cut::Pointer, false),
        before_the_pointer = (Cut::Decided, false),
    }
}

fn is_withheld(group: (Cut, bool)) {
    for (cut, is_held, way, by) in withheld_after(group) {
        let (payload, after) = way_of(way);
        let case = format!("{cut:?}, held: {is_held}, {way}, {by}");
        let zoned = Zoned::copied();
        if is_held {
            hold(&zoned.disk.dir, APEX);
        }
        let mut server = zoned.start();
        let permitted = Permitted::new();
        zoned.cut(cut);
        server.save("leave", payload).unwrap_err();
        BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        drop(permitted);
        let withheld = |server: &Server, when: &str| {
            for name in [APEX, "www.example.test"] {
                let says = answers(&server.live, name);
                assert_ne!(says, "serves", "{case}, {when}, {name}");
                if cut == Cut::Rows && matches!(after, After::Zone | After::Nothing) {
                    assert!(says.starts_with(STOP_OWED), "{case}, {when}: {says}");
                }
            }
            assert_eq!(answers(&server.live, "lab.test"), "serves", "{case}");
            assert!(!held(server).is_empty(), "{case}, {when}");
            assert_ne!(server.state("leave"), CommandState::Activated, "{case}");
        };
        for start in ["the first start", "the second start"] {
            drop(server);
            server = zoned.start();
            withheld(&server, start);
            super::super::starts::pass(&server, 80);
            withheld(&server, "after a pass");
            server.update("u0", 6).unwrap_err();
            withheld(&server, "after a writer");
            server.manager.locked_for_tests(|locked| {
                let mut held = locked.witness_lock();
                held.as_mut().unwrap().reload().unwrap();
            });
            withheld(&server, "after a read of the store");
            let facts = server
                .manager
                .locked_for_tests(|locked| locked.protected_names());
            assert!(facts.unwrap().protects(&name(APEX)), "{case}, {start}");
        }
        zoned.repair(cut);
        match by {
            "writer" if cut == Cut::Rows => {
                let taken = server.update("u1", 7);
                taken.unwrap_or_else(|error| panic!("{case}: {error}"));
            }
            // The store itself protects a name whose end is owed, so its change waits for a pass.
            "writer" => {
                server.update("u1", 7).unwrap_err();
                super::super::starts::pass(&server, 90);
            }
            "pass" => super::super::starts::pass(&server, 90),
            _ => {
                drop(server);
                server = zoned.start();
            }
        }
        if !facts(&zoned.disk).targets.is_empty() {
            server.manager.settle_signing(at(95));
        }
        zoned.has_left(&server, ("leave", &sentence()), &case);
        zoned.serves_after(&server, after, &case);
        assert_eq!(answers(&server.live, "lab.test"), "serves", "{case}");
    }
}

/// No read of the change that ended a signing works at a start. The start then withholds that name and
/// each one below it, and every other zone serves. The change stays with the owner, and the next pass
/// that reads it gives the name to the clients.
/// Breaks: the read that failed stops the start. It counts as a change that ended no signing. The names
/// come from no read of before.
#[test]
fn a_start_withholds_what_a_change_that_does_not_read_ended() {
    for cut in [Cut::Rows, Cut::Ledger] {
        for (way, payload, after) in ways() {
            let case = format!("{cut:?}, {way}");
            let zoned = Zoned::new();
            let server = zoned.start();
            let permitted = Permitted::new();
            zoned.cut(cut);
            server.save("leave", payload).unwrap_err();
            drop((permitted, server));
            zoned.repair(cut);
            UNREAD.set(Some((0, usize::MAX)));
            let server = zoned.start();
            let withheld = |when: &str| {
                for apex in [APEX, "www.example.test"] {
                    let says = answers(&server.live, apex);
                    assert_ne!(says, "serves", "{case}, {when}, {apex}");
                }
                assert_eq!(answers(&server.live, "lab.test"), "serves", "{case}");
                assert!(!held(&server).is_empty(), "{case}, {when}");
                let facts = server.manager.locked_for_tests(|one| one.protected_names());
                assert!(facts.unwrap().protects(&name(APEX)), "{case}, {when}");
            };
            withheld("after the start");
            super::super::starts::pass(&server, 80);
            withheld("after a pass");
            UNREAD.take().unwrap();
            super::super::starts::pass(&server, 90);
            if !facts(&zoned.disk).targets.is_empty() {
                server.manager.settle_signing(at(95));
            }
            zoned.has_left(&server, ("leave", &sentence()), &case);
            zoned.serves_after(&server, after, &case);
        }
    }
}

/// A change does not read at a start, and it reads in the pass after it. The ledger takes no write in that
/// pass, or it does not give the row of the change. The proof of the end is made there, so the pass gives
/// the name to the clients, and only the change waits for the ledger.
/// Breaks: the names that waited are asked after the proof let them go, so no pass gives them. The read of
/// the ledger that failed ends the try.
#[test]
fn a_pass_serves_a_name_that_it_proves_where_the_ledger_fails() {
    for is_untold in [false, true] {
        for (way, payload, after) in ways() {
            let case = format!("{way}, {is_untold}");
            let zoned = Zoned::new();
            let server = zoned.start();
            let permitted = Permitted::new();
            zoned.cut(Cut::Rows);
            server.save("leave", payload).unwrap_err();
            drop((permitted, server));
            zoned.repair(Cut::Rows);
            UNREAD.set(Some((0, usize::MAX)));
            let server = zoned.start();
            assert_ne!(answers(&server.live, APEX), "serves", "{case}");
            UNREAD.take().unwrap();
            match is_untold {
                true => UNTOLD.set(true),
                false => zoned.cut(Cut::Ledger),
            }
            for offset in [80, 85] {
                super::super::starts::pass(&server, offset);
                match after {
                    // The move of its serial is a write, and it waits for the change that is not at its
                    // end.
                    After::Other => {
                        let waits = plain_serial(&server).unwrap_err();
                        assert!(waits.starts_with("witness:"), "{case}: {waits}");
                    }
                    _ => zoned.serves_after(&server, after, &case),
                }
                assert!(!held(&server).is_empty(), "{case}");
            }
            match is_untold {
                true => UNTOLD.set(false),
                false => zoned.repair(Cut::Ledger),
            }
            super::super::starts::pass(&server, 90);
            if !facts(&zoned.disk).targets.is_empty() {
                server.manager.settle_signing(at(95));
            }
            zoned.has_left(&server, ("leave", &sentence()), &case);
            zoned.serves_after(&server, after, &case);
        }
    }
}

/// The read of the names after the last write of a start fails once, and then the change does not read.
/// Nothing says which names to withhold, so the start ends with the error of that change.
/// Break: names of before that write count.
#[test]
fn a_start_ends_where_no_read_worked_after_its_last_write() {
    for is_behind in [true, false] {
        let zoned = Zoned::new();
        let server = zoned.start();
        let permitted = Permitted::new();
        zoned.cut(Cut::Rows);
        server.save("leave", replace(META, PLAIN)).unwrap_err();
        drop((permitted, server));
        zoned.repair(Cut::Rows);
        let started = zoned.recovers(|manager| {
            if is_behind {
                let held = manager.witness_lock();
                let done = held.as_ref().unwrap().on_signing(None, |store, _| {
                    store.fail_next_read();
                    Ok(())
                });
                done.unwrap();
            }
            // The walk of the start reads the change once before its write.
            UNREAD.set(Some((1, usize::MAX)));
        });
        assert!(UNREAD.take().is_some());
        match is_behind {
            true => {
                let error = started.unwrap_err();
                assert!(
                    error.contains("the disk does not read, for a test"),
                    "{error}"
                );
            }
            false => started.unwrap(),
        }
    }
}

/// A change that does not read and ended no signing withholds nothing: the start says so from its first
/// read of the witness.
/// Breaks: the read that failed stops the start. Each name of the change is withheld.
#[test]
fn a_change_that_does_not_read_and_ended_nothing_withholds_nothing() {
    let zoned = Zoned::new();
    let server = zoned.start();
    zoned.cut(Cut::Rows);
    let days = replace(META, &signed_for(20));
    server.save("days", days).unwrap_err();
    drop(server);
    zoned.repair(Cut::Rows);
    UNREAD.set(Some((0, usize::MAX)));
    let server = zoned.start();
    assert!(server.serves().is_ok());
    assert_eq!(answers(&server.live, "lab.test"), "serves");
    let waits = CommandId::new("days").unwrap();
    let withheld = |server: &Server| {
        server
            .manager
            .locked_for_tests(|one| one.withheld_for(&waits))
    };
    assert!(withheld(&server).is_empty());
    assert!(!held(&server).is_empty());
    UNREAD.take().unwrap();
    super::super::starts::pass(&server, 90);
    assert!(held(&server).is_empty());
    assert_eq!(server.state("days"), CommandState::Activated);
}

/// Where a change does not read and no read of the names worked after the last write, nothing says which
/// names to withhold. The error then stays, and it stops the start.
/// Break: names of before that write count.
#[test]
fn a_change_that_does_not_read_beside_names_of_before_stops_the_start() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let command = CommandId::new("leave").unwrap();
    let withholds = || {
        let unread = crate::command::CommandError::TooLate;
        let locked = |one: crate::command::Locked<'_>| one.withholds_unread(&command, unread);
        server.manager.locked_for_tests(locked)
    };
    let held = |call: fn(&mut crate::command::witness::Held)| {
        call(server.manager.witness_lock().as_mut().unwrap());
    };
    held(|held| held.fall_behind());
    assert!(withholds().is_err());
    held(|held| held.reload().unwrap());
    assert!(withholds().is_ok());
}

/// A start withholds no name whose state does not wait for the proof that fails: one whose end is in the
/// ledger, with an old key file that waits, and one whose change failed, which is signed as before.
/// Breaks: each end counts, whatever the ledger says. A target that failed counts.
#[test]
fn a_start_with_no_proof_serves_a_name_that_does_not_wait_for_it() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    zoned.cut(Cut::Key);
    server.save("leave", replace(META, PLAIN)).unwrap();
    drop((permitted, server));
    stop_proofs(&zoned.disk, None);
    let server = zoned.start();
    assert_eq!(answers(&server.live, APEX), "serves");
    assert!(plain_serial(&server).unwrap() > zoned.serial);
    let_proofs(&zoned.disk);
    zoned.repair(Cut::Key);
    super::super::starts::pass(&server, 90);
    zoned.has_left(&server, ("leave", &sentence()), "the key file waited");

    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    zoned.cut(Cut::Decided);
    server.save("leave", replace(META, PLAIN)).unwrap_err();
    let active = server.manager.generations.current().unwrap().unwrap();
    drop((permitted, server));
    zoned.repair(Cut::Decided);
    // As a power cut leaves it after the failure and before the ledger has it.
    let store = state::testing::witness(&state_root(&zoned.disk.dir)).unwrap();
    let basis = state::SigningBasis {
        active: Some(active.value()),
        ..state::SigningBasis::default()
    };
    let stood = [(wire(APEX), state::KeyStood::NotAfter)];
    let command = CommandId::new("leave").unwrap();
    store
        .fail_decision(&command, ("an input is gone", &stood), &basis, at(30))
        .unwrap();
    let kept = store.decision(&command).unwrap().unwrap();
    assert!(
        kept.targets
            .iter()
            .all(|one| one.state == TargetState::Failed)
    );
    drop(store);
    stop_proofs(&zoned.disk, None);
    let server = zoned.start();
    assert_eq!(server.serves(), Ok(zoned.serial));
    let_proofs(&zoned.disk);
    super::super::starts::pass(&server, 90);
    assert!(facts(&zoned.disk).targets.is_empty());
    assert_eq!(server.state("leave"), CommandState::Failed);
    assert_eq!(server.serves(), Ok(zoned.serial));
}

/// One change ends the signing of a name and moves another zone, which cannot end. The name serves as
/// soon as its own end is proven: at the start, or with the first pass or writer after the disk works.
/// The change stays open for the other zone until that one ends too. That is so too where the row of the
/// change in the ledger does not read, because the witness alone proves the end.
/// Breaks: the name waits for each zone of its change. The proof frees the name and no client hears it. The
/// read of the ledger that failed withholds the name, or it counts as an end that was proven.
#[test]
fn a_name_does_not_wait_for_another_zone_of_its_change() {
    let all = ["the start", "a pass", "a writer"];
    for (by, is_untold) in all.into_iter().flat_map(|by| [(by, false), (by, true)]) {
        let zoned = Zoned::new();
        let server = zoned.start();
        // Its records take an edit by hand only without updates.
        let lab = "name = \"lab.test\"\nkind = \"primary\"\n";
        server
            .save("lab", replace("zones/lab-test/zone.toml", lab))
            .unwrap();
        let permitted = Permitted::new();
        zoned.cut(Cut::Rows);
        let both = vec![
            replace(META, PLAIN),
            replace("zones/lab-test/records.zone", &records_at("lab.test", 5, 9)),
        ];
        let open = server.save("leave", Payload::Batch(both)).unwrap_err();
        assert!(matches!(open, CommandError::NotSettled { .. }), "{open}");
        drop((permitted, server));
        zoned.repair(Cut::Rows);
        // No fault of a test makes an unsigned zone wait after its row, so the store says that it waits.
        zoned.disk.outside(
            "UPDATE signing_targets SET state = 'owed' WHERE name LIKE 'lab.test%';
             CREATE TRIGGER no_lab BEFORE UPDATE ON signing_targets
             WHEN OLD.name LIKE 'lab.test%' AND NEW.state <> 'owed'
             BEGIN SELECT RAISE(ABORT, 'this zone waits, for a test'); END",
        );
        let store = state::testing::witness(&state_root(&zoned.disk.dir)).unwrap();
        let command = CommandId::new("leave").unwrap();
        let kept = store.decision(&command).unwrap().unwrap();
        drop(store);
        let states: Vec<_> = kept.targets.iter().map(|one| one.state).collect();
        assert_eq!(
            states,
            [TargetState::Owed, TargetState::Done],
            "{by}, {is_untold}"
        );
        UNTOLD.set(is_untold);
        let server = match by {
            "the start" => zoned.start(),
            _ => {
                stop_proofs(&zoned.disk, None);
                let server = zoned.start();
                let says = answers(&server.live, APEX);
                assert!(says.starts_with(STOP_OWED), "{by}, {is_untold}: {says}");
                super::super::starts::pass(&server, 80);
                assert_eq!(answers(&server.live, APEX), says, "{by}, {is_untold}");
                let_proofs(&zoned.disk);
                match by {
                    "a pass" => super::super::starts::pass(&server, 90),
                    // Its own change waits for the other zone.
                    _ => drop(server.save("u1", replace(META, PLAIN)).unwrap_err()),
                }
                server
            }
        };
        assert_eq!(answers(&server.live, APEX), "serves", "{by}, {is_untold}");
        assert!(
            plain_serial(&server).unwrap() > zoned.serial,
            "{by}, {is_untold}"
        );
        assert!(!held(&server).is_empty(), "{by}, {is_untold}");
        assert_ne!(
            server.state("leave"),
            CommandState::Activated,
            "{by}, {is_untold}"
        );
        UNTOLD.set(false);
        zoned.disk.outside("DROP TRIGGER no_lab");
        super::super::starts::pass(&server, 95);
        zoned.has_left(&server, ("leave", &sentence()), by);
        assert_eq!(
            answers(&server.live, "lab.test"),
            "serves",
            "{by}, {is_untold}"
        );
    }
}

/// While the old files of a name are there, its zone serves and takes an edit, but no table and no
/// change of its keys. Another zone takes each change. Once the files went, the zone signs again.
/// Breaks: a debt bars each writer. A new signature takes the key file that still goes.
#[test]
fn a_name_whose_old_files_are_there_does_not_sign_again() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    zoned.cut(Cut::Key);
    server.save("leave", replace(META, PLAIN)).unwrap();
    drop(permitted);
    let served = plain_serial(&server).unwrap();
    server.edit("edit", served + 1, 9).unwrap();
    assert_eq!(plain_serial(&server), Ok(served + 1));
    let refused = server.save("early", replace(META, &signed_for(14)));
    let refused = refused.unwrap_err();
    assert!(refused.to_string().contains("not away yet"), "{refused}");
    let early = CommandId::new("early").unwrap();
    let row = server.manager.control.get(&early).unwrap();
    assert!(
        row.is_none_or(|row| row
            .revision
            .is_none_or(|revision| !zoned.disk.has(revision))),
        "a refused change left its files"
    );
    server.change("keys").unwrap_err();
    assert_eq!(plain_serial(&server), Ok(served + 1));
    zoned.keys.heal();
    server
        .save("again", replace(META, &signed_for(14)))
        .unwrap_err();
    assert_eq!(
        zoned.keys.names(),
        [RETIRED],
        "the refused change tried it again"
    );
    zoned.keys.put(CURRENT, key(APEX).0);
    server
        .save("signs", replace(META, &signed_for(14)))
        .unwrap();
    assert!(server.serves().unwrap() > served + 1);
    assert_eq!(server.row("leave").problem, Some(sentence()));
}

/// What the key file of a zone is, and what an end of signing makes of it.
#[test]
fn a_key_file_that_is_not_of_the_zone_stays() {
    for (what, says) in [
        ("none", "It had no key file"),
        ("another zone", "it is a key of other.test"),
        (
            "damaged",
            "Its key file has the name secrets/dnssec/example-test/",
        ),
        ("later", "a later version of the server made it"),
    ] {
        let zoned = Zoned::new();
        let server = zoned.start();
        match what {
            "none" => drop(zoned.keys.take(CURRENT)),
            "another zone" => zoned.keys.put(CURRENT, key("other.test").0),
            "damaged" => zoned.keys.put(CURRENT, b"no key".to_vec()),
            _ => {
                let octets = zoned.keys.octets(CURRENT).unwrap();
                let text = String::from_utf8(octets).unwrap();
                let later = text.replacen("version = 1", "version = 99", 1);
                assert_ne!(later, text);
                zoned.keys.put(CURRENT, later.into_bytes());
            }
        }
        let _permitted = Permitted::new();
        server.save("leave", replace(META, PLAIN)).unwrap();
        let last = server.row("leave").problem.unwrap();
        assert!(last.contains(says), "{what}: {last}");
        assert!(plain_serial(&server).unwrap() > zoned.serial, "{what}");
        assert!(held(&server).is_empty(), "{what}");
        let stays = matches!(what, "another zone" | "later");
        assert_eq!(zoned.keys.octets(CURRENT).is_some(), stays, "{what}");
        assert_eq!(zoned.disk.is_open(), stays, "{what}");
        assert_eq!(zoned.disk.files(), (false, false), "{what}");
        drop(server);

        // A record that stays for its key file holds nobody, over starts too.
        for start in ["first", "second"] {
            let server = zoned.start();
            assert!(held(&server).is_empty(), "{what}, {start}");
            assert_eq!(zoned.disk.is_open(), stays, "{what}, {start}");
            assert_eq!(
                server.row("leave").problem.as_deref(),
                Some(&*last),
                "{what}"
            );
            server.update(start, 7).unwrap();
            let next = plain_serial(&server).unwrap() + 1;
            server.edit(&format!("edit-{start}"), next, 9).unwrap();
        }
        // The file goes, so nothing asks for the record.
        zoned.keys.take(CURRENT);
        let server = zoned.start();
        assert!(!zoned.disk.is_open(), "{what}");
        assert_eq!(
            server.row("leave").problem.as_deref(),
            Some(&*last),
            "{what}"
        );
    }
}

/// A key file of which nothing says what it is refuses the change before a revision has its files, and
/// the zone stays signed.
/// Break: the read that failed counts as no key file.
#[test]
fn a_key_file_that_does_not_read_keeps_the_zone_signed() {
    for fault in [STEP, KeyFileFault::Content(signer::KeyFileError::TooLarge)] {
        let zoned = Zoned::new();
        let server = zoned.start();
        let _permitted = Permitted::new();
        zoned.keys.fail("look", fault, usize::MAX);
        let refused = server.save("leave", replace(META, PLAIN)).unwrap_err();
        let says = refused.to_string();
        assert!(
            says.contains("secrets/dnssec/example-test/keys.toml"),
            "{says}"
        );
        assert_eq!(server.serves(), Ok(zoned.serial), "{fault:?}");
        zoned.keys.heal();
        zoned.is_clean(&says);
        server.save("again", replace(META, PLAIN)).unwrap();
        assert!(plain_serial(&server).unwrap() > zoned.serial);
    }
}

/// A change that ends the signing of a name and signs a zone at the same name or under the same id is
/// refused with no revision, before a key file is read.
/// Break: the rule is left out, and the prepare of the key file refuses it with other words.
#[test]
fn one_change_does_not_end_a_signing_and_sign_again() {
    let [meta, records] = delete();
    let other = [
        meta,
        records,
        create("zones/other/zone.toml", &signed_for(14)),
        create("zones/other/records.zone", &records_at(APEX, 1, 9)),
    ];
    let renamed = [
        replace(META, &signed_for(14).replace(APEX, "renamed.test")),
        replace(RECORDS, &records_at("renamed.test", 1, 9)),
    ];
    for (case, payload) in [
        ("another id", other.to_vec()),
        ("another name", renamed.to_vec()),
    ] {
        let zoned = Zoned::new();
        let server = zoned.start();
        let _permitted = Permitted::new();
        let reads = zoned.keys.count("read");
        let refused = server.save("leave", Payload::Batch(payload)).unwrap_err();
        let says = refused.to_string();
        assert!(
            says.contains("First end the signing alone"),
            "{case}: {says}"
        );
        assert_eq!(zoned.keys.count("read"), reads, "{case}");
        assert_eq!(server.serves(), Ok(zoned.serial), "{case}");
        zoned.is_clean(case);
    }
}

/// The owed names and results after each cut, against a table that is written by hand. A second read
/// and a start give the same.
/// Break: the debt or the result is left out of what the rows say.
#[test]
fn the_rows_say_what_is_owed_after_each_cut() {
    for cut in CUTS {
        let zoned = Zoned::copied();
        let server = zoned.start();
        let permitted = Permitted::new();
        zoned.cut(cut);
        drop(server.save("leave", replace(META, PLAIN)));
        BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        drop(permitted);
        let (states, has_files, is_open): (&[TargetState], bool, bool) = match cut {
            Cut::Decided | Cut::Pointer => (&[TargetState::Owed], false, false),
            _ => (&[TargetState::Done], true, true),
        };
        let rows = facts(&zoned.disk);
        let found: Vec<_> = rows.targets.iter().map(|line| line.state).collect();
        assert_eq!(found, states, "{cut:?}");
        for _ in 0..2 {
            let owed = crate::command::signing::debt::entries(&facts(&zoned.disk));
            assert_eq!(owed.has_files(&wire(APEX), "other"), has_files, "{cut:?}");
            assert_eq!(
                owed.has_files(&wire("other.test"), id().as_str()),
                has_files
            );
            assert!(!owed.has_files(&wire("other.test"), "other"), "{cut:?}");
            assert_eq!(owed.is_open(|_| false), is_open, "{cut:?}");
        }
        zoned.repair(cut);
        let states = held(&server);
        assert_eq!(
            states.is_empty(),
            matches!(cut, Cut::Key | Cut::Renamed),
            "{cut:?}"
        );
        assert!(!states.contains(&State::Deciding), "{cut:?}");
    }
}

/// End the open change `leave` as a restore does: each target that is owed failed, and the key file of
/// each cleanup that is left stays out of use.
fn restored(disk: &Disk, made: &str) {
    disk.outside(&format!(
        "UPDATE signing_targets SET state = 'failed', problem = 'a restore ended it'
          WHERE state = 'owed';
         UPDATE signing_targets SET cleanup = 'stays', key_note = '{CLEANUP_CANCELLED}'
          WHERE cleanup = 'left';
         UPDATE signing_decisions SET ended_at = 1, result = 'void', made = {made}"
    ));
}

/// A restore ends the change at each step of it. The ledger then says whether the change was made: by
/// the word of the restore, and with no word by what the change did. No other change waits, and no key
/// file is touched. The record goes, but for the one of a key file that is still at its place: nothing
/// signs with that file again.
/// Breaks: each void change counts as failed. The pointer of now says it, against the word of the
/// restore. The start pays a debt that the restore cancelled.
#[test]
fn the_ledger_says_whether_a_change_that_a_restore_ended_was_made() {
    for (cut, made, state, says) in [
        (
            Cut::Decided,
            "1",
            CommandState::Activated,
            "a restore ended the rest",
        ),
        (Cut::Decided, "0", CommandState::Failed, "a restore ended"),
        (
            Cut::Decided,
            "NULL",
            CommandState::Failed,
            "a restore ended",
        ),
        (
            Cut::Rows,
            "1",
            CommandState::Activated,
            "a restore ended the rest",
        ),
        (
            Cut::Ledger,
            "NULL",
            CommandState::Activated,
            "cancelled the cleanup",
        ),
        (
            Cut::Key,
            "NULL",
            CommandState::Activated,
            "cancelled the cleanup",
        ),
        (
            Cut::Renamed,
            "1",
            CommandState::Activated,
            "cancelled the cleanup",
        ),
    ] {
        let case = format!("{cut:?}, {made}");
        let zoned = Zoned::copied();
        let server = zoned.start();
        let permitted = Permitted::new();
        zoned.cut(cut);
        drop(server.save("leave", replace(META, PLAIN)));
        drop(permitted);
        drop(server);
        zoned.repair(cut);
        restored(&zoned.disk, made);
        let names = zoned.keys.names();
        for start in ["first", "second"] {
            let server = zoned.start();
            let row = server.row("leave");
            assert_eq!(row.state, state, "{case}, {start}");
            let problem = row.problem.unwrap();
            assert!(problem.contains(says), "{case}: {problem}");
            if says.starts_with("cancelled") {
                assert!(problem.contains(RETIRED), "{case}: {problem}");
            }
            let is_kept = cut != Cut::Decided && names.iter().any(|name| name == CURRENT);
            assert_eq!(zoned.disk.is_open(), is_kept, "{case}, {start}");
            assert!(held(&server).is_empty(), "{case}, {start}");
            assert_eq!(zoned.keys.names(), names, "{case}, {start}");
            server.update(start, 7).unwrap();
            if is_kept {
                let table = replace(META, &signed_for(14));
                let refused = server.save(&format!("table-{start}"), table).unwrap_err();
                let says = refused.to_string();
                assert!(
                    says.contains("is the one of a signing that ended"),
                    "{says}"
                );
            }
        }
    }
}

/// The debt of one name does not hold the change of another one, and the other one can sign. A change
/// of the name itself that needs no decision goes on too.
/// Break: each change of a signed zone waits until every old file went.
#[test]
fn a_debt_holds_no_other_name() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    zoned.cut(Cut::Key);
    server.save("leave", replace(META, PLAIN)).unwrap();
    drop(permitted);
    let lab = ZoneId::new("lab-test").unwrap();
    zoned.keys.1.put(&lab, &key("lab.test").0);
    let signed = "name = \"lab.test\"\nkind = \"primary\"\n[signing]\nenabled = true\n\
                  signature_days = 14\n";
    let made = server.save("lab", replace("zones/lab-test/zone.toml", signed));
    made.unwrap();
    let zones = server.live.snapshot().zones.clone();
    let own = zones.iter().find(|zone| *zone.id() == lab).unwrap();
    assert!(own.signed().is_some());
    assert!(plain_serial(&server).unwrap() > zoned.serial);
    let rows = facts(&zoned.disk);
    assert_eq!(rows.targets.len(), 1, "{:?}", rows.targets);
    drop(server);
    zoned.keys.heal();
    let server = zoned.start();
    assert!(facts(&zoned.disk).targets.is_empty());
    assert_eq!(server.row("leave").problem, Some(sentence()));
    assert_eq!(server.state("lab"), CommandState::Activated);
}

/// Random orders of ends of signing by each way, new signatures, edits, cuts, restores and restarts.
/// After each step no serial goes back, and one serial that is served has one content. A name leaves the
/// signed state only by a permission. After the faults are gone and two starts, no change is open and
/// no old file is left, and each command has its last word.
/// Breaks: a new serial is the one of the last signature. A cut change is taken back. A debt is left out
/// of the later tries.
mod no_order_of_ends_and_faults_leaves_a_debt {
    use super::*;

    grouped! {
        leaves_no_debt(std::ops::RangeInclusive<u64>):
        of_the_first_seeds = 1..=12,
        of_the_last_seeds = 13..=24,
    }
}

fn leaves_no_debt(seeds: std::ops::RangeInclusive<u64>) {
    let mut counts = BTreeMap::new();
    for seed in seeds {
        let mut state = seed.wrapping_mul(0x5851_f42d_4c95_7f2d);
        let mut draw = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % u64::try_from(below).unwrap()).unwrap()
        };
        let zoned = Zoned::copied();
        let mut server = zoned.start();
        let mut contents = BTreeMap::new();
        let mut last_row = zoned.serial;
        let mut fault: Option<Cut> = None;
        let mut steps = Vec::new();
        let mut names = Vec::new();
        for step in 0..10 {
            let what = draw(7);
            steps.push(what);
            let case = format!("{seed}, {steps:?}");
            let name = format!("c-{step}");
            let was_signed = !facts(&zoned.disk).served_signed.is_empty();
            let mut is_permitted = false;
            match what {
                0 | 1 => {
                    let payload = replace(META, PLAIN);
                    let permitted = (what == 0).then(Permitted::new);
                    is_permitted = permitted.is_some();
                    let saved = server.save(&name, payload);
                    let word = match &saved {
                        Ok(_) => "made",
                        Err(CommandError::NotSettled { .. }) => "open",
                        Err(_) => "refused",
                    };
                    *counts.entry((what, was_signed, word)).or_insert(0_usize) += 1;
                    names.push(name);
                }
                2 => {
                    if zoned.keys.octets(CURRENT).is_none() {
                        zoned.keys.put(CURRENT, key(APEX).0);
                    }
                    drop(server.save(&name, replace(META, &signed_for(14))));
                    names.push(name);
                }
                3 => {
                    let serial = last_row + 1;
                    let host = u8::try_from(draw(200)).unwrap() + 10;
                    drop(server.edit(&name, serial, host));
                    names.push(name);
                }
                4 => {
                    if let Some(cut) = fault.take() {
                        zoned.repair(cut);
                    } else {
                        // The one of the last row takes the name of one command.
                        let cut = [
                            Cut::Decided,
                            Cut::Pointer,
                            Cut::Key,
                            Cut::Renamed,
                            Cut::Ledger,
                        ];
                        let cut = cut[draw(5)];
                        zoned.cut(cut);
                        fault = Some(cut);
                    }
                }
                5 => {
                    super::super::starts::pass(&server, 40 + i64::from(step));
                }
                _ => {
                    // The ledger does not open with a trigger that is not its own.
                    if fault == Some(Cut::Ledger) {
                        zoned.repair(Cut::Ledger);
                        fault = None;
                    }
                    drop(server);
                    server = zoned.start();
                }
            }
            let row = zoned.disk.row(APEX).serial.value();
            assert!(row >= last_row, "{case}");
            last_row = row;
            if was_signed && facts(&zoned.disk).served_signed.is_empty() {
                let is_open = !held(&server).is_empty() || is_permitted || steps.contains(&0);
                assert!(is_open, "{case}: a name left with no permission");
            }
            let zones = server.live.snapshot().zones.clone();
            let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
            if zone.stopped().is_none() {
                let serial = zone.served_soa().serial.value();
                assert!(serial <= row, "{case}");
                let digest = zone.digest();
                assert_eq!(*contents.entry(serial).or_insert(digest), digest, "{case}");
            }
        }
        let case = format!("{seed}, {steps:?}");
        if let Some(cut) = fault.take() {
            zoned.repair(cut);
        }
        BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        for _ in 0..2 {
            drop(server);
            server = zoned.start();
        }
        assert!(!zoned.disk.is_open(), "{case}");
        assert!(facts(&zoned.disk).targets.is_empty(), "{case}");
        assert!(held(&server).is_empty(), "{case}");
        assert!(zoned.disk.row(APEX).serial.value() >= last_row, "{case}");
        let is_signed = !facts(&zoned.disk).served_signed.is_empty();
        assert_eq!(zoned.disk.files(), (is_signed, false), "{case}");
        for name in names {
            let id = CommandId::new(&name).unwrap();
            let Some(row) = server.manager.control.get(&id).unwrap() else {
                continue;
            };
            let is_final = matches!(row.state, CommandState::Activated | CommandState::Failed);
            assert!(is_final, "{case}, {name}: {row:?}");
        }
    }
    for seen in [(0, true, "made"), (0, true, "open"), (1, true, "refused")] {
        assert!(counts.contains_key(&seen), "{seen:?}: {counts:?}");
    }
}
