//! The thaw of a signed zone through the command of the operator: the frame, the version and the row
//! after each stop, and the zone that a hold keeps from every signature.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use state::{ControlStore, JournalPlace};
use tadoru_core::rights::Authority;
use zone::journal::Kind;
use zone::sign::RunRoom;
use zone_store::journal::{FAIL_NEXT_APPEND, FAIL_NEXT_SYNC, KEEP_NEXT_TAIL};

use super::faults::{held, let_proofs, stop_proofs};
use super::last::Reads;
use super::starts::pass;
use super::*;
use crate::command::applying::owner::State;
use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
use crate::command::journal::updates::{Head, history_of};
use crate::command::signing::admission::{Asker, Until};
use crate::command::signing::run::{TurnBudget, hooks as runs};
use crate::command::signing::turn::hooks as turns;
use crate::command::signing::write::hooks::{STOP_AFTER, Step};
use crate::command::{Freeze, Thaw, ThawSerial};

/// What the thaw finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Is {
    /// Other records, at a serial ahead of the freeze.
    Edited,
    /// The records of the freeze.
    Same,
    /// Other records, in a zone that a hold stops.
    Held,
}

const EACH: [Is; 3] = [Is::Edited, Is::Same, Is::Held];

/// A signed zone in its freeze.
pub(super) struct Frozen {
    pub(super) disk: Disk,
    is: Is,
    /// The serial that it serves, or served before its hold.
    serial: u32,
    /// The text of its records in the configuration root.
    text: String,
}

pub(super) fn try_freeze(server: &Server, name: &str) -> Result<Freeze, CommandError> {
    let by = (
        crate::command::tests::by_hand(),
        Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let name = CommandId::new(name).unwrap();
    server.manager.zones().freeze(&id(), name, by, at(15))
}

fn freeze_as(server: &Server, name: &str) -> Freeze {
    try_freeze(server, name).unwrap()
}

pub(super) fn freeze(server: &Server) {
    assert!(matches!(freeze_as(server, "freeze"), Freeze::Made(_)));
}

pub(super) fn thaw(server: &Server, name: &str, serial: ThawSerial) -> Result<Thaw, CommandError> {
    let by = (
        crate::command::tests::by_hand(),
        Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let name = CommandId::new(name).unwrap();
    server.manager.zones().thaw(&id(), name, by, at(20), serial)
}

fn thaw_keyed(server: &Server, name: &CommandId) -> Result<Thaw, CommandError> {
    let by = (
        crate::command::tests::by_hand(),
        Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let zones = server.manager.zones();
    zones.thaw_keyed(&id(), name.clone(), by, at(20), ThawSerial::AsWritten)
}

impl Frozen {
    /// The zone, whose key file is lost where the thaw makes no signature.
    fn new(is: Is) -> Self {
        Self::with_keys(is, is == Is::Edited)
    }

    pub(super) fn with_keys(is: Is, has_keys: bool) -> Self {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        freeze(&server);
        drop(server);
        let file = disk.dir.path().join("config").join(RECORDS);
        if is != Is::Same {
            std::fs::write(&file, records_at(APEX, 2, 9)).unwrap();
        }
        if is == Is::Held {
            hold(&disk.dir, APEX);
        }
        if !has_keys {
            std::fs::remove_dir_all(disk.keys.root.path().join("secrets")).unwrap();
        }
        let text = std::fs::read_to_string(&file).unwrap();
        Self {
            disk,
            is,
            serial,
            text,
        }
    }

    fn start(&self) -> Server {
        self.disk.start(T0)
    }

    pub(super) fn journal(&self) -> std::path::PathBuf {
        let zone = state_root(&self.disk.dir).join("zones/example-test");
        zone.join(zone_store::journal::FILE)
    }

    pub(super) fn outline(&self) -> zone::journal::Outline {
        zone::journal::outline(&std::fs::read(self.journal()).unwrap()).unwrap()
    }

    pub(super) fn frames(&self) -> Vec<Kind> {
        let reading = self.outline();
        reading.frames.iter().map(|frame| frame.kind).collect()
    }

    /// The clients have what they had before the thaw.
    fn serves_before(&self, server: &Server, case: &str) {
        let expected = match self.is {
            Is::Held => Err(String::from("signing-held")),
            Is::Edited | Is::Same => Ok(self.serial),
        };
        assert_eq!(server.serves(), expected, "{case}");
    }

    /// The thaw `name` is whole: the frame, the row, the version, the ledger and what is served.
    fn is_made(&self, server: &Server, name: &str, case: &str) {
        let case = format!("{:?}, {case}", self.is);
        assert_eq!(self.frames(), [Kind::Freeze, Kind::Thaw], "{case}");
        assert!(held(server).is_empty(), "{case}");
        assert!(!self.disk.is_open(), "{case}");
        assert_eq!(server.state(name), CommandState::Activated, "{case}");
        assert_eq!(self.disk.files(), (true, false), "{case}");
        let row = self.disk.row(APEX).serial.value();
        match self.is {
            Is::Edited => {
                assert!(row > self.serial, "{case}");
                assert_eq!(server.serves(), Ok(row), "{case}");
            }
            Is::Same | Is::Held => {
                assert_eq!(row, self.serial, "{case}");
                self.serves_before(server, &case);
            }
        }
        let zone = server.zone();
        assert!(zone.frozen().is_none(), "{case}");
        let serial = if self.is == Is::Same { 1 } else { 2 };
        assert_eq!(zone.soa().serial.value(), serial, "{case}");
        let file = self.disk.dir.path().join("config").join(RECORDS);
        assert_eq!(std::fs::read_to_string(file).unwrap(), self.text, "{case}");
        assert_eq!(server.manager.zones().waiting_thaw().unwrap(), None);
    }

    /// The process `server` wrote the frame of the thaw `name`, so the thaw is whole and the head of
    /// the journal is that frame. Else a later change takes it for one of another writer. A process
    /// that started after the frame has no head, because its files hold each transaction.
    fn is_made_here(&self, server: &Server, name: &str, case: &str) {
        self.is_made(server, name, case);
        let case = format!("{:?}, {case}", self.is);
        let reading = self.outline();
        let head = server.manager.head(&id());
        let Some(Head::At {
            place,
            history,
            header_base,
            ..
        }) = head
        else {
            panic!("{case}: {head:?}");
        };
        let (journal, sequence) = (reading.header.id.octets(), 2);
        assert_eq!(place, JournalPlace { journal, sequence }, "{case}");
        assert_eq!(history, history_of(&reading), "{case}");
        assert_eq!(header_base, reading.header.base, "{case}");
    }
}

/// A thaw of a signed zone writes its frame and signs the edit. One with no edit, and one of a held
/// zone, asks for no key and no clock, moves no row, and leaves the version and the hold. A change
/// and a restart after it keep all of it.
/// Breaks: a thaw with no edit makes no decision, so no start writes its frame. The row of the signed
/// version judges the serial of the files. The hold ends. The head of the journal stays at the freeze.
/// The save counts as a proof of the records that the frame of the journal gives.
#[test]
fn a_thaw_of_a_signed_zone_is_a_decision() {
    for is in EACH {
        let frozen = Frozen::new(is);
        let server = frozen.start();
        frozen.serves_before(&server, "frozen");
        let row = frozen.disk.row(APEX);
        let octets = std::fs::read(frozen.disk.path(Which::Committed)).unwrap();
        let reads = Reads::count();
        let made = thaw(&server, "thaw", ThawSerial::AsWritten);
        assert!(matches!(made, Ok(Thaw::Made(_))), "{is:?}: {made:?}");
        let [sets, sources, _] = reads.take();
        assert!(sets > 0 && sources > 0, "{is:?}");
        frozen.is_made_here(&server, "thaw", "made");
        assert_eq!(server.looks() > 0, is == Is::Edited, "{is:?}");
        if is != Is::Edited {
            assert_eq!(frozen.disk.row(APEX), row, "{is:?}");
            let now = std::fs::read(frozen.disk.path(Which::Committed)).unwrap();
            assert!(now == octets, "{is:?}");
        }
        let again = thaw(&server, "again", ThawSerial::AsWritten).unwrap();
        assert_eq!(again, Thaw::NotFrozen, "{is:?}");
        let lab = "zones/lab-test/zone.toml";
        server
            .save("other", replace(lab, &format!("{LAB}# a note\n")))
            .unwrap();
        server.update("u1", 7).unwrap();
        frozen.is_made_here(&server, "thaw", "a later change");
        drop(server);
        frozen.is_made(&frozen.start(), "thaw", "a restart");
    }
}

/// The thaw of a held zone is the one generation that leaves its row and its facts as they are. Its target
/// names the source, so no read takes it for the change of a key file alone.
/// Break: a generation names no source for a held zone.
#[test]
fn a_thaw_of_a_held_zone_names_its_source() {
    let frozen = Frozen::new(Is::Held);
    let server = frozen.start();
    stop_proofs(&frozen.disk, None);
    server.store(state::SerialWitness::fail_next_write_after_commit);
    let done = thaw(&server, "thaw", ThawSerial::AsWritten);
    let is_open = matches!(done, Err(CommandError::NotSettled { .. }));
    assert!(is_open, "{done:?}");
    let file = state_root(&frozen.disk.dir).join(state::STATE_FILE);
    let store = rusqlite::Connection::open(file).unwrap();
    let target: (String, String, String, bool) = store
        .query_row(
            "SELECT d.kind, t.row, t.fact, t.source IS NOT NULL FROM signing_targets AS t
             JOIN signing_decisions AS d ON d.command = t.command WHERE d.command = 'thaw'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    let is = ["generation", "stays", "keep"].map(String::from);
    let [kind, row, fact] = is;
    assert_eq!(target, (kind, row, fact, true));
}

/// A stop at each step from the decision to the last row leaves the thaw open with the clients as
/// they were, and the row of the zone moves only after the frame is synced. The next pass or the next
/// start ends it.
/// Breaks: the frame comes after the row. A held zone asks for its key. A failed append leaves a head
/// that the frame then does not fit. The publication of a retry drops the head. The head stays at the
/// freeze after a failed append.
#[test]
fn a_thaw_that_stops_goes_on_with_its_frame() {
    for is in EACH {
        for step in ["decided", "pointer", "append", "sync", "ended"] {
            for by in ["pass", "restart"] {
                let case = format!("{step}, {by}");
                let frozen = Frozen::new(is);
                let disk = &frozen.disk;
                let mut server = frozen.start();
                let before = server.live.revision();
                match step {
                    "decided" => stop_proofs(disk, None),
                    "pointer" => BEFORE_POINTER.with(|hook| {
                        *hook.borrow_mut() = Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
                    }),
                    "append" => FAIL_NEXT_APPEND.set(true),
                    "sync" => FAIL_NEXT_SYNC.set(true),
                    _ => stop_proofs(disk, Some("thaw")),
                }
                let refused = thaw(&server, "thaw", ThawSerial::AsWritten).unwrap_err();
                BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
                assert!(
                    matches!(refused, CommandError::NotSettled { .. }),
                    "{is:?}, {case}: {refused:?}"
                );
                let state = held(&server);
                assert!(
                    matches!(state[..], [State::Walking | State::Publishing]),
                    "{is:?}, {case}: {state:?}"
                );
                assert_eq!(server.live.revision(), before, "{is:?}, {case}");
                if matches!(step, "append" | "sync") {
                    let journal = frozen.outline().header.id.octets();
                    let known = JournalPlace {
                        journal,
                        sequence: 1,
                    };
                    let head = server.manager.head(&id());
                    assert_eq!(head, Some(Head::Unsettled { known }), "{is:?}, {case}");
                }
                frozen.serves_before(&server, &case);
                assert_eq!(server.state("thaw"), CommandState::Staged, "{is:?}, {case}");
                if step != "ended" {
                    assert_eq!(
                        disk.row(APEX).serial.value(),
                        frozen.serial,
                        "{is:?}, {case}"
                    );
                }
                // A writer first tries the open change once, and a journal that failed once works then.
                if !matches!(step, "append" | "sync") {
                    assert!(server.update("barred", 6).is_err(), "{is:?}, {case}");
                }
                match step {
                    "pointer" => fail_pointer_sync_for_tests(false),
                    "append" | "sync" => {}
                    _ => let_proofs(disk),
                }
                if by == "pass" {
                    server.manager.settle_signing(at(40));
                    frozen.is_made_here(&server, "thaw", &case);
                } else {
                    drop(server);
                    server = frozen.start();
                    frozen.is_made(&server, "thaw", &case);
                }
                server.update("u1", 7).unwrap();
            }
        }
    }
}

/// A crash before the decision takes the thaw back whole: the zone is frozen, and the next thaw
/// works. A crash after it ends at the next start.
/// Break: the start takes a staged thaw with no edit for one that changes no signed zone, so it moves
/// the pointer, and then nothing writes the frame.
#[test]
fn a_crash_beside_the_decision_of_a_thaw_leaves_a_whole_zone() {
    for is in EACH {
        for step in ["mark", "row", "pointer"] {
            let frozen = Frozen::new(is);
            let server = frozen.start();
            match step {
                "mark" => CRASH_BEFORE.set(Some(CrashBefore::Mark)),
                "row" => CRASH_BEFORE.set(Some(CrashBefore::Rows)),
                _ => BEFORE_POINTER.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(|_| panic!("the crash of the test")));
                }),
            }
            let crashed = catch_unwind(AssertUnwindSafe(|| {
                thaw(&server, "thaw", ThawSerial::AsWritten)
            }));
            CRASH_BEFORE.set(None);
            BEFORE_POINTER.with(|hook| {
                if let Ok(mut hook) = hook.try_borrow_mut() {
                    hook.take();
                }
            });
            assert!(crashed.is_err(), "{is:?}, {step}");
            drop(server);
            let server = frozen.start();
            if step == "pointer" {
                frozen.is_made(&server, "thaw", step);
                continue;
            }
            assert_eq!(server.state("thaw"), CommandState::Failed, "{is:?}, {step}");
            assert_eq!(frozen.frames(), [Kind::Freeze], "{is:?}, {step}");
            assert_eq!(frozen.disk.files(), (true, false), "{is:?}, {step}");
            frozen.serves_before(&server, step);
            let made = thaw(&server, "again", ThawSerial::AsWritten);
            assert!(
                matches!(made, Ok(Thaw::Made(_))),
                "{is:?}, {step}: {made:?}"
            );
            frozen.is_made_here(&server, "again", step);
        }
    }
}

/// The serial of the files counts from the freeze, and not from the row of the signed version, which
/// is ahead of it here. An edit that keeps the serial is refused, and the bump writes the one after it.
/// Break: the bump takes the serial of the next version, so the files run ahead with each renewal.
#[test]
fn the_serial_of_a_thaw_counts_from_the_freeze() {
    for is in [Is::Edited, Is::Held] {
        let mut frozen = Frozen::new(is);
        assert!(frozen.serial > 1);
        let file = frozen.disk.dir.path().join("config").join(RECORDS);
        std::fs::write(&file, records_at(APEX, 1, 9)).unwrap();
        let server = frozen.start();
        let refused = thaw(&server, "written", ThawSerial::AsWritten).unwrap_err();
        assert!(
            refused.to_string().contains("the serial did not move"),
            "{is:?}: {refused}"
        );
        assert_eq!(frozen.frames(), [Kind::Freeze], "{is:?}");
        let made = thaw(&server, "bump", ThawSerial::Bump);
        assert!(matches!(made, Ok(Thaw::Made(_))), "{is:?}: {made:?}");
        frozen.text = records_at(APEX, 2, 9);
        frozen.is_made_here(&server, "bump", "bumped");
    }
}

/// Half the serial space: two serials at this distance have no order.
const HALF: u32 = 1 << 31;

/// One thaw of a signed zone.
struct Apart {
    name: &'static str,
    /// The first serial of the zone.
    first: u32,
    /// The serials of the files that serve after it, before the freeze.
    edits: &'static [u32],
    /// The serial that a person gives the row in the freeze. The zone then waits for a renewal.
    raised: Option<u32>,
    renewals: u64,
    /// The serial of the freeze, and the serial of the row right before the thaw.
    head: u32,
    row: u32,
    /// The serial in the edited text, where it is edited, and the word on it.
    edit: Option<u32>,
    word: ThawSerial,
    /// The serial of the files and the served one after the thaw, or a refusal.
    after: Option<(u32, u32)>,
}

/// A zone whose first serial is 1, frozen at it, with a row that no renewal moved since.
const PLAIN_APART: Apart = Apart {
    name: "plain",
    first: 1,
    edits: &[],
    raised: None,
    renewals: 0,
    head: 1,
    row: 2,
    edit: Some(2),
    word: ThawSerial::AsWritten,
    after: Some((2, 3)),
};

/// The serial of the files counts from the freeze alone, and the served one from the row alone,
/// however far they are from each other. An edit that is ahead of the row and inside the bound gives
/// its serial to the version. Any other edit gives the one after the row, and no edit leaves the
/// version. A restart after the thaw changes nothing.
/// Breaks: the serial of the files is judged against the row. The version takes the serial of the
/// files, or the one after it.
#[test]
fn the_two_serials_of_a_thaw_do_not_meet() {
    let cases = [
        PLAIN_APART,
        Apart {
            name: "no edit",
            renewals: 1,
            row: 3,
            edit: None,
            after: Some((1, 3)),
            ..PLAIN_APART
        },
        Apart {
            name: "behind the row by one renewal",
            renewals: 1,
            row: 3,
            after: Some((2, 4)),
            ..PLAIN_APART
        },
        Apart {
            name: "behind the row by nearly half the space",
            raised: Some(2_147_483_549),
            renewals: 1,
            row: 2_147_483_550,
            after: Some((2, 2_147_483_551)),
            ..PLAIN_APART
        },
        Apart {
            name: "the last serial of the row",
            raised: Some(2_147_483_646),
            renewals: 1,
            row: 2_147_483_647,
            after: Some((2, 2_147_483_648)),
            ..PLAIN_APART
        },
        Apart {
            name: "a row with no serial left",
            raised: Some(2_147_483_647),
            renewals: 1,
            row: 2_147_483_648,
            after: None,
            ..PLAIN_APART
        },
        Apart {
            name: "ahead of the row and inside the bound",
            edit: Some(501),
            after: Some((501, 501)),
            ..PLAIN_APART
        },
        Apart {
            name: "ahead of the row and past the bound, a row outside the forward half of the freeze",
            edits: &[2_147_482_649, 4_294_966_296],
            head: 4_294_966_296,
            row: 2_147_482_650,
            edit: Some(4_294_966_297),
            after: Some((4_294_966_297, 2_147_482_651)),
            ..PLAIN_APART
        },
        Apart {
            name: "at half the space from the row",
            edits: &[2_147_482_649, 4_294_966_296, 4_294_966_298],
            head: 4_294_966_298,
            row: 2_147_482_651,
            edit: Some(4_294_966_299),
            after: Some((4_294_966_299, 2_147_482_652)),
            ..PLAIN_APART
        },
        Apart {
            name: "at half the space from the freeze",
            edit: Some(1 + HALF),
            after: None,
            ..PLAIN_APART
        },
        Apart {
            name: "over the wrap",
            first: 4_294_967_294,
            head: 4_294_967_294,
            row: 4_294_967_295,
            edit: Some(2),
            after: Some((2, 2)),
            ..PLAIN_APART
        },
        Apart {
            name: "a bump beside the row",
            edit: Some(1),
            word: ThawSerial::Bump,
            ..PLAIN_APART
        },
        Apart {
            name: "a bump far behind the row",
            raised: Some(2_147_483_549),
            renewals: 1,
            row: 2_147_483_550,
            edit: Some(1),
            word: ThawSerial::Bump,
            after: Some((2, 2_147_483_551)),
            ..PLAIN_APART
        },
    ];
    for case in cases {
        thaws_apart(&case);
    }
}

fn thaws_apart(case: &Apart) {
    let name = case.name;
    let disk = Disk::with(&[(RECORDS, &records_at(APEX, case.first, 1))]);
    let server = disk.start(T0);
    server
        .save("policy", replace(META, &signed_for(14)))
        .unwrap();
    for (edit, serial) in case.edits.iter().enumerate() {
        let last = u8::try_from(edit + 2).unwrap();
        server.edit(&format!("e-{edit}"), *serial, last).unwrap();
    }
    freeze(&server);
    drop(server);
    if let Some(to) = case.raised {
        let manager = ConfigManager::open(&roots_of(&disk.dir)).unwrap();
        let to = dns_proto::Serial::new(to);
        let raised = (manager.witness()).raise_witness(APEX, to, None, None, "uid:1000", at(12));
        raised.unwrap();
    }
    let mut server = disk.start(T0);
    for renewal in 1..=case.renewals {
        let renewed = server.renew(T0 + 9 * renewal * DAY);
        let moved = matches!(renewed, crate::command::Renewed::Moved { .. });
        assert!(moved, "{name}: {renewed:?}");
    }
    assert_eq!(server.serves(), Ok(case.row), "{name}");
    assert_eq!(server.zone().soa().serial.value(), case.head, "{name}");
    let file = disk.dir.path().join("config").join(RECORDS);
    if let Some(serial) = case.edit {
        std::fs::write(&file, records_at(APEX, serial, 9)).unwrap();
    }
    let made = thaw(&server, "thaw", case.word);
    let Some((source, served)) = case.after else {
        assert!(!matches!(made, Ok(Thaw::Made(_))), "{name}: {made:?}");
        assert_eq!(server.serves(), Ok(case.row), "{name}");
        assert!(server.zone().frozen().is_some(), "{name}");
        return;
    };
    assert!(matches!(made, Ok(Thaw::Made(_))), "{name}: {made:?}");
    for restarts in [false, true] {
        if restarts {
            drop(server);
            server = disk.start(T0);
        }
        assert_eq!(server.serves(), Ok(served), "{name}, {restarts}");
        assert_eq!(disk.row(APEX).serial.value(), served, "{name}");
        let zone = server.zone();
        assert_eq!(zone.soa().serial.value(), source, "{name}, {restarts}");
        assert!(zone.frozen().is_none(), "{name}, {restarts}");
    }
}

/// A freeze whose frame is on the disk and whose command never ended, as a crash leaves the two.
fn crashed_freeze() -> Disk {
    let (disk, _) = Disk::signed();
    let server = disk.start(T0);
    STOP_AFTER.set(Some(Step::Append));
    let by = (
        crate::command::tests::by_hand(),
        Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let name = CommandId::new("freeze").unwrap();
    let freeze = || server.manager.zones().freeze(&id(), name, by, at(15));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(freeze)).unwrap_err();
    assert_eq!(server.state("freeze"), CommandState::Received);
    disk
}

/// A start ends the command of a freeze whose frame is in the journal, also in a held zone, whose thaw
/// waits for that end. Where the ledger does not take it, or a step of the signing is open, the server
/// starts, the command waits, and a later start ends it.
/// Breaks: the freeze of a held zone waits for a version. A failed write of the ledger ends the start.
/// No look at an open step.
#[test]
fn a_start_ends_the_freeze_that_a_crash_left() {
    for is_held in [false, true] {
        for fault in ["none", "ledger", "step"] {
            let case = format!("{is_held}, {fault}");
            let disk = crashed_freeze();
            if is_held {
                hold(&disk.dir, APEX);
            }
            if fault == "step" {
                let apex: String = wire(APEX)
                    .iter()
                    .map(|octet| format!("{octet:02x}"))
                    .collect();
                disk.outside(&format!(
                    "INSERT INTO signing_decisions (command, kind, decided_at)
                         VALUES ('d1', 'leave', 1);
                         INSERT INTO signing_targets
                         (command, apex, name, zone_id, row, fact, ends_hold, audit, cleanup, state)
                         VALUES ('d1', x'{apex}', '{APEX}', 'z', 'stays', 'end', 0, zeroblob(16),
                                 'none', 'owed')"
                ));
            }
            let ledger = (fault == "ledger").then(|| {
                let fails = "CREATE TEMP TRIGGER stops BEFORE UPDATE ON commands
                             WHEN NEW.state = 'activated'
                             BEGIN SELECT RAISE(ABORT, 'a ledger that fails'); END";
                ControlStore::on_each_open_for_tests(&state_root(&disk.dir), fails)
            });
            let mut server = disk.start(T0);
            drop(ledger);
            assert!(server.has_lab(), "{case}");
            if fault != "none" {
                assert_eq!(server.state("freeze"), CommandState::Received, "{case}");
                drop(server);
                if fault == "step" {
                    disk.outside("DELETE FROM signing_targets; DELETE FROM signing_decisions");
                }
                server = disk.start(T0);
            }
            assert_eq!(server.state("freeze"), CommandState::Activated, "{case}");
            // The hold stops the zone, and a stopped zone answers for no freeze.
            assert_eq!(server.zone().frozen().is_some(), !is_held, "{case}");
            let made = thaw(&server, "thaw", ThawSerial::AsWritten);
            assert!(matches!(made, Ok(Thaw::Made(_))), "{case}: {made:?}");
        }
    }
}

/// The command of an update of a held zone waits for the end of the hold, and the refusal of a freeze
/// says so.
/// Break: each command with a frame in the journal ends.
#[test]
fn a_start_leaves_the_update_of_a_held_zone() {
    let disk = Disk::new();
    let server = disk.start(T0);
    FAIL_NEXT_SYNC.set(true);
    KEEP_NEXT_TAIL.set(true);
    server.update("u1", 7).unwrap_err();
    drop(server);
    hold(&disk.dir, "lab.test");
    let server = disk.start(T0);
    assert_eq!(server.state("u1"), CommandState::Received);
    let by = (
        crate::command::tests::by_hand(),
        Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let (lab, name) = (
        ZoneId::new("lab-test").unwrap(),
        CommandId::new("f").unwrap(),
    );
    let refused = server.manager.zones().freeze(&lab, name, by, at(15));
    let refused = refused.unwrap_err().to_string();
    assert!(
        refused.contains("after the hold of the zone ends"),
        "{refused}"
    );
}

/// A held zone with no signing policy takes a freeze too, and its update is in the file then.
/// Break: only a zone with a policy takes a freeze.
#[test]
fn a_held_zone_with_no_policy_can_be_frozen() {
    let disk = Disk::new();
    let server = disk.start(T0);
    server.update("u1", 7).unwrap();
    drop(server);
    hold(&disk.dir, "lab.test");
    let server = disk.start(T0);
    let by = (
        crate::command::tests::by_hand(),
        Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let (lab, name) = (
        ZoneId::new("lab-test").unwrap(),
        CommandId::new("f").unwrap(),
    );
    let made = server.manager.zones().freeze(&lab, name, by, at(15));
    assert!(matches!(made, Ok(Freeze::Made(_))), "{made:?}");
    let file = disk.dir.path().join("config/zones/lab-test/records.zone");
    let text = std::fs::read_to_string(file).unwrap();
    assert!(text.contains("192.0.2.7"), "{text}");
}

/// A running server refuses a name that was served signed and has no policy and no hold, so with the
/// server stopped, the refusal does not say to start it.
/// Break: each protected name gets the words of a signed zone.
#[test]
fn no_start_is_promised_for_a_name_that_a_server_refuses_too() {
    let (disk, _) = Disk::signed();
    crate::command::signing::guard::tests::serve_signed(&disk.dir, "lab.test");
    let manager = ConfigManager::open(&roots_of(&disk.dir)).unwrap();
    let refused = |zone: &str| {
        let by = (
            crate::command::tests::by_hand(),
            Authority::Socket,
            tadoru_core::Acting::server(),
        );
        let (zone, name) = (ZoneId::new(zone).unwrap(), CommandId::new("f").unwrap());
        let made = manager.zones().freeze(&zone, name, by, at(15));
        made.unwrap_err().to_string()
    };
    let words = refused("lab-test");
    assert!(words.contains("cannot change a signed zone"), "{words}");
    assert!(!words.contains("Start the server"), "{words}");
    let words = refused(id().as_str());
    assert!(words.contains("Start the server"), "{words}");
}

/// The serial and the state of the row of `example.test`, where it has one.
fn serial_of(disk: &Disk) -> Option<(u32, state::WitnessState)> {
    let store = state::testing::witness(&state_root(&disk.dir)).unwrap();
    let mut rows = store.read_all().unwrap().rows.into_iter();
    let row = rows.find(|row| row.apex == wire(APEX))?;
    Some((row.serial.value(), row.state))
}

/// Each refusal leaves the zone in its freeze with no trace of the thaw, and no signature is made.
/// Breaks: a hold passes each other stop of the witness. A thaw ends the signing.
#[test]
fn a_refused_thaw_of_a_signed_zone_leaves_the_freeze() {
    let other = signed_for(14).replace(
        "enabled = true\n",
        "enabled = true\nalgorithm = \"ed25519\"\n",
    );
    let cases = [
        (Is::Held, "fenced"),
        (Is::Held, "spent"),
        (Is::Held, "past the bound"),
        (Is::Held, "a lost history"),
        (Is::Held, "no policy"),
        (Is::Edited, "no policy"),
        (Is::Edited, "another algorithm"),
        (Is::Edited, "no key"),
    ];
    for (is, case) in cases {
        let frozen = Frozen::new(is);
        let disk = &frozen.disk;
        let meta = disk.dir.path().join("config").join(META);
        match case {
            "fenced" => disk.outside("UPDATE witness SET state = 'fenced'"),
            "spent" => disk.outside("UPDATE witness SET spent_at = 100"),
            "past the bound" => disk.outside("UPDATE witness SET first = 0, serial = 2147483648"),
            "a lost history" => {
                disk.outside("DELETE FROM witness; UPDATE store SET history_lost = 1");
            }
            "no policy" => std::fs::write(&meta, PLAIN).unwrap(),
            "no key" => std::fs::remove_dir_all(disk.keys.root.path().join("secrets")).unwrap(),
            _ => std::fs::write(&meta, &other).unwrap(),
        }
        let row = serial_of(disk);
        let server = frozen.start();
        let refused = thaw(&server, "thaw", ThawSerial::AsWritten).unwrap_err();
        assert!(
            matches!(refused, CommandError::Invalid(_)),
            "{is:?}, {case}: {refused:?}"
        );
        assert_eq!(server.looks(), 0, "{is:?}, {case}");
        assert_eq!(frozen.frames(), [Kind::Freeze], "{is:?}, {case}");
        assert_eq!(serial_of(disk), row, "{is:?}, {case}");
        assert_eq!(disk.files(), (true, false), "{is:?}, {case}");
        assert!(
            held(&server).is_empty() && !disk.is_open(),
            "{is:?}, {case}"
        );
    }
}

/// A restore can bring a held primary that is frozen and has no table. It thaws with no key, its row
/// and its hold stay, and then the table can come back.
/// Breaks: the thaw asks for a policy. The thaw judges the serial of the files by the row.
#[test]
fn a_held_zone_with_no_table_thaws() {
    let disk = Disk::new();
    let server = disk.start(T0);
    freeze(&server);
    drop(server);
    hold(&disk.dir, APEX);
    std::fs::remove_dir_all(disk.keys.root.path().join("secrets")).unwrap();
    let file = disk.dir.path().join("config").join(RECORDS);
    std::fs::write(&file, records_at(APEX, 2, 9)).unwrap();
    let row = disk.row(APEX);
    let server = disk.start(T0);
    let is_held = |server: &Server, what: &str| {
        assert_eq!(server.serves(), Err(String::from("signing-held")), "{what}");
        assert_eq!(disk.row(APEX), row, "{what}");
        assert_eq!(server.looks(), 0, "{what}");
        assert!(!disk.is_open(), "{what}");
    };
    is_held(&server, "frozen");
    let table = || replace(META, &signed_for(14));
    server.save("table", table()).unwrap_err();
    let made = thaw(&server, "thaw", ThawSerial::AsWritten);
    assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
    is_held(&server, "thawed");
    drop(server);
    let server = disk.start(T0);
    is_held(&server, "a restart");
    // Only a thawed zone takes it.
    server.save("back", table()).unwrap();
    is_held(&server, "the table is back");
}

/// A thaw that brings the first policy of a zone signs it with its frame, also after a stop at the
/// frame.
/// Break: the target of a first version has no frame.
#[test]
fn a_thaw_that_brings_a_policy_signs_the_zone() {
    for fails in [false, true] {
        let disk = Disk::new();
        let server = disk.start(T0);
        freeze(&server);
        let root = disk.dir.path().join("config");
        std::fs::write(root.join(META), signed_for(14)).unwrap();
        std::fs::write(root.join(RECORDS), records_at(APEX, 2, 9)).unwrap();
        let frozen = Frozen {
            serial: disk.row(APEX).serial.value(),
            disk,
            is: Is::Edited,
            text: records_at(APEX, 2, 9),
        };
        FAIL_NEXT_APPEND.set(fails);
        let made = thaw(&server, "thaw", ThawSerial::AsWritten);
        assert_eq!(made.is_err(), fails, "{made:?}");
        server.manager.settle_signing(at(40));
        frozen.is_made_here(&server, "thaw", "a first policy");
        assert!(server.zone().signed().is_some());
        drop(server);
        frozen.is_made(&frozen.start(), "thaw", "a restart");
    }
}

/// `example.test` with no policy, which waits for its serial to pass the 50 of its row.
fn waiting(is_frozen: bool) -> (Disk, Server) {
    let disk = Disk::new();
    let server = disk.start(T0);
    if is_frozen {
        freeze(&server);
    }
    drop(server);
    disk.outside(
        "UPDATE witness SET serial = 50, digest = zeroblob(32) WHERE name LIKE 'example.test%'",
    );
    let server = disk.start(T0);
    assert_eq!(server.serves(), Err(String::from("witness")));
    (disk, server)
}

/// Give `example.test` its first policy, with a thaw of an edit where it is frozen.
fn first_policy(disk: &Disk, server: &Server, is_frozen: bool) -> Result<(), CommandError> {
    if !is_frozen {
        let policy = replace(META, &signed_for(14));
        return server.save("policy", policy).map(|_| ());
    }
    let root = disk.dir.path().join("config");
    std::fs::write(root.join(META), signed_for(14)).unwrap();
    std::fs::write(root.join(RECORDS), records_at(APEX, 2, 9)).unwrap();
    let made = thaw(server, "policy", ThawSerial::AsWritten)?;
    assert!(matches!(made, Thaw::Made(_)), "{made:?}");
    Ok(())
}

/// A zone that waits for the serial witness gets its first policy, frozen with a thaw and else with a
/// save. The version serves at once, because its row passes the one that the zone waited for.
/// Break: the wait outlives the change, so the zone answers nothing until a restart.
#[test]
fn a_first_policy_ends_the_wait_for_the_serial_witness() {
    for is_frozen in [true, false] {
        let (disk, server) = waiting(is_frozen);
        first_policy(&disk, &server, is_frozen).unwrap();
        let row = disk.row(APEX).serial.value();
        assert!(row > 50, "{is_frozen}: {row}");
        assert_eq!(server.serves(), Ok(row), "{is_frozen}");
        assert_eq!(server.manager.witness_wait_of(&id()), None, "{is_frozen}");
        server.update("u1", 7).unwrap();
        assert_eq!(server.serves(), Ok(row), "{is_frozen}, a later change");
        drop(server);
        assert_eq!(disk.start(T0).serves(), Ok(row), "{is_frozen}, a restart");
    }
}

/// A first policy that gives no version leaves the wait: a change that is refused before the pointer,
/// and a zone that fails alone after it.
/// Break: each target ends the wait, a failed one too.
#[test]
fn a_first_policy_that_fails_leaves_the_wait() {
    for is_frozen in [true, false] {
        for fails in ["no key", "alone"] {
            let case = format!("{is_frozen}, {fails}");
            let (disk, server) = waiting(is_frozen);
            let reason = server.manager.witness_wait_of(&id()).unwrap();
            if fails == "no key" {
                std::fs::remove_dir_all(disk.keys.root.path().join("secrets")).unwrap();
            } else {
                let next = disk.path(Which::Next);
                BEFORE_POINTER.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move |_| {
                        std::fs::remove_file(&next).unwrap();
                    }));
                });
            }
            let made = first_policy(&disk, &server, is_frozen);
            BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
            assert_eq!(made.is_ok(), fails == "alone", "{case}: {made:?}");
            assert_eq!(disk.row(APEX).serial.value(), 50, "{case}");
            assert!(server.serves().is_err(), "{case}");
            let now = server.manager.witness_wait_of(&id());
            assert_eq!(now, Some(reason), "{case}");
        }
    }
}

/// The row of a thaw moved, and then the journal goes back to its copy with the freeze alone. The
/// publication finds no frame on the disk, so the zone serves no version, and it writes no frame.
/// Break: the proof of the publication makes the frame in memory.
#[test]
fn a_frame_lost_after_the_row_stops_the_zone_at_the_publication() {
    for is in EACH {
        let frozen = Frozen::new(is);
        let copy = std::fs::read(frozen.journal()).unwrap();
        let server = frozen.start();
        stop_proofs(&frozen.disk, Some("thaw"));
        let refused = thaw(&server, "thaw", ThawSerial::AsWritten).unwrap_err();
        assert!(
            matches!(refused, CommandError::NotSettled { .. }),
            "{is:?}: {refused:?}"
        );
        assert_eq!(frozen.frames(), [Kind::Freeze, Kind::Thaw], "{is:?}");
        frozen.serves_before(&server, "ended");
        std::fs::write(frozen.journal(), &copy).unwrap();
        let_proofs(&frozen.disk);
        server.manager.settle_signing(at(40));
        assert!(held(&server).is_empty(), "{is:?}");
        let says = answers(&server.live, APEX);
        assert!(
            says.contains("does not hold the transaction of the change"),
            "{is:?}: {says}"
        );
        let now = std::fs::read(frozen.journal()).unwrap();
        assert!(now == copy, "{is:?}");
    }
}

/// Over random freezes, edits, faults and restarts, each freeze in the journal has one thaw after it
/// and no row goes back. A thaw that says `failed` left no frame. Each later freeze takes the head
/// that the thaw left. After a last restart no thaw is open, and the zone has the records of the last
/// thaw that was made.
/// Breaks: a head at another place than the frame. A retry that appends a second frame. A dropped
/// thaw whose frame stays.
#[test]
fn no_order_of_faults_loses_or_repeats_a_frame() {
    let mut counts = BTreeMap::new();
    for seed in 1..=8_u64 {
        let mut state = seed.wrapping_mul(0x5851_f42d_4c95_7f2d);
        let mut draw = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let frozen = Frozen::new(Is::Edited);
        let disk = &frozen.disk;
        let file = disk.dir.path().join("config").join(RECORDS);
        let mut server = frozen.start();
        let mut last_row = frozen.serial;
        let mut steps = Vec::new();
        let mut asked = Vec::new();
        for step in 0..8_u32 {
            let what = draw(7);
            steps.push(what);
            let case = format!("{seed}, {steps:?}");
            freeze_as(&server, &format!("f-{step}"));
            let host = u8::try_from(draw(200)).unwrap() + 10;
            let text = records_at(APEX, step + 2, host);
            std::fs::write(&file, &text).unwrap();
            match what {
                1 => server.store(state::SerialWitness::fail_next_write),
                2 => server.store(state::SerialWitness::fail_next_write_after_commit),
                3 => BEFORE_POINTER.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
                }),
                4 => fail_pointer_sync_for_tests(true),
                5 => FAIL_NEXT_APPEND.set(true),
                6 => FAIL_NEXT_SYNC.set(true),
                _ => {}
            }
            let name = format!("t-{step}");
            let made = thaw(&server, &name, ThawSerial::AsWritten);
            BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
            fail_pointer_sync_for_tests(false);
            FAIL_NEXT_APPEND.set(false);
            FAIL_NEXT_SYNC.set(false);
            let word = match &made {
                Ok(Thaw::Made(_)) => "made",
                Err(CommandError::NotSettled { .. }) => "open",
                Ok(other) => panic!("{case}: {other:?}"),
                Err(_) => "refused",
            };
            *counts.entry((what, word)).or_insert(0_usize) += 1;
            asked.push((name, text));
            match draw(3) {
                0 => {
                    drop(server);
                    server = frozen.start();
                }
                1 => server.update(&format!("u-{step}"), host).unwrap(),
                _ => server.manager.settle_signing(at(40)),
            }
            assert!(held(&server).is_empty(), "{case}");
            let row = disk.row(APEX).serial.value();
            assert!(row >= last_row, "{case}");
            last_row = row;
            assert_eq!(server.serves(), Ok(row), "{case}");
            let frames = frozen.frames();
            let pairs = frames.chunks(2).all(|pair| {
                matches!(pair, [Kind::Freeze, Kind::Thaw]) || matches!(pair, [Kind::Freeze])
            });
            assert!(pairs, "{case}: {frames:?}");
            let state = server.state(&asked.last().unwrap().0);
            let is_made = frames.last() == Some(&Kind::Thaw);
            assert_eq!(state == CommandState::Activated, is_made, "{case}");
            assert_eq!(state == CommandState::Failed, !is_made, "{case}");
        }
        drop(server);
        let server = frozen.start();
        let case = format!("{seed}, {steps:?}");
        assert!(!disk.is_open(), "{case}");
        let made = asked
            .iter()
            .rfind(|(name, _)| server.state(name) == CommandState::Activated);
        if let Some((_, text)) = made {
            let apex = dns_proto::Name::from_text(APEX).unwrap();
            let records = Zone::read(id(), apex, text).unwrap();
            assert_eq!(
                server.zone().source_digest(),
                records.source_digest(),
                "{case}"
            );
        }
    }
    for fault in [
        (0, "made"),
        (1, "refused"),
        (2, "made"),
        (3, "open"),
        (4, "refused"),
        (5, "open"),
        (6, "open"),
    ] {
        assert!(counts.contains_key(&fault), "{fault:?}: {counts:?}");
    }
}

/// The frame of a decided thaw fails during the first restart, and then the journal works. A pass of
/// the same process ends the thaw, and an unrelated writer is taken.
/// Break: no pass goes on with a change that the start left open, so each writer waits for one more
/// restart.
#[test]
fn a_frame_that_fails_at_the_start_goes_on_in_a_pass() {
    for is in EACH {
        for step in ["append", "sync"] {
            let frozen = Frozen::new(is);
            let server = frozen.start();
            BEFORE_POINTER.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
            });
            let refused = thaw(&server, "thaw", ThawSerial::AsWritten).unwrap_err();
            BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
            fail_pointer_sync_for_tests(false);
            assert!(
                matches!(refused, CommandError::NotSettled { .. }),
                "{is:?}, {step}: {refused:?}"
            );
            assert_eq!(frozen.frames(), [Kind::Freeze], "{is:?}, {step}");
            drop(server);
            match step {
                "append" => FAIL_NEXT_APPEND.set(true),
                _ => FAIL_NEXT_SYNC.set(true),
            }
            let server = frozen.start();
            assert_eq!(held(&server), [State::Walking], "{is:?}, {step}");
            assert!(server.serves().is_err(), "{is:?}, {step}");
            pass(&server, 40);
            frozen.is_made_here(&server, "thaw", step);
            server.update("u1", 7).unwrap();
        }
    }
}

/// The digest of a source and a version that are too large for the lock are made with no lock, and a
/// change of another zone lands in that time. The thaw is made as one of a small zone is, also with no
/// key file.
/// Breaks: the thaw has a turn with no limit. The decision makes the digest of the source again. The
/// digest of a held zone is not asked for.
#[test]
fn a_thaw_of_a_large_zone_works_with_no_lock() {
    let cases = EACH.into_iter().map(|is| (is, true));
    for (is, has_keys) in cases.chain([(Is::Same, false), (Is::Held, false)]) {
        let frozen = Frozen::with_keys(is, has_keys);
        let server = frozen.start();
        turns::set_budget(Some(TurnBudget::of_records(1)));
        let parts = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let (own, manager) = (std::rc::Rc::clone(&parts), Arc::clone(&server.manager));
        runs::at_each_part(move |part| {
            assert!(!manager.applier.held_for_tests(), "{part}");
            let is_first = own.borrow().is_empty();
            own.borrow_mut().push(part);
            if is_first {
                let budget = turns::budget();
                turns::set_budget(None);
                let note = replace("zones/lab-test/zone.toml", &format!("{LAB}# a note\n"));
                manager.submit(command("note", note), at(18)).unwrap();
                turns::set_budget(budget);
            }
        });
        let made = thaw(&server, "thaw", ThawSerial::AsWritten);
        runs::at_each_part(|_| {});
        turns::clear();
        assert!(matches!(made, Ok(Thaw::Made(_))), "{is:?}: {made:?}");
        let parts = parts.borrow();
        assert!(parts.contains(&"size"), "{is:?}, {has_keys}: {parts:?}");
        let signs = parts.iter().any(|part| *part != "size");
        assert_eq!(signs, is == Is::Edited, "{parts:?}");
        assert_eq!(server.state("note"), CommandState::Activated);
        frozen.is_made_here(&server, "thaw", "large");
    }
}

/// A thaw with a key whose work finds no ticket is busy. The zone stays frozen, no row keeps the key,
/// and the same request makes the thaw later.
/// Break: a thaw that is busy counts as a refusal.
#[test]
fn a_busy_thaw_keeps_its_key_free() {
    let frozen = Frozen::new(Is::Edited);
    let server = frozen.start();
    let admission = &server.manager.admission;
    let none = RunRoom { keeps: 0, works: 0 };
    let tickets: Vec<_> = (0..8)
        .map(|_| admission.pass(Asker::Command, None, none, Until::default()))
        .collect();
    assert!(tickets.iter().all(Result::is_ok));
    turns::set_budget(Some(TurnBudget::of_records(1)));
    let name = CommandId::new("thaw").unwrap();
    let busy = thaw_keyed(&server, &name).unwrap_err();
    assert!(matches!(busy, CommandError::Busy), "{busy:?}");
    assert!(server.manager.control.get(&name).unwrap().is_none());
    assert_eq!(frozen.frames(), [Kind::Freeze]);
    frozen.serves_before(&server, "busy");
    drop(tickets);
    let made = thaw_keyed(&server, &name);
    turns::clear();
    assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
    frozen.is_made_here(&server, "thaw", "again");
}

/// A clock that allows no signature ends a thaw with a key, in its first turn or between two turns. The
/// zone stays frozen and no row keeps the key, so the same request makes the thaw once the clock is
/// right.
/// Break: the end of a turn counts as a refusal of the thaw.
#[test]
fn a_thaw_that_the_clock_ends_keeps_its_key_free() {
    for is_at_a_run in [false, true] {
        let frozen = Frozen::new(Is::Edited);
        let server = frozen.start();
        let hands = Arc::clone(&server.hands);
        if is_at_a_run {
            turns::set_budget(Some(TurnBudget::of_records(1)));
            turns::before_each_run(move |_| hands.wall.store(T0 - DAY, Ordering::SeqCst));
        } else {
            hands.wall.store(T0 - DAY, Ordering::SeqCst);
        }
        let name = CommandId::new("thaw").unwrap();
        let ended = thaw_keyed(&server, &name).unwrap_err();
        turns::clear();
        assert_eq!(server.hands.wall.load(Ordering::SeqCst), T0 - DAY);
        let row = server.manager.control.get(&name).unwrap();
        assert!(row.is_none(), "{is_at_a_run}: {ended}");
        assert_eq!(frozen.frames(), [Kind::Freeze]);
        frozen.serves_before(&server, "no clock");
        server.hands.wall.store(T0, Ordering::SeqCst);
        let made = thaw_keyed(&server, &name);
        assert!(matches!(made, Ok(Thaw::Made(_))), "{is_at_a_run}: {made:?}");
        frozen.is_made_here(&server, "thaw", "the clock is right");
    }
}

/// A thaw whose files turn the zone off is refused before its signing is judged, for a zone that was
/// served signed and for a held one. The freeze stays.
/// Break: the thaw takes such an edit, and its frame would need a version that nobody makes.
#[test]
fn no_thaw_turns_a_signed_zone_off() {
    for is in [Is::Edited, Is::Held] {
        let frozen = Frozen::new(is);
        let file = frozen.disk.dir.path().join("config").join(META);
        let text = std::fs::read_to_string(&file).unwrap();
        let off = text.replacen("kind =", "enabled = false\nkind =", 1);
        std::fs::write(&file, off).unwrap();
        let server = frozen.disk.start(T0);
        let journal = std::fs::read(frozen.journal()).unwrap();
        let refused = thaw(&server, "thaw", ThawSerial::AsWritten).unwrap_err();
        let refused = refused.to_string();
        assert!(refused.contains("turns the zone off"), "{is:?}: {refused}");
        assert!(
            std::fs::read(frozen.journal()).unwrap() == journal,
            "{is:?}"
        );
        assert!(!frozen.disk.is_open(), "{is:?}");
    }
}

/// The marks of a thawed zone have their base at the thaw, so no record of the zone comes from an
/// earlier frame. Where such a frame changes in the last turn of a save, the change lands with nothing
/// read again. Where it changes after that turn, the whole reading of the next hold takes the same
/// journal, and so does a start.
/// Break: a later hold takes the word of the save.
#[test]
fn a_frame_below_the_base_changes_no_proof() {
    for is_later in [false, true] {
        let frozen = Frozen::new(Is::Edited);
        let server = frozen.start();
        let made = thaw(&server, "thaw", ThawSerial::AsWritten);
        assert!(matches!(made, Ok(Thaw::Made(_))), "{made:?}");
        let source = server.zone().source_digest();
        let path = frozen.journal();
        let octets = with_another_first_frame(&std::fs::read(&path).unwrap());
        let change = move || std::fs::write(&path, &octets).unwrap();

        let reads = Reads::count();
        let policy = replace(META, &signed_for(20));
        if is_later {
            stop_proofs(&frozen.disk, None);
            let refused = server.save("days", policy).unwrap_err();
            assert!(matches!(refused, CommandError::NotSettled { .. }));
            assert_eq!(reads.take(), [0, 0, 0]);
            change();
            let_proofs(&frozen.disk);
            server.manager.settle_signing(at(40));
            // The change signs nothing, so it has no version to read.
            let [sets, sources, _] = reads.take();
            assert!(sets > 0 && sources > 0);
        } else {
            BEFORE_POINTER.with(|hook| *hook.borrow_mut() = Some(Box::new(move |_| change())));
            server.save("days", policy).unwrap();
            BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
            assert_eq!(reads.take(), [0, 0, 0]);
        }
        assert!(held(&server).is_empty(), "{is_later}");
        assert_eq!(server.state("days"), CommandState::Activated, "{is_later}");
        let serial = server.serves().unwrap();
        assert_eq!(serial, frozen.disk.row(APEX).serial.value(), "{is_later}");
        assert_eq!(server.zone().source_digest(), source, "{is_later}");
        drop(server);
        let server = frozen.start();
        assert_eq!(server.serves(), Ok(serial), "{is_later}");
        assert_eq!(server.zone().source_digest(), source, "{is_later}");
    }
}

/// The journal `octets` with another time in its first frame, whole and with its own checksum.
pub(super) fn with_another_first_frame(octets: &[u8]) -> Vec<u8> {
    let reading = zone::journal::read(octets).unwrap();
    let (first, _) = &reading.transactions[0];
    let mut other = first.clone();
    other.time += 1;
    let (mut old, mut new) = (Vec::new(), Vec::new());
    first.write(&mut old).unwrap();
    other.write(&mut new).unwrap();
    assert_ne!(old, new);
    let from = octets.windows(old.len()).position(|part| part == old);
    let mut changed = octets.to_vec();
    changed[from.unwrap()..][..old.len()].copy_from_slice(&new);
    changed
}
