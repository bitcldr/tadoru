//! An override that ends the signing of a zone whose records do not read, by its deletion: what the person
//! hears, what is left of the zone, and what the audit has after each cut.

use state::{AuditState, OverrideWay};

use super::asked::by_admin;
use super::receipt::serves;
use super::*;
use crate::command::signing::ask::AskId;
use crate::command::signing::preview::{OfferedWay, OverrideError};
use crate::command::signing::source_at::Found;

const ENDED: &str = "the signing ended";

const INCLUDED: &str = "zones/example-test/more.zone";

/// A frozen signed zone of three files, whose records include one of them, with the server that froze it.
fn frozen() -> (Zoned, Server) {
    let mut zoned = Zoned::new();
    let server = zoned.start();
    let records = records_at(APEX, zoned.serial + 10, 9) + "$INCLUDE more.zone\n";
    let more = Payload::Batch(vec![
        create(INCLUDED, "more IN A 192.0.2.44\n"),
        replace(RECORDS, &records),
    ]);
    server.save("more", more).unwrap();
    super::super::super::thaws::freeze(&server);
    zoned.serial = zoned.disk.row(APEX).serial.value();
    (zoned, server)
}

fn journal_of(zoned: &Zoned) -> PathBuf {
    state_root(&zoned.disk.dir).join("zones/example-test/updates.jnl")
}

/// Damage the journal, and give what it was.
fn spoil(zoned: &Zoned) -> Vec<u8> {
    let whole = std::fs::read(journal_of(zoned)).unwrap();
    let mut octets = whole.clone();
    let at = octets.len() - 40;
    octets[at] ^= 1;
    std::fs::write(journal_of(zoned), octets).unwrap();
    whole
}

/// The zone of [`frozen`] with the server stopped, whose journal then has a fault or is gone.
fn damaged(is_held: bool, is_lost: bool) -> Zoned {
    let (zoned, server) = frozen();
    drop(server);
    match is_lost {
        true => std::fs::remove_file(journal_of(&zoned)).unwrap(),
        false => {
            spoil(&zoned);
        }
    }
    if is_held {
        hold(&zoned.disk.dir, APEX);
    }
    zoned
}

impl Server {
    fn way(&self, way: OverrideWay) -> Result<AskId, String> {
        let shown = self.manager.zones().signing();
        let shown = shown.preview_override("a-1", &name(APEX)).unwrap();
        let mut ways = shown.ways.into_iter();
        match ways.find(|(own, _)| *own == way).unwrap().1 {
            OfferedWay::Open { ask, .. } => Ok(ask),
            OfferedWay::Closed { reason } => Err(reason),
        }
    }

    fn delete(&self, ask: &AskId) -> Result<String, OverrideError> {
        let command = CommandId::new("delete").unwrap();
        let signing = self.manager.zones().signing();
        signing.delete_signed(&command, ("a-1", &by_admin()), &name(APEX), ask)
    }

    fn audit_of_delete(&self) -> Option<(AuditState, Option<String>)> {
        let command = CommandId::new("delete").unwrap();
        let row = self.manager.control.signing_override(&command).unwrap();
        row.map(|row| (row.state, row.result))
    }

    /// The files of the zone that the running revision has.
    fn files_of_the_zone(&self) -> Vec<PathBuf> {
        let current = self.manager.generations.current().unwrap().unwrap();
        let files = self.manager.recorded_files(current).unwrap().unwrap();
        let mut own = files;
        own.retain(|path| path.starts_with("zones/example-test"));
        own
    }
}

/// The zone goes with each of its files, and with its signing and its hold. The key file gets its retired
/// name, and the audit row is applied. The journal stays where it was. The other ways are closed. A repeat gets the same answer, also after
/// a start, and changes nothing.
/// Breaks: the change turns the table off. One file of the zone stays. The permission of a deletion is one
/// for a zone that stays. The audit row names another way.
#[test]
fn a_person_deletes_a_zone_whose_records_do_not_read() {
    for (is_held, is_lost) in [(false, false), (true, false), (true, true)] {
        let case = format!("held: {is_held}, lost: {is_lost}");
        let zoned = damaged(is_held, is_lost);
        let server = zoned.start();
        assert_ne!(answers(&server.live, APEX), "serves", "{case}");
        for way in [OverrideWay::Serve, OverrideWay::Leave] {
            let reason = server.way(way).unwrap_err();
            assert!(reason.contains("--delete-zone"), "{case}: {reason}");
        }
        assert_eq!(server.files_of_the_zone().len(), 3, "{case}");
        let ask = server.way(OverrideWay::Delete).unwrap();
        assert_eq!(server.delete(&ask).as_deref(), Ok(ENDED), "{case}");
        assert_eq!(journal_of(&zoned).exists(), !is_lost, "{case}");
        let ended = Some((AuditState::Applied, Some(String::from(ENDED))));
        let mut server = server;
        for starts in 0..2 {
            if starts > 0 {
                drop(server);
                server = zoned.start();
            }
            assert_eq!(server.audit_of_delete(), ended, "{case}");
            assert!(server.files_of_the_zone().is_empty(), "{case}");
            zoned.has_left(&server, ("delete", &sentence()), &case);
            serves(&server, After::Nothing, &case);
            assert_eq!(zoned.keys.names(), [RETIRED], "{case}");
            assert_eq!(answers(&server.live, "lab.test"), "serves", "{case}");
            assert_eq!(journal_of(&zoned).exists(), !is_lost, "{case}");
            let current = server.manager.generations.current().unwrap();
            assert_eq!(server.delete(&ask).as_deref(), Ok(ENDED), "{case}");
            assert_eq!(server.manager.generations.current().unwrap(), current);
        }
    }
}

/// Each cut of the deletion ends at the same place after a start: the zone is gone, and the audit row says
/// so. The name does not answer before the end is proven.
/// Break: a generation is no receipt of a deletion.
#[test]
fn each_cut_of_a_deletion_ends_with_the_deletion() {
    for cut in CUTS {
        let case = format!("{cut:?}");
        let zoned = damaged(true, false);
        let server = zoned.start();
        let ask = server.way(OverrideWay::Delete).unwrap();
        zoned.cut(cut);
        let ended = server.delete(&ask);
        BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
        if matches!(cut, Cut::Key | Cut::Renamed) {
            // The deletion is made, and only the old key file waits.
            assert_eq!(ended.as_deref(), Ok(ENDED), "{case}");
        } else {
            let open = matches!(ended, Err(OverrideError::NotSettled(_)));
            assert!(open, "{case}: {ended:?}");
            let audit = server.audit_of_delete();
            assert_eq!(audit, Some((AuditState::Received, None)), "{case}");
        }
        // Where only the ledger waits, the rows of the witness prove the end already.
        let is_proven = matches!(cut, Cut::Key | Cut::Renamed | Cut::Ledger);
        let says = answers(&server.live, APEX);
        assert_eq!(says == "serves", is_proven, "{case}: {says}");
        zoned.repair(cut);
        drop(server);
        let server = zoned.start();
        assert_eq!(server.delete(&ask).as_deref(), Ok(ENDED), "{case}");
        let ended = Some((AuditState::Applied, Some(String::from(ENDED))));
        assert_eq!(server.audit_of_delete(), ended, "{case}");
        zoned.has_left(&server, ("delete", &sentence()), &case);
        serves(&server, After::Nothing, &case);
    }
}

/// The person agreed to the loss of the records for one fault. Another fault, and the answer for another
/// way, are refused before the audit row, and the zone stays as it is.
/// Breaks: the fault is not compared. The way of the preview is not compared.
#[test]
fn a_deletion_is_for_the_seen_fault_alone() {
    let zoned = damaged(false, false);
    let server = zoned.start();
    let ask = server.way(OverrideWay::Delete).unwrap();
    assert_eq!(server.end(&ask), Err(OverrideError::Changed));
    let ask = server.way(OverrideWay::Delete).unwrap();
    let ask = {
        let applying = server.manager.hold_plain();
        let asks = applying.locked().override_asks();
        let now = std::time::Instant::now();
        let mut kept = asks.take(&ask, now).unwrap();
        let Found::Damaged(reason) = &mut kept.found else {
            panic!("the records read");
        };
        reason.push_str(", and more");
        asks.keep(kept, now)
    };
    assert_eq!(server.delete(&ask), Err(OverrideError::Changed));
    assert_eq!(server.audit_of_delete(), None);
    assert_eq!(server.files_of_the_zone().len(), 3);
    assert_eq!(zoned.keys.names(), [CURRENT]);
}

/// The records read again since the preview, because a person put the journal back. The deletion that the
/// person confirmed is for records that do not read, so it is refused before the audit row, and nothing goes.
/// The marks of the files say it first. With the marks of now, the second read of the records says it.
/// Break: the act takes the records that the preview read.
#[test]
fn records_that_read_again_are_not_deleted() {
    let (zoned, server) = frozen();
    drop(server);
    let whole = spoil(&zoned);
    let server = zoned.start();
    let ask = server.way(OverrideWay::Delete).unwrap();
    let current = server.manager.generations.current().unwrap();
    std::fs::write(journal_of(&zoned), whole).unwrap();
    let later = {
        let applying = server.manager.hold_plain();
        let locked = applying.locked();
        let asks = locked.override_asks();
        let now = std::time::Instant::now();
        let mut kept = asks.take(&ask, now).unwrap();
        assert!(matches!(kept.found, Found::Damaged(_)));
        let again = asks.keep(kept.clone(), now);
        kept.noted.files = Some(locked.marks_of(&id()));
        [again, asks.keep(kept, now)]
    };
    for ask in later {
        assert_eq!(server.delete(&ask), Err(OverrideError::Changed));
        assert_eq!(server.audit_of_delete(), None);
    }
    assert_eq!(server.manager.generations.current().unwrap(), current);
    assert_eq!(server.files_of_the_zone().len(), 3);
    assert_eq!(zoned.keys.names(), [CURRENT]);
}

/// The journal gets a fault while the server runs, and the server knows that the zone is frozen. Each way is
/// closed and says so, no audit row is written, and the start that no longer knows it opens the way.
/// Break: the preview does not ask what the process knows.
#[test]
fn a_freeze_that_the_server_knows_closes_the_way() {
    let (zoned, server) = frozen();
    spoil(&zoned);
    for way in [OverrideWay::Serve, OverrideWay::Leave, OverrideWay::Delete] {
        let reason = server.way(way).unwrap_err();
        let says = "the zone is frozen, and its journal does not read";
        assert!(reason.starts_with(says), "{way:?}: {reason}");
        for closed in ["tadoru zone thaw", "--delete-zone"] {
            assert!(!reason.contains(closed), "{way:?}: {reason}");
        }
    }
    assert_eq!(server.audit_of_delete(), None);
    assert_eq!(server.files_of_the_zone().len(), 3);
    drop(server);
    let server = zoned.start();
    let ask = server.way(OverrideWay::Delete).unwrap();
    assert_eq!(server.delete(&ask).as_deref(), Ok(ENDED));
}

/// The process ends between the audit row and the record of the change. Nothing of the deletion is there,
/// so the start ends the row as failed, the zone is as it was, and a repeat hears the same.
/// Break: the row alone counts as the receipt of a deletion.
#[test]
fn a_deletion_that_was_not_decided_ends_as_failed() {
    use crate::command::hooks::{CRASH_BEFORE, CrashBefore};
    let zoned = damaged(false, false);
    let server = zoned.start();
    let ask = server.way(OverrideWay::Delete).unwrap();
    let current = server.manager.generations.current().unwrap();
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Record)));
    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| server.delete(&ask)));
    assert!(ended.is_err(), "the process did not end there");
    assert_eq!(server.audit_of_delete(), Some((AuditState::Received, None)));
    drop(server);
    for _ in 0..2 {
        let server = zoned.start();
        let (state, result) = server.audit_of_delete().unwrap();
        assert_eq!(state, AuditState::Failed);
        assert_eq!(server.manager.generations.current().unwrap(), current);
        assert_eq!(server.files_of_the_zone().len(), 3);
        assert_eq!(zoned.keys.names(), [CURRENT]);
        let again = server.delete(&ask);
        let Err(OverrideError::Failed { problem, .. }) = again else {
            panic!("{again:?}");
        };
        assert_eq!(Some(problem), result);
    }
}

/// The journal of the zone stays, so a zone that is made again under the same ID stops for it, before and
/// after a start, also where the journal was lost. Under a new ID it serves. The preview says so.
/// Break: the words name no other ID.
#[test]
fn a_zone_that_is_made_again_needs_a_new_id() {
    for (is_lost, is_new) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("lost: {is_lost}, a new ID: {is_new}");
        let zoned = damaged(false, is_lost);
        let server = zoned.start();
        let shown = server.manager.zones().signing();
        let shown = shown.preview_override("a-1", &name(APEX)).unwrap();
        let (_, way) = shown.ways.last().unwrap();
        let OfferedWay::Open { ask, words } = way else {
            panic!("{case}: {way:?}");
        };
        assert!(words.contains("give it another ID"), "{case}: {words}");
        assert_eq!(server.delete(ask).as_deref(), Ok(ENDED), "{case}");
        let dir = if is_new { "again" } else { "example-test" };
        let made = Payload::Batch(vec![
            create(&format!("zones/{dir}/zone.toml"), PLAIN),
            create(
                &format!("zones/{dir}/records.zone"),
                &records_at(APEX, 900, 9),
            ),
        ]);
        server.save("again", made).unwrap();
        let mut server = server;
        for starts in 0..2 {
            if starts > 0 {
                drop(server);
                server = zoned.start();
            }
            match plain_serial(&server) {
                Ok(serial) => assert!(is_new && serial == 900, "{case}: {serial}"),
                Err(why) => assert!(!is_new && why.contains("freeze-uncertain"), "{case}: {why}"),
            }
        }
    }
}

/// Only the deletion that a person confirmed passes the rule of an uncertain freeze: this command, this
/// zone and its deletion. A plain deletion, the override of another command or of another zone, and an edit
/// are refused by that rule, and a zone that is frozen for certain is refused too. Nothing goes.
/// Breaks: each deletion passes. The command or the zone of the permission is not compared. An edit passes.
/// A freeze that is known passes.
#[test]
fn no_other_change_passes_an_uncertain_freeze() {
    use crate::command::signing::turn::{Hands, Permit, Turn};
    let deletion = || {
        let more = Payload::DeleteFile {
            path: INCLUDED.into(),
        };
        Payload::Batch(delete().into_iter().chain([more]).collect())
    };
    let edit = || replace(RECORDS, &records_at(APEX, 9, 9));
    let own = Some(id());
    let lab = ZoneId::new("lab-test").ok();
    let uncertain = "while its freeze state is not certain";
    for (case, command_of, deletes, payload, is_damaged, says) in [
        ("no permission", "none", None, deletion(), true, uncertain),
        (
            "another command",
            "other",
            own.clone(),
            deletion(),
            true,
            uncertain,
        ),
        ("another zone", "delete", lab, deletion(), true, uncertain),
        ("an edit", "delete", own.clone(), edit(), true, uncertain),
        (
            "a certain freeze",
            "delete",
            own,
            deletion(),
            false,
            "is frozen",
        ),
    ] {
        let (zoned, server) = match is_damaged {
            true => {
                let zoned = damaged(false, false);
                let server = zoned.start();
                (zoned, server)
            }
            false => frozen(),
        };
        let mut hands = Hands::whole();
        let turn = Turn::new(&mut hands);
        turn.permits(Permit {
            command: CommandId::new(command_of).unwrap(),
            apex: name(APEX),
            hold: None,
            key: zoned.keys.identity(CURRENT).map(Ok),
            deletes,
            audit: [7; 16],
        });
        // The guard of the signed names lets each of them pass, so the rule alone refuses it.
        let permitted = Permitted::new();
        let purpose = crate::command::applying::Purpose::Command;
        let mut tried = server.manager.hold_for_tried(purpose).unwrap();
        let made = server.manager.apply_turn(
            tried.generation().unwrap(),
            command("delete", payload),
            tadoru_core::Again::Never,
            at(20).value(),
            &turn,
        );
        drop((permitted, tried));
        let refused = made.unwrap_err().to_string();
        assert!(refused.contains(says), "{case}: {refused}");
        assert_eq!(server.files_of_the_zone().len(), 3, "{case}");
        assert_eq!(zoned.keys.names(), [CURRENT], "{case}");
    }
}
