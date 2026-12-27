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

/// A signed zone with a frame in its journal, whose file then has a fault or is gone.
fn damaged(is_held: bool, is_lost: bool) -> Zoned {
    let zoned = Zoned::new();
    {
        let server = zoned.start();
        super::super::super::thaws::freeze(&server);
    }
    let journal = state_root(&zoned.disk.dir).join("zones/example-test/updates.jnl");
    match is_lost {
        true => std::fs::remove_file(journal).unwrap(),
        false => {
            let mut octets = std::fs::read(&journal).unwrap();
            let at = octets.len() - 40;
            octets[at] ^= 1;
            std::fs::write(journal, octets).unwrap();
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
/// name, and the audit row is applied. The other ways are closed. A repeat gets the same answer, also after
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
        assert_eq!(server.files_of_the_zone().len(), 2, "{case}");
        let ask = server.way(OverrideWay::Delete).unwrap();
        assert_eq!(server.delete(&ask).as_deref(), Ok(ENDED), "{case}");
        let ended = Some((AuditState::Applied, Some(String::from(ENDED))));
        for server in [server, zoned.start()] {
            assert_eq!(server.audit_of_delete(), ended, "{case}");
            assert!(server.files_of_the_zone().is_empty(), "{case}");
            zoned.has_left(&server, ("delete", &sentence()), &case);
            serves(&server, After::Nothing, &case);
            assert_eq!(zoned.keys.names(), [RETIRED], "{case}");
            assert_eq!(answers(&server.live, "lab.test"), "serves", "{case}");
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
    assert_eq!(server.files_of_the_zone().len(), 2);
    assert_eq!(zoned.keys.names(), [CURRENT]);
}

/// Only the deletion that a person confirmed passes the rule of an uncertain freeze: this command, this
/// zone and its deletion. A plain deletion, the override of another command or of another zone, and an edit
/// are refused by that rule, and a zone that is frozen for certain is refused too. Nothing goes.
/// Breaks: each deletion passes. The command or the zone of the permission is not compared. An edit passes.
/// A freeze that is known passes.
#[test]
fn no_other_change_passes_an_uncertain_freeze() {
    use crate::command::signing::turn::{Hands, Permit, Turn};
    let deletion = || Payload::Batch(delete().to_vec());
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
        let zoned = match is_damaged {
            true => damaged(false, false),
            false => Zoned::new(),
        };
        let server = zoned.start();
        if !is_damaged {
            super::super::super::thaws::freeze(&server);
        }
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
        assert_eq!(server.files_of_the_zone().len(), 2, "{case}");
        assert_eq!(zoned.keys.names(), [CURRENT], "{case}");
    }
}
