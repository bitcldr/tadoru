//! What stays after the end of a signing: the key file that no later signature takes, the files that a
//! clean-up still owes, and the record that says so.

use super::*;
use crate::command::signing::debt::sentence_of;
use crate::command::signing::owed::is_done_for;

const OTHER: &str = "renamed.test";

/// The zone `example-test` at another name, with a policy or with none.
fn at_other(is_signed: bool, serial: u32) -> Payload {
    let meta = match is_signed {
        true => signed_for(14),
        false => String::from(PLAIN),
    };
    Payload::Batch(vec![
        replace(META, &meta.replace(APEX, OTHER)),
        replace(RECORDS, &records_at(OTHER, serial, 9)),
    ])
}

fn is_signed(server: &Server) -> bool {
    let zones = server.live.snapshot().zones.clone();
    let own = zones.iter().find(|zone| *zone.id() == id()).unwrap();
    own.stopped().is_none() && own.signed().is_some()
}

/// The words of `row` for a key file that stays because its new name is taken.
fn stays() -> String {
    format!(
        "zone example-test ended its signing. Its key file stays at \
         secrets/dnssec/example-test/keys.toml: {}",
        KeyFileFault::NameTaken
    )
}

impl Zoned {
    /// End the signing with a key file that keeps its place, because another file has its new name.
    pub(in super::super) fn leave_with_its_key(&self, server: &Server) {
        let _permitted = Permitted::new();
        self.keys
            .fail("retire", KeyFileFault::NameTaken, usize::MAX);
        server.save("leave", replace(META, PLAIN)).unwrap();
        assert_eq!(server.row("leave").problem, Some(stays()));
        self.keys.heal();
        self.is_kept(server, "left");
    }

    /// Make each look at the place of the key file fail from the end of the next save on. The first call
    /// for the prepared file after the pointer is of that end.
    fn fail_the_looks_after_the_pointer(&self, fault: KeyFileFault) {
        let keys = self.keys.clone();
        BEFORE_POINTER.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_| {
                let own = keys.clone();
                keys.before("discard", move || own.fail("confirm", fault, usize::MAX));
            }));
        });
    }

    /// Make the record of the change one of `other.test` with the zone `zone`.
    fn moves_its_debt_to(&self, zone: &str) {
        let apex: String = (wire("other.test").iter())
            .map(|octet| format!("{octet:02x}"))
            .collect();
        self.disk.outside(&format!(
            "UPDATE signing_targets SET apex = X'{apex}', name = 'other.test', zone_id = '{zone}'"
        ));
    }

    /// The record of the change stays, and it asks for no try and holds nobody.
    fn is_kept(&self, server: &Server, case: &str) {
        assert!(self.disk.is_open(), "{case}");
        assert!(held(server).is_empty(), "{case}");
        let signing = server.manager.zones().signing();
        assert!(
            !signing.is_open(),
            "{case}: a later try has something to do"
        );
    }
}

/// The key file of an ended signing keeps its place. No table and no save that keeps the file signs with
/// it again, in the same process and after a restart. A new key of this server takes its place, and
/// then the zone signs, the record goes with no restart, and a renewal goes on with the new key.
/// Breaks: the key on the disk is taken with no question. The save that brings keys asks nothing. The
/// served key makes the record go. Nothing looks at the record after the change of the key file.
#[test]
fn a_key_of_an_ended_signing_does_not_sign_again() {
    let zoned = Zoned::new();
    let mut server = zoned.start();
    zoned.leave_with_its_key(&server);
    let served = plain_serial(&server).unwrap();
    let table = || replace(META, &signed_for(14));
    let makes = |base: &KeyBase<'_>| Ok(new_file(APEX, base.revision));
    for start in ["same", "first", "second"] {
        let refused = server.save(&format!("table-{start}"), table());
        let says = refused.unwrap_err().to_string();
        assert!(
            says.contains("is the one of a signing that ended"),
            "{says}"
        );
        let name = format!("keeps-{start}");
        let refused = server.save_keys_as_asked(&name, table(), ("k", None), &mut { makes });
        let says = refused.unwrap_err().to_string();
        assert!(
            says.contains("is the one of a signing that ended"),
            "{says}"
        );
        assert_eq!(plain_serial(&server), Ok(served), "{start}");
        assert_eq!(zoned.keys.identity(CURRENT), Some(zoned.from), "{start}");
        assert_eq!(zoned.disk.files(), (false, false), "{start}");
        drop(server);
        server = zoned.start();
        zoned.is_kept(&server, start);
    }

    let asked = ("k", Some(zoned.from));
    let saved = server.save_keys_as_asked("fresh", table(), asked, &mut { makes });
    let fresh = saved.unwrap().keys.unwrap();
    assert_eq!(zoned.keys.identity(CURRENT), Some(fresh.key));
    server.manager.settle_signing(at(95));
    assert!(!zoned.disk.is_open(), "the new key is in place");
    assert_eq!(server.row("leave").problem, Some(stays()));
    drop(server);
    let server = zoned.start();
    assert_eq!(server.serves().ok(), fresh.serial);
    let renewed = server.renew(T0 + 12 * DAY);
    let is_moved = matches!(renewed, crate::command::Renewed::Moved { .. });
    assert!(is_moved, "{renewed:?}");
}

/// A restore cancels the cleanup of a signing that ended, and its record keeps the key file out of use. A
/// change that brings a new key retires that file, and the record goes, also in the hold that a restore
/// leaves. A zone that is not held signs with the new key.
/// Break: no change of the key file takes the record of a restore away.
#[test]
fn a_change_of_keys_frees_a_zone_after_a_restore() {
    for is_held in [false, true] {
        let zoned = Zoned::new();
        let server = zoned.start();
        let permitted = Permitted::new();
        zoned.cut(Cut::Key);
        server.save("leave", replace(META, PLAIN)).unwrap();
        drop(permitted);
        drop(server);
        zoned.repair(Cut::Key);
        restored(&zoned.disk, "1");
        if is_held {
            hold(&zoned.disk.dir, APEX);
        }
        let server = zoned.start();
        zoned.is_kept(&server, "restored");
        let table = replace(META, &signed_for(14));
        let mut makes = |base: &KeyBase<'_>| Ok(new_file(APEX, base.revision));
        let asked = ("k", Some(zoned.from));
        // A save signs no zone in a hold, so the table comes first there.
        let fresh = match is_held {
            true => {
                server.save("table", table).unwrap();
                let made = server.change_as_asked("fresh", asked, &mut |_| Ok(()), &mut makes);
                assert!(server.serves().is_err());
                made.unwrap().key
            }
            false => {
                let saved = server.save_keys_as_asked("fresh", table, asked, &mut makes);
                let fresh = saved.unwrap().keys.unwrap();
                assert_eq!(server.serves().ok(), fresh.serial);
                fresh.key
            }
        };
        assert_eq!(zoned.keys.identity(CURRENT), Some(fresh), "{is_held}");
        server.manager.settle_signing(at(95));
        assert!(!zoned.disk.is_open(), "{is_held}: the new key is in place");
    }
}

/// The id of a change that each side of a restore uses for another operation.
const BOTH: &str = "both";

impl Zoned {
    /// Restore the archive with the witness `copy` and the ledger of this node after `changes` to it.
    fn restores(&self, copy: &state::SerialWitness, changes: impl FnOnce(&std::path::Path)) {
        use crate::command::witness::tests::RESTORE;
        use crate::command::witness::tests::restores::{built_with, staged_ledger};
        let staged = tempfile::tempdir().unwrap();
        staged_ledger(&self.disk.dir, staged.path())
            .close()
            .unwrap();
        changes(staged.path());
        let kept = state::state_file::RestoreWitness::Kept;
        let dir = &self.disk.dir;
        built_with(RESTORE, dir, staged.path(), Some(copy), NOW + 50, kept);
    }

    /// The key file of the ended signing signs no more, by one record that is not the one of [`BOTH`].
    fn is_barred(&self, server: &Server, case: &str) {
        let refused = server.save(case, replace(META, &signed_for(14)));
        let says = refused.unwrap_err().to_string();
        assert!(says.contains("a signing that ended"), "{case}: {says}");
        let store = state::testing::witness(&state_root(&self.disk.dir)).unwrap();
        let decisions = store.read_all().unwrap().signing.decisions;
        let names: Vec<&str> = (decisions.iter().map(|head| head.command.as_str())).collect();
        assert_eq!(names.len(), 1, "{case}: {names:?}");
        assert_ne!(names[0], BOTH, "{case}");
    }

    /// A new key of this server lets the zone sign, and the record goes at the next start at the latest.
    fn signs_with_a_new_key(&self, server: Server) {
        let table = replace(META, &signed_for(14));
        let asked = ("k", Some(self.from));
        let saved = server.save_keys_as_asked("fresh", table, asked, &mut |base| {
            Ok(new_file(APEX, base.revision))
        });
        let serial = saved.unwrap().keys.unwrap().serial;
        assert_eq!(server.serves().ok(), serial);
        server.manager.settle_signing(at(95));
        drop(server);
        let server = self.start();
        assert_eq!(server.serves().ok(), serial);
        assert!(!self.disk.is_open());
    }
}

/// A target of `zone` with no row of the witness, in the store of an archive.
fn of_archive(apex: &str, zone: &str, fact: SignedFact) -> SigningTarget {
    SigningTarget {
        rollover: None,
        apex: wire(apex),
        zone_id: Some(String::from(zone)),
        base: None,
        row: TargetRow::Stays,
        fact,
        ends_hold: None,
        source: None,
        key_before: Some([1; 32]),
        key_after: None,
        frames: None,
        end: None,
        permission: None,
        retired_name: Some(String::from("keys.retired-3.toml")),
        key_note: None,
    }
}

/// The archive has a change of the keys of another zone with the id of the end of signing of this node.
/// The start ends that change and lets its record go, and the key of the ended signing stays out of use.
/// Break: the word of this node goes into the record of the archive.
#[test]
fn a_change_of_keys_of_an_archive_does_not_free_an_ended_key() {
    let zoned = Zoned::new();
    let server = zoned.start();
    zoned.leave_with_its_key(&server);
    drop(server);
    zoned.disk.outside(&format!(
        "PRAGMA foreign_keys = OFF;
         UPDATE signing_decisions SET command = '{BOTH}';
         UPDATE signing_targets SET command = '{BOTH}'"
    ));
    let folder = tempfile::tempdir().unwrap();
    let copy = state::testing::witness(folder.path()).unwrap();
    let target = SigningTarget {
        key_after: Some([2; 32]),
        ..of_archive("lab.test", "lab-test", SignedFact::Keep)
    };
    let new = state::NewDecision {
        command: CommandId::new(BOTH).unwrap(),
        kind: DecisionKind::Keys,
        targets: vec![target],
    };
    let basis = state::SigningBasis::default();
    copy.decide(&new, &basis, at(1)).unwrap();
    zoned.restores(&copy, |ledger| {
        let file = rusqlite::Connection::open(ledger.join(state::STATE_FILE)).unwrap();
        let row = "INSERT INTO commands (id, origin, summary, state, received_at)
                   VALUES (?1, 'filesystem', 's', 'received', 1)";
        assert_eq!(file.execute(row, [BOTH]).unwrap(), 1);
    });
    let mut server = zoned.start();
    for start in ["first", "second"] {
        assert_eq!(server.state(BOTH), CommandState::Failed, "{start}");
        zoned.is_barred(&server, start);
        drop(server);
        server = zoned.start();
    }
    zoned.signs_with_a_new_key(server);
}

/// The archive has an override that ended the signing and that was carried out, with the id of another
/// one of this node. The audit says that it was applied, and the key of this node stays out of use. No
/// row of the ledger is about that record, and the log does not say so at each start.
/// Breaks: the word of this node goes into the receipt of the archive. The receipts with no row all go.
/// The record outlives the new key.
#[test]
fn an_override_of_an_archive_does_not_free_an_ended_key() {
    let zoned = Zoned::new();
    let server = zoned.start();
    zoned.leave_with_its_key(&server);
    drop(server);
    let command = CommandId::new(BOTH).unwrap();
    let leave = |audit, key: [u8; 32], base| state::NewDecision {
        command: command.clone(),
        kind: DecisionKind::Leave,
        targets: vec![SigningTarget {
            base,
            key_before: Some(key),
            permission: Some(Permission::asked(audit)),
            ..of_archive(APEX, "example-test", SignedFact::End)
        }],
    };
    let basis = state::SigningBasis::default();
    let node = state::testing::witness(&state_root(&zoned.disk.dir)).unwrap();
    let ended = CommandId::new("leave").unwrap();
    let kept = node.decision(&ended).unwrap().unwrap();
    let base = zoned.disk.row(APEX);
    let base = state::BaseRow {
        serial: base.serial,
        digest: base.digest,
        digest_version: base.digest_version,
    };
    node.forget_decision(&ended, &basis).unwrap();
    let new = leave(
        [6; 16],
        kept.targets[0].target.key_before.unwrap(),
        Some(base),
    );
    node.decide(&new, &basis, at(41)).unwrap();
    let why = state::DebtEnd::Stays(KeyFileFault::NameTaken.to_string());
    node.clean(&command, &wire(APEX), &why, &basis, at(42))
        .unwrap();
    drop(node);

    let folder = tempfile::tempdir().unwrap();
    let copy = state::testing::witness(folder.path()).unwrap();
    copy.decide(&leave([7; 16], [3; 32], None), &basis, at(1))
        .unwrap();
    let why = state::DebtEnd::Retired([3; 32]);
    copy.clean(&command, &wire(APEX), &why, &basis, at(2))
        .unwrap();
    let (apex, by) = (wire(APEX), tadoru_core::Acting::socket("uid:0"));
    let resumed = CommandId::new("resumed").unwrap();
    let asks = |command, audit, asked| state::NewOverride {
        audit,
        command,
        apex: &apex,
        asked,
        actor: "admin",
        by: &by,
        shown: "held",
        said: "it leaves",
    };
    zoned.restores(&copy, |ledger| {
        let ledger = state::ControlStore::open(ledger).unwrap();
        let new = asks(&command, [7; 16], state::OverrideWay::Leave);
        ledger.record_override(&new, at(1)).unwrap();
        ledger.close().unwrap();
    });
    for start in ["first", "second"] {
        let mut server = None;
        let log = crate::testing::logged(|| server = Some(zoned.start()));
        let server = server.unwrap();
        assert!(!log.contains("no row that fits it"), "{log}");
        let control = &server.manager.control;
        let row = control.signing_override(&command).unwrap().unwrap();
        assert_eq!(row.state, state::AuditState::Applied);
        // A person says that the old DS record left, so the key alone is in the way.
        if let Some(ends) = control.open_ends(&apex).unwrap() {
            assert_eq!(start, "first");
            let new = asks(&resumed, [8; 16], state::OverrideWay::Resume);
            control.record_resume(&new, ends.mark, at(60)).unwrap();
            let applied = state::OverrideEnd::Applied("it left");
            control.end_override(&new, applied, at(60)).unwrap();
        }
        zoned.is_barred(&server, start);
    }
    zoned.signs_with_a_new_key(zoned.start());
}

/// A policy that came with the server stopped waits for its first signature with the key file of the ended
/// signing in place. No renewal signs with that key, and no change of the keys goes on with it. A change
/// that retires it signs the zone.
/// Break: the change that retires the file is refused too.
#[test]
fn a_change_of_keys_that_retires_the_ended_key_signs() {
    use crate::command::signing::guard::hooks::with_later_build;
    let zoned = Zoned::new();
    let server = zoned.start();
    zoned.leave_with_its_key(&server);
    drop(server);
    crate::command::witness::tests::offline(&zoned.disk.dir, NOW + 40, |manager| {
        let table = command("offline", replace(META, &signed_for(14)));
        with_later_build(|| manager.submit(table, at(40))).unwrap();
    });
    let server = zoned.start();
    let renewed = format!("{:?}", server.renew(T0));
    assert!(renewed.contains("a signing that ended"), "{renewed}");
    let mut makes = |base: &KeyBase<'_>| Ok(new_file(APEX, base.revision));
    let kept = server.change_as_asked("keeps", ("k", None), &mut |_| Ok(()), &mut makes);
    let says = kept.unwrap_err().to_string();
    assert!(says.contains("a signing that ended"), "{says}");
    assert!(server.serves().is_err());

    let asked = ("k", Some(zoned.from));
    let made = server.change_as_asked("retires", asked, &mut |_| Ok(()), &mut makes);
    let made = made.unwrap();
    assert_eq!(server.serves().ok(), made.serial);
    assert_eq!(zoned.keys.identity(CURRENT), Some(made.key));
    server.manager.settle_signing(at(95));
    assert!(!zoned.disk.is_open(), "the new key is in place");
}

/// A record that could not name its key file counts for each file at the id of the zone, until this
/// server put one there. A record that does not read refuses too.
/// Breaks: a record with no identity counts for no key. It counts for the new key too. A read that failed
/// counts as no record.
#[test]
fn a_record_with_no_identity_counts_for_each_key_at_the_id() {
    use crate::command::signing::walk::tests::UNREAD;
    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    zoned.keys.put(CURRENT, key("other.test").0);
    server.save("leave", replace(META, PLAIN)).unwrap();
    drop(permitted);
    zoned.is_kept(&server, "left");
    zoned.keys.put(CURRENT, key(APEX).0);
    let table = || replace(META, &signed_for(14));
    let refused = server.save("table", table()).unwrap_err().to_string();
    assert!(refused.contains("a signing that ended"), "{refused}");

    let there = zoned.keys.identity(CURRENT).unwrap();
    let refuses = || {
        server.manager.locked_for_tests(|locked| {
            let own = (&id(), &name(APEX));
            locked
                .refuse_ended_key(own, there)
                .err()
                .map(|end| end.why())
        })
    };
    assert!(refuses().unwrap().contains("a signing that ended"));
    UNREAD.set(Some((0, 1)));
    let why = refuses().unwrap();
    assert!(UNREAD.take().is_none());
    assert!(!why.contains("a signing that ended"), "{why}");

    let asked = ("k", Some(there));
    let saved = server.save_keys_as_asked("fresh", table(), asked, &mut |base| {
        Ok(new_file(APEX, base.revision))
    });
    let fresh = saved.unwrap().keys.unwrap();
    // The record is still there, and the renewal signs with the key of this server.
    let renewed = server.renew(T0 + 12 * DAY);
    let is_moved = matches!(renewed, crate::command::Renewed::Moved { .. });
    assert!(is_moved, "{renewed:?}");
    assert_eq!(zoned.keys.identity(CURRENT), Some(fresh.key));
    server.manager.settle_signing(at(95));
    assert!(!zoned.disk.is_open(), "the new key is in place");
}

/// How a new key of the server came to the place of a key file that a record with no identity counts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placed {
    /// By a change of the keys of a held name, so no version was signed with it.
    Held,
    /// By a change of the keys that failed after the rename.
    Failed,
    /// By a save that brought it, whose target failed after the pointer.
    Saved,
    /// Not at all: the change failed before the rename.
    Never,
}

/// A record with no identity stops to count for the key file in place once this server put a new one
/// there, also where no version with the new key was served. Where the new one never came to its place,
/// the zone signs with none.
/// Breaks: the end of a change of keys names no key file in the record. A failed change does not. A save
/// does not. The new key file is not looked for at its place. A look that failed lets the change go.
#[test]
fn a_new_key_that_never_served_is_not_the_one_of_the_ended_signing() {
    use crate::command::signing::guard::hooks::with_later_build;
    for case in [Placed::Held, Placed::Failed, Placed::Saved, Placed::Never] {
        let zoned = Zoned::new();
        let server = zoned.start();
        let permitted = Permitted::new();
        zoned.keys.put(CURRENT, key("other.test").0);
        server.save("leave", replace(META, PLAIN)).unwrap();
        drop(permitted);
        zoned.keys.put(CURRENT, key(APEX).0);
        let there = zoned.keys.identity(CURRENT).unwrap();
        let asked = ("k", Some(there));
        let table = || replace(META, &signed_for(14));
        let next = zoned.disk.path(Which::Next);
        let mut makes = |base: &KeyBase<'_>| Ok(new_file(APEX, base.revision));
        let server = if case == Placed::Saved {
            BEFORE_POINTER.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |_| {
                    std::fs::remove_file(&next).unwrap();
                }));
            });
            let saved = server.save_keys_as_asked("fresh", table(), asked, &mut makes);
            BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
            // The answer names the new key, and no version that it signed.
            let keys = saved.unwrap().keys.unwrap();
            assert_eq!(Some(keys.key), zoned.keys.identity(CURRENT), "{case:?}");
            assert_eq!(keys.serial, None, "{case:?}");
            server
        } else {
            drop(server);
            crate::command::witness::tests::offline(&zoned.disk.dir, NOW + 40, |manager| {
                with_later_build(|| manager.submit(command("offline", table()), at(40))).unwrap();
            });
            if case == Placed::Held {
                super::super::hold(&zoned.disk.dir, APEX);
            }
            let server = zoned.start();
            match case {
                Placed::Held => {}
                Placed::Failed => zoned.keys.fail_the_sync(),
                Placed::Saved | Placed::Never => zoned.keys.fail("commit", STEP, usize::MAX),
            }
            let changed = server.change_as_asked("fresh", asked, &mut |_| Ok(()), &mut makes);
            if case == Placed::Held {
                assert_eq!(changed.unwrap().serial, None);
            } else {
                assert!(is_open(&changed), "{case:?}");
                std::fs::remove_file(next).unwrap();
                zoned.keys.heal();
                server.settle();
                assert_eq!(server.state("fresh"), CommandState::Failed, "{case:?}");
            }
            server
        };
        let is_new = zoned.keys.identity(CURRENT) != Some(there);
        assert_eq!(is_new, case != Placed::Never, "{case:?}");
        server.manager.settle_signing(at(95));
        assert_eq!(zoned.disk.is_open(), !is_new, "{case:?}: the record");
        drop(server);
        zoned.disk.outside("DELETE FROM signing_holds");
        let server = zoned.start();
        let renewed = format!("{:?}", server.renew(T0));
        assert_eq!(server.serves().is_ok(), is_new, "{case:?}: {renewed}");
        assert_eq!(
            renewed.contains("a signing that ended"),
            !is_new,
            "{case:?}: {renewed}"
        );
    }
}

/// The look at the new key file does not work at the end of a change of the keys. The change waits, so
/// its record still says which file is the new one, and a later try ends it.
/// Break: the change is forgotten after a look that failed.
#[test]
fn a_change_of_keys_waits_for_the_look_at_its_new_file() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    zoned.keys.put(CURRENT, key("other.test").0);
    server.save("leave", replace(META, PLAIN)).unwrap();
    drop(permitted);
    zoned.keys.put(CURRENT, key(APEX).0);
    let there = zoned.keys.identity(CURRENT);
    zoned.fail_the_looks_after_the_pointer(STEP);
    let table = replace(META, &signed_for(14));
    let mut makes = |base: &KeyBase<'_>| Ok(new_file(APEX, base.revision));
    server
        .save_keys_as_asked("fresh", table, ("k", there), &mut makes)
        .unwrap();
    BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    server.manager.settle_signing(at(90));
    let store = || state::testing::witness(&state_root(&zoned.disk.dir)).unwrap();
    let fresh = CommandId::new("fresh").unwrap();
    assert!(store().decision(&fresh).unwrap().is_some());
    zoned.keys.heal();
    server.manager.settle_signing(at(95));
    server.manager.settle_signing(at(96));
    assert!(!zoned.disk.is_open());
    assert!(server.serves().is_ok());
}

/// No later look says whether the new key file is at its place, so the change is over, and the record of
/// the ended signing does not name another key file. It counts for each file there, as before.
/// Break: a look that failed for good names the key file as the new one.
#[test]
fn a_look_that_fails_for_good_names_no_key_file() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    zoned.keys.put(CURRENT, key("other.test").0);
    server.save("leave", replace(META, PLAIN)).unwrap();
    drop(permitted);
    zoned.keys.put(CURRENT, key(APEX).0);
    let there = zoned.keys.identity(CURRENT);
    zoned.fail_the_looks_after_the_pointer(KeyFileFault::NameTaken);
    let table = replace(META, &signed_for(14));
    let mut makes = |base: &KeyBase<'_>| Ok(new_file(APEX, base.revision));
    server
        .save_keys_as_asked("fresh", table, ("k", there), &mut makes)
        .unwrap();
    BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    server.manager.settle_signing(at(90));
    let store = state::testing::witness(&state_root(&zoned.disk.dir)).unwrap();
    let decision = |name: &str| store.decision(&CommandId::new(name).unwrap()).unwrap();
    assert!(decision("fresh").is_none());
    let kept = decision("leave").unwrap();
    assert_eq!(kept.targets[0].cleanup, state::Cleanup::Stays);
    assert_eq!(kept.targets[0].target.key_before, None);
}

/// A zone ends its signing, with a key file in place and with none. No record names the prepared key file
/// beside it, so it can be the last copy of a key, and it stays with each octet. The clean-up ends all the
/// same. It says the file once, and no later pass says it again.
/// Breaks: the clean-up deletes the file. It waits for the file. It looks at the file only where a key file
/// is there to retire.
#[test]
fn a_prepared_file_of_no_record_stays_after_the_end_of_a_signing() {
    for has_file in [true, false] {
        let zoned = Zoned::new();
        let server = zoned.start();
        if !has_file {
            zoned.keys.take(CURRENT);
        }
        let next = octets_of(&new_file(APEX, 2));
        zoned.keys.put(NEXT, next.clone());
        let permitted = Permitted::new();
        let line = "a prepared key file stays";
        let logs = crate::testing::logged(|| {
            server.save("leave", replace(META, PLAIN)).unwrap();
        });
        drop(permitted);
        assert_eq!(logs.matches(line).count(), 1, "{has_file}: {logs}");
        let said = match has_file {
            true => sentence(),
            false => String::from("zone example-test ended its signing. It had no key file"),
        };
        zoned.has_left(&server, ("leave", &said), "made");
        let logs = crate::testing::logged(|| {
            server.manager.settle_signing(at(90));
            server.manager.settle_signing(at(95));
        });
        assert!(!logs.contains(line), "{has_file}: {logs}");
        drop(server);
        let server = zoned.start();
        zoned.has_left(&server, ("leave", &said), "a start");
        let names: &[&str] = if has_file { &[RETIRED, NEXT] } else { &[NEXT] };
        assert_eq!(zoned.keys.names(), names);
        assert!(zoned.keys.octets(NEXT) == Some(next));
    }
}

/// A start puts a retired key file back after its look at the record of an ended signing. The next sweep
/// looks at the record again, because another file is in place now.
/// Break: the start keeps the word that the record has nothing left to say.
#[test]
fn a_record_is_looked_at_after_a_start_put_a_key_back() {
    let zoned = Zoned::new();
    let server = zoned.start();
    zoned.leave_with_its_key(&server);
    let mut makes = |base: &KeyBase<'_>| Ok(new_file(APEX, base.revision));
    let asked = ("k", Some(zoned.from));
    let table = replace(META, &signed_for(14));
    zoned.fail_the_looks_after_the_pointer(STEP);
    server
        .save_keys_as_asked("fresh", table, asked, &mut makes)
        .unwrap();
    BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    let fresh = zoned.keys.identity(CURRENT);
    drop(server);
    assert!(zoned.disk.is_open(), "the record stays");
    let file = zoned.keys.take(CURRENT).unwrap();
    zoned.keys.put("keys.retired-2.toml", file);
    let server = zoned.start();
    assert_eq!(zoned.keys.identity(CURRENT), fresh);
    assert!(zoned.disk.is_open(), "the record stays");
    zoned.keys.heal();
    server.manager.settle_signing(at(95));
    assert!(!zoned.disk.is_open(), "another file is in place");
}

/// A zone is served with the key in place, and a record that names no key stays at its id, because no sync
/// lets it go. The zone gets its new signatures all the same.
/// Break: the record counts for the key of the zone that serves.
#[test]
fn a_record_never_bars_the_key_that_serves() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    zoned.cut(Cut::Key);
    server.save("leave", replace(META, PLAIN)).unwrap();
    drop(permitted);
    drop(server);
    zoned.moves_its_debt_to("gone");
    let server = zoned.start();
    let table = replace(META, &signed_for(14));
    server.save("again", table).unwrap();
    drop(server);
    zoned.keys.heal();
    zoned.disk.outside(
        "UPDATE signing_targets SET zone_id = 'example-test', cleanup = 'stays', key_note = 'a test',
                                    key_before = NULL, retired_name = NULL;
         UPDATE signing_decisions SET ended_at = 1, result = 'applied' WHERE command = 'leave'",
    );
    zoned.keys.fail("confirm", STEP, usize::MAX);
    let server = zoned.start();
    assert!(zoned.disk.is_open(), "the record stays");
    let renewed = server.renew(T0 + 12 * DAY);
    let is_moved = matches!(renewed, crate::command::Renewed::Moved { .. });
    assert!(is_moved, "{renewed:?}");
    assert!(zoned.disk.is_open(), "the record stays");
}

/// The signed files and the key file have their place by the id of the zone. So the zone does not sign at
/// another name while the clean-up of its old name is open. After that it signs, and no later sweep and
/// no start takes its files.
/// Break: a new signature asks for its own name alone.
#[test]
fn a_debt_of_the_old_name_bars_the_id_at_another_name() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    zoned.cut(Cut::Key);
    server.save("leave", at_other(false, 1)).unwrap();
    drop(permitted);
    let refused = server.save("early", at_other(true, 2)).unwrap_err();
    assert!(refused.to_string().contains("not away yet"), "{refused}");
    let early = CommandId::new("early").unwrap();
    let row = server.manager.control.get(&early).unwrap();
    let revision = row.and_then(|row| row.revision);
    let has_files = revision.is_some_and(|revision| zoned.disk.has(revision));
    assert!(!has_files, "a refused change left its files");
    assert_eq!(zoned.keys.names(), [CURRENT]);

    zoned.keys.heal();
    server.manager.settle_signing(at(90));
    zoned.has_left(&server, ("leave", &sentence()), "cleared");
    zoned.keys.put(CURRENT, key(OTHER).0);
    server.save("signs", at_other(true, 3)).unwrap();
    for case in ["saved", "swept", "restarted"] {
        assert!(is_signed(&server), "{case}");
        assert_eq!(zoned.disk.files(), (true, false), "{case}");
        server.manager.settle_signing(at(95));
    }
    drop(server);
    let server = zoned.start();
    assert!(is_signed(&server));
    assert_eq!(zoned.disk.files(), (true, false));
}

/// A record that still owes a clean-up at the id of a zone which is signed at another name, as no order of
/// saves makes it. The clean-up waits, before the signed files and before the key file, and the keys of
/// the zone do not change. Once the zone has no signature there, the clean-up ends.
/// Breaks: the clean-up does not ask the running generation. A change of keys does not ask by the id.
#[test]
fn a_clean_up_waits_for_a_signature_at_another_name() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    zoned.cut(Cut::Key);
    server.save("leave", replace(META, PLAIN)).unwrap();
    drop(permitted);
    drop(server);
    zoned.moves_its_debt_to("gone");
    let server = zoned.start();
    server
        .save("again", replace(META, &signed_for(14)))
        .unwrap();
    drop(server);
    zoned.keys.heal();
    zoned
        .disk
        .outside("UPDATE signing_targets SET zone_id = 'example-test' WHERE cleanup = 'left'");
    let key = zoned.keys.identity(CURRENT);
    let mut server = zoned.start();
    for case in ["started", "swept", "again"] {
        assert!(server.serves().is_ok(), "{case}");
        assert_eq!(zoned.disk.files(), (true, false), "{case}");
        assert_eq!(zoned.keys.names(), [CURRENT], "{case}");
        assert_eq!(zoned.keys.identity(CURRENT), key, "{case}");
        assert_eq!(facts(&zoned.disk).targets.len(), 1, "{case}");
        let refused = server.change(&format!("k-{case}")).unwrap_err();
        let says = refused.to_string();
        assert!(says.contains("did not end"), "{case}: {says}");
        match case {
            "started" => server.manager.settle_signing(at(95)),
            _ => {
                drop(server);
                server = zoned.start();
            }
        }
    }
}

/// The directory of the key files does not work after the change is made. The change is at its end for
/// each other writer, and the clean-up alone waits, because it cannot look at the prepared key file. A
/// later try ends it, and that file stays.
/// Breaks: the end of the change waits for the prepared file. The clean-up leaves it out.
#[test]
fn a_fault_of_the_key_files_after_the_end_bars_no_generation() {
    for start in [false, true] {
        let zoned = Zoned::new();
        let mut server = zoned.start();
        zoned.keys.put(NEXT, octets_of(&new_file(APEX, 2)));
        zoned.keys.fail("read_next", STEP, usize::MAX);
        let permitted = Permitted::new();
        server.save("leave", replace(META, PLAIN)).unwrap();
        drop(permitted);
        for case in ["made", "swept"] {
            let row = server.row("leave");
            assert_eq!(row.state, CommandState::Activated, "{case}");
            assert!(held(&server).is_empty(), "{case}");
            assert_eq!(facts(&zoned.disk).targets.len(), 1, "{case}");
            assert_eq!(zoned.keys.loaded(), [CURRENT, NEXT], "{case}");
            let more = format!("{LAB}# {case}\n");
            let other = server.save(case, replace("zones/lab-test/zone.toml", &more));
            other.unwrap_or_else(|error| panic!("{case}: {error}"));
            server.manager.settle_signing(at(90));
        }
        zoned.keys.heal();
        if start {
            drop(server);
            server = zoned.start();
        } else {
            server.manager.settle_signing(at(95));
        }
        zoned.has_left(&server, ("leave", &sentence()), "healed");
        assert_eq!(zoned.keys.names(), [RETIRED, NEXT], "{start}");
    }
}

/// The write that ends the clean-up reports an error after its commit, and the proof after it fails. The
/// ledger keeps the first sentence and the store the record, until a proof works.
/// Break: the last sentence goes out on a read alone.
#[test]
fn the_last_sentence_waits_for_the_proof_of_the_clean_up() {
    let zoned = Zoned::new();
    let server = zoned.start();
    let permitted = Permitted::new();
    stop_proofs(&zoned.disk, Some("leave"));
    let manager = Arc::clone(&server.manager);
    zoned.keys.before("retired", move || {
        super::super::super::on_store_of(
            &manager,
            state::SerialWitness::fail_next_write_after_commit,
        );
    });
    server.save("leave", replace(META, PLAIN)).unwrap();
    drop(permitted);
    for case in ["made", "swept"] {
        let last = server.row("leave").problem.unwrap();
        assert!(last.ends_with("is not retired yet"), "{case}: {last}");
        assert!(zoned.disk.is_open(), "{case}");
        assert!(facts(&zoned.disk).targets.is_empty(), "{case}");
        assert!(server.manager.zones().signing().is_open(), "{case}");
        server.manager.settle_signing(at(90));
    }
    let_proofs(&zoned.disk);
    server.manager.settle_signing(at(95));
    zoned.has_left(&server, ("leave", &sentence()), "proven");
}

/// A person took the key file of an ended signing away, or put another one in its place. The record goes
/// only once a sync says that a power cut keeps that.
/// Break: a look at the names alone lets the record go.
#[test]
fn a_record_stays_until_the_change_of_its_key_file_is_synced() {
    for is_other in [false, true] {
        let zoned = Zoned::new();
        let server = zoned.start();
        zoned.leave_with_its_key(&server);
        drop(server);
        zoned.keys.take(CURRENT);
        if is_other {
            zoned.keys.put(CURRENT, key(APEX).0);
        }
        zoned.keys.fail("confirm", STEP, usize::MAX);
        for start in ["first", "second"] {
            let server = zoned.start();
            zoned.is_kept(&server, start);
            server.manager.settle_signing(at(90));
            zoned.is_kept(&server, start);
        }
        zoned.keys.heal();
        let server = zoned.start();
        assert!(!zoned.disk.is_open(), "{is_other}");
        assert_eq!(server.row("leave").problem, Some(stays()), "{is_other}");
    }
}

/// The last sentence of many zones is longer than the row takes. The row is written once, no sweep and no
/// start writes it again or holds a writer for it, and the zone that failed still reads as failed.
/// Breaks: the compare takes the whole sentence. The zones stand in the order of the store.
#[test]
fn a_sentence_that_the_ledger_cuts_is_told_once() {
    let zoned = Zoned::new();
    let server = zoned.start();
    zoned.leave_with_its_key(&server);
    drop(server);
    let columns = "command, name, base_serial, base_digest, base_version, row, serial, digest,
                   digest_version, max_expire, ends_hold, hold_restore, source, key_after, journal,
                   first_sequence, frames, frame_checksum, evidence, evidence_at, audit, end_sequence,
                   end_checksum";
    let copy = |apex: &str, values: &str| {
        let apex: String = wire(apex)
            .iter()
            .map(|octet| format!("{octet:02x}"))
            .collect();
        zoned.disk.outside(&format!(
            "INSERT INTO signing_targets ({columns}, apex, zone_id, key_before, state, fact, cleanup,
                                          key_note, problem)
             SELECT {columns}, X'{apex}', {values} FROM signing_targets
              WHERE zone_id = 'example-test'"
        ));
    };
    // The names are in the order of the store, so the failed one comes last there.
    for n in 0..5 {
        let note = "é".repeat(500);
        let values = format!("'many-{n}', NULL, 'done', 'end', 'stays', '{note}', NULL");
        copy(&format!("a{n}.test"), &values);
    }
    copy(
        "zz.test",
        "'failed-zone', NULL, 'failed', 'keep', 'none', NULL, 'it has no file'",
    );
    let leave = CommandId::new("leave").unwrap();
    let whole = {
        let store = state::testing::witness(&state_root(&zoned.disk.dir)).unwrap();
        sentence_of(&store.decision(&leave).unwrap().unwrap()).unwrap()
    };
    assert!(whole.len() <= state::MAX_TEXT && whole.len() > state::MAX_TEXT - 2);
    let server = zoned.start();
    let row = server.row("leave");
    assert_eq!(row.problem.as_ref(), Some(&whole));
    let failed = ZoneId::new("failed-zone").unwrap();
    assert!(!is_done_for(row.problem.as_deref(), &failed));
    assert!(is_done_for(row.problem.as_deref(), &id()));
    zoned.is_kept(&server, "told");
    drop(server);

    // A row that is written again gets a new time of its end.
    zoned
        .disk
        .outside("UPDATE commands SET finished_at = 5 WHERE id = 'leave'");
    for start in ["first", "second"] {
        let server = zoned.start();
        zoned.is_kept(&server, start);
        server.manager.settle_signing(at(90));
        server.manager.settle_signing(at(95));
        let row = server.row("leave");
        assert_eq!(row.problem.as_ref(), Some(&whole), "{start}");
        assert_eq!(row.finished_at, Some(UnixSeconds::new(5)), "{start}");
        server.update(start, 7).unwrap();
    }
}

/// The words of the zones that failed fill the row alone, so the words of the last one are cut off.
/// Nothing says then that this one, or any other one, has what the change gave it.
/// Break: the length of the text is not asked.
#[test]
fn a_text_that_can_lack_a_failure_says_no_for_each_zone() {
    let failed = |n: usize| format!("zone many-{n}: {}", "x".repeat(1_000));
    let last = "zone example-test: it has no file";
    let mut whole: Vec<String> = (0..5).map(failed).collect();
    whole.push(String::from(last));
    let whole = whole.join("; ");
    for cut in 0..4 {
        let text = &whole[..state::MAX_TEXT - cut];
        assert!(!text.contains("example-test"));
        assert!(!is_done_for(Some(text), &id()), "{cut}");
    }
    let short = failed(0);
    assert!(is_done_for(Some(&short), &id()));
    assert!(!is_done_for(Some(last), &id()));
    let ended = format!(
        "{short}; zone other ended its signing. {}",
        "x".repeat(4_096)
    );
    assert!(is_done_for(Some(&ended[..state::MAX_TEXT]), &id()));
}

/// A start with a fault cannot end the change, so its set gives the name no answer. The pass that ends
/// the change publishes a set that withholds nothing: the name is gone from this server, or the wider
/// zone answers for it.
/// Break: only a zone of the set says that the clients are behind.
#[test]
fn a_name_that_left_is_not_withheld_after_the_repair() {
    for (way, payload, after) in ways() {
        for is_below in [false, true] {
            if after != After::Nothing {
                continue;
            }
            let case = format!("{way}, {is_below}");
            let zoned = Zoned::new();
            let mut server = zoned.start();
            if is_below {
                let wide = "name = \"test\"\nkind = \"primary\"\n";
                let files = vec![
                    create("zones/wide/zone.toml", wide),
                    create("zones/wide/records.zone", &records_at("test", 1, 9)),
                ];
                server.save("wide", Payload::Batch(files)).unwrap();
            }
            let permitted = Permitted::new();
            // The pointer moved, and no row did.
            zoned.cut(Cut::Pointer);
            server.save("leave", payload.clone()).unwrap_err();
            drop(permitted);
            drop(server);
            zoned.repair(Cut::Pointer);
            stop_proofs(&zoned.disk, None);
            server = zoned.start();
            let withheld = |server: &Server| {
                let zones = server.live.snapshot().zones.clone();
                zones.withholds(&name(APEX))
            };
            assert!(withheld(&server), "{case}");
            let_proofs(&zoned.disk);
            super::super::super::starts::pass(&server, 90);
            assert!(!withheld(&server), "{case}");
            zoned.has_left(&server, ("leave", &sentence()), &case);
            let zones = server.live.snapshot().zones.clone();
            let over = zones.covering_query(&name(APEX));
            // The server has a zone of its own at that name.
            let is_wide =
                over.is_some_and(|zone| zone.id().as_str() == "wide" && zone.stopped().is_none());
            assert_eq!(is_wide, is_below, "{case}");
        }
    }
}

/// A freeze right after the end of a signing is one of an unsigned zone, also while the old files of the
/// zone are there. Where the disk does not say whether it has the freeze, the zone waits as an unsigned one
/// does, with no entry of the signing, so the old files go all the same. A start then finds the freeze.
/// Break: the freeze is written as one of a signed zone.
#[test]
fn a_freeze_after_an_ended_signing_is_one_of_an_unsigned_zone() {
    use super::super::super::thaws::try_freeze;
    use zone_store::journal::{FAIL_NEXT_SYNC, KEEP_NEXT_TAIL};
    for fails in [false, true] {
        let zoned = Zoned::new();
        let server = zoned.start();
        let permitted = Permitted::new();
        zoned.cut(Cut::Key);
        server.save("leave", replace(META, PLAIN)).unwrap();
        drop(permitted);
        let served = plain_serial(&server).unwrap();
        FAIL_NEXT_SYNC.set(fails);
        KEEP_NEXT_TAIL.set(fails);
        let made = try_freeze(&server, "freeze");
        KEEP_NEXT_TAIL.set(false);
        assert_eq!(made.is_err(), fails, "{made:?}");
        assert!(zoned.disk.is_open(), "{fails}: the key file is still there");
        let manager = &server.manager;
        let has_entry = manager.locked_for_tests(|locked| locked.unsettled().of(&id()).is_some());
        assert!(!has_entry, "{fails}");
        let head = manager.head(&id());
        let waits = matches!(
            head,
            Some(crate::command::journal::updates::Head::Unsettled { .. })
        );
        assert_eq!(waits, fails, "{head:?}");

        zoned.keys.heal();
        manager.settle_signing(at(95));
        assert!(!zoned.disk.is_open(), "{fails}: the old files went");
        assert_eq!(server.row("leave").problem, Some(sentence()), "{fails}");
        assert_eq!(plain_serial(&server), Ok(served), "{fails}");
        drop(server);
        let server = zoned.start();
        assert_eq!(server.state("freeze"), CommandState::Activated, "{fails}");
        assert!(server.manager.files_held(&id()).waits(), "{fails}");
        assert_eq!(plain_serial(&server), Ok(served), "{fails}");
    }
}
