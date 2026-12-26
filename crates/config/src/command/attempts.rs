//! The tests of the attempts of a command whose id is derived: a refused change that its
//! submitter asks to judge again is a new attempt, `<id>#<revision>`, and a change that landed, or
//! that has not settled, keeps its first answer.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use tadoru_core::CommandState;

use super::tests::{command, id, manager, replace};
use super::{Applied, CheckedChange, CommandError, ConfigManager, Payload};

/// A manager whose preflight and dry-run check both refuse while `refusing` holds, with revision 1
/// adopted. The preflight refuses as a port in use does, and the check, which binds nothing, as a
/// certificate file that is not there yet does.
fn refusing_manager() -> (tempfile::TempDir, ConfigManager, Arc<AtomicBool>) {
    let (dir, manager) = manager();
    let refusing = Arc::new(AtomicBool::new(false));
    let saves = Arc::clone(&refusing);
    let checks = Arc::clone(&refusing);
    let refused = |on: &AtomicBool, refusal: crate::MachineRefusal| match on.load(Ordering::SeqCst)
    {
        true => Err(refusal),
        false => Ok(()),
    };
    let manager = manager
        .with_preflight(Box::new(move |_snapshot: &settings::Snapshot| {
            refused(
                &saves,
                crate::MachineRefusal::Bind(crate::command::SettingRefusal::new(
                    "listen",
                    "the port is in use",
                )),
            )
        }))
        .with_check(Box::new(move |_snapshot: &settings::Snapshot| {
            refused(
                &checks,
                crate::MachineRefusal::Certificate(crate::command::SettingRefusal::new(
                    "tls_certificate_file",
                    "the certificate file is not there yet",
                )),
            )
        }));
    assert_eq!(
        manager.adopt(UnixSeconds::new(100)).unwrap(),
        Some(Revision::new(1))
    );
    (dir, manager, refusing)
}

/// Each row of the history as (revision, state, name), newest first.
fn history(manager: &ConfigManager) -> Vec<(u64, CommandState, String)> {
    manager
        .revisions(None, 20)
        .unwrap()
        .into_iter()
        .map(|row| {
            (
                row.revision.unwrap_or_default().value(),
                row.state,
                row.id.as_str().to_string(),
            )
        })
        .collect()
}

/// A change sent with no key that the machine refused is judged again when it is sent again, as a
/// new attempt that takes its revision in its name, and it lands once the machine takes it. Every
/// other submitter still gets the refusal. Before a refused change was judged again, the resend
/// answered "already refused" with the old reason for as long as the revision ran.
#[test]
fn a_refused_change_is_judged_again_on_request() {
    let (_dir, manager, refusing) = refusing_manager();
    let change = || command("api:aa01", replace("server.toml", "max_retries = 7\n"));

    refusing.store(true, Ordering::SeqCst);
    let first = manager
        .submit_without_key(change(), None, UnixSeconds::new(200))
        .unwrap_err();
    // The refusal of another change leaves this one alone: each is judged by its own attempts.
    let other = command("api:aa09", replace("server.toml", "max_retries = 8\n"));
    assert_eq!(
        manager
            .submit_without_key(other, None, UnixSeconds::new(205))
            .ok(),
        None
    );
    assert!(first.to_string().contains("port is in use"), "{first}");
    assert!(
        matches!(
            manager.submit(change(), UnixSeconds::new(210)),
            Err(CommandError::AlreadyFailed { .. })
        ),
        "a submitter that asks for no new attempt gets the refusal"
    );
    let second = manager
        .submit_without_key(change(), None, UnixSeconds::new(220))
        .unwrap_err();
    assert!(
        !matches!(second, CommandError::AlreadyFailed { .. }),
        "{second}"
    );

    refusing.store(false, Ordering::SeqCst);
    let landed = manager
        .submit_without_key(change(), None, UnixSeconds::new(230))
        .unwrap();
    assert_eq!(
        landed,
        Applied {
            id: id("api:aa01#5"),
            revision: Revision::new(5),
            moved_serials: Vec::new(),
        }
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(5))
    );
    let rows = history(&manager);
    assert_eq!(
        rows[..3],
        [
            (5, CommandState::Activated, "api:aa01#5".to_string()),
            (4, CommandState::Failed, "api:aa01#4".to_string()),
            (3, CommandState::Failed, "api:aa09".to_string()),
        ]
    );
    assert_eq!(rows[3].2, "api:aa01", "{rows:?}");
}

/// A change sent with no key that landed answers its first answer, whatever ran or was refused
/// since, and a rollback too, which no test of the running files can catch. Review found that a
/// name that moved with the refusals of other changes applied a lost rollback twice.
#[test]
fn a_landed_change_replays_whatever_ran_since() {
    for payload in [
        replace("server.toml", "max_retries = 5\n"),
        Payload::Rollback {
            to: Revision::new(1),
        },
    ] {
        let (_dir, manager, refusing) = refusing_manager();
        manager
            .submit(
                command("c2", replace("server.toml", "# two\n")),
                UnixSeconds::new(150),
            )
            .unwrap();
        let first = manager
            .submit_without_key(
                command("api:bb02", payload.clone()),
                None,
                UnixSeconds::new(200),
            )
            .unwrap();
        assert_eq!(first.revision, 3);

        // Another change is refused, and another lands.
        refusing.store(true, Ordering::SeqCst);
        manager
            .submit_without_key(
                command("api:cc03", replace("node.toml", "")),
                None,
                UnixSeconds::new(210),
            )
            .unwrap_err();
        refusing.store(false, Ordering::SeqCst);
        manager
            .submit(
                command("c5", replace("server.toml", "# five\n")),
                UnixSeconds::new(220),
            )
            .unwrap();
        let before = history(&manager);

        let again = manager.submit_without_key(
            command("api:bb02", payload.clone()),
            None,
            UnixSeconds::new(230),
        );
        assert!(
            matches!(&again, Err(CommandError::AlreadyApplied(applied)) if *applied == first),
            "{payload:?}: {again:?}"
        );
        assert_eq!(history(&manager), before, "{payload:?}: a second attempt");
        // A dry run checks a change of the files alone, so a rollback has none.
        if matches!(payload, Payload::Rollback { .. }) {
            continue;
        }
        let checked =
            manager.check_without_key(&command("api:bb02", payload.clone()), UnixSeconds::new(240));
        assert!(
            matches!(
                checked.outcome,
                Err(CommandError::AlreadyApplied(_)) | Ok(CheckedChange::Unchanged { .. })
            ),
            "{payload:?}: {:?}",
            checked.outcome
        );
    }
}

/// A repeat of a change whose attempt has not settled joins it, and records nothing, whatever the
/// caller asks.
#[test]
fn a_repeat_in_flight_joins() {
    let (_dir, manager, _refusing) = refusing_manager();
    let change = || command("api:dd04", replace("server.toml", "max_retries = 3\n"));
    super::CRASH_BEFORE.with(|crash| crash.set(Some(super::CrashBefore::Judge)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit_without_key(change(), None, UnixSeconds::new(200))
    }));
    super::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the crash came");
    let before = history(&manager);

    let again = manager.submit_without_key(change(), None, UnixSeconds::new(210));
    assert!(
        matches!(
            again,
            Err(CommandError::Unfinished {
                state: CommandState::Received,
                ..
            })
        ),
        "{again:?}"
    );
    assert_eq!(
        history(&manager),
        before,
        "a second attempt beside one in flight"
    );
}

/// The dry run of a change sent with no key reads the newest attempt as its save does: after a
/// refusal it runs every check again, and after a landing it answers that.
#[test]
fn the_dry_run_reads_the_newest_attempt() {
    let (_dir, manager, refusing) = refusing_manager();
    let change = || command("api:ee05", replace("server.toml", "max_retries = 4\n"));
    refusing.store(true, Ordering::SeqCst);
    manager
        .submit_without_key(change(), None, UnixSeconds::new(200))
        .unwrap_err();

    assert!(matches!(
        manager
            .check(&change(), true, UnixSeconds::new(210))
            .outcome,
        Err(CommandError::AlreadyFailed { .. })
    ));
    let checked = manager
        .check_without_key(&change(), UnixSeconds::new(220))
        .outcome
        .unwrap_err();
    assert!(
        checked
            .to_string()
            .contains("the certificate file is not there yet")
            && !checked.to_string().contains("already"),
        "{checked}"
    );
    refusing.store(false, Ordering::SeqCst);
    assert!(matches!(
        manager
            .check_without_key(&change(), UnixSeconds::new(230))
            .outcome,
        Ok(CheckedChange::Passed { .. })
    ));
    assert_eq!(history(&manager).len(), 2, "a dry run recorded a row");

    let landed = manager
        .submit_without_key(change(), None, UnixSeconds::new(240))
        .unwrap();
    assert!(matches!(
        manager.check_without_key(&change(), UnixSeconds::new(250)).outcome,
        Ok(CheckedChange::Unchanged { revision, .. }) if revision == landed.revision
    ));
}
