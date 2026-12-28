//! The days of the running configuration, what a kept revision keeps, and the acts of the sessions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use state::AuditClock;
use tadoru_core::{Acting, Role, UnixSeconds};

use super::CleanFailure;
use crate::command::ConfigManager;
use crate::command::journal::updates::tests::serving;

const DAY: i64 = 86_400;
/// Long after each time that a fixture uses.
const LATE: i64 = 4_000 * DAY;

/// `watched` waited its day, up to [`LATE`].
fn steady(manager: &ConfigManager, watched: &mut AuditClock) -> Instant {
    let start = Instant::now();
    let early = manager
        .acts()
        .clean(watched, &|| UnixSeconds::new(LATE - DAY), &|| start);
    assert!(!early.unwrap().unwrap().steady);
    start + Duration::from_secs(DAY.unsigned_abs())
}

/// With no configuration in force there is no number of days, so nothing goes. Break: take the default.
#[test]
fn a_manager_with_no_configuration_takes_nothing() {
    let (_dir, manager) = crate::command::tests::manager();
    let done = manager.acts().clean(
        &mut AuditClock::default(),
        &|| UnixSeconds::new(LATE),
        &Instant::now,
    );
    assert!(matches!(done, Err(CleanFailure::NoConfiguration)));
}

/// The running revision is on the disk, so its row keeps who made it at any age. Once its directory is
/// gone, the row loses it. Break: pass no kept revision, or read them before the lock.
#[test]
fn a_kept_revision_keeps_who_made_it() {
    let (_dir, manager, _live) = serving();
    let kept = manager.kept().unwrap();
    assert!(!kept.is_empty());
    let mut watched = AuditClock::default();
    let at = steady(&manager, &mut watched);
    let mut clean = || {
        manager
            .acts()
            .clean(&mut watched, &|| UnixSeconds::new(LATE), &|| at)
            .unwrap()
            .unwrap()
    };
    let first = clean();
    assert!(first.steady);
    assert_eq!(first.cleared, 0);
    assert_eq!(manager.acts().history(None, 10).unwrap().len(), kept.len());

    for revision in &kept {
        std::fs::remove_dir_all(manager.generations.directory(*revision)).unwrap();
    }
    assert_eq!(clean().cleared, kept.len());
    assert!(manager.acts().history(None, 10).unwrap().is_empty());
    assert_eq!(manager.revisions(None, 10).unwrap().len(), kept.len());
}

/// The old acts of the sessions go with a row that says so, and a look that finds none writes no row.
/// A jump of the clock takes
/// none. Break: begin the row before the look, or trust the clock of the batch before.
#[test]
fn the_old_acts_of_the_sessions_go_with_a_row() {
    let (dir, manager, _live) = serving();
    let accounts = tempfile::tempdir_in(dir.path()).unwrap();
    let auth = state::testing::auth_store(accounts.path()).unwrap();
    let old = UnixSeconds::new(LATE - 365 * DAY - 1);
    let account = auth
        .create_account(
            "alice",
            Role::Admin,
            None,
            Some("held"),
            state::Vouch::Host,
            &Acting::server(),
            old,
        )
        .unwrap()
        .unwrap();
    for (id, at) in [("s-1", old), ("s-2", UnixSeconds::new(LATE - 365 * DAY))] {
        let session = state::Session {
            id: id.to_string(),
            verifier: "a hash".to_string(),
            account: account.id.clone(),
            csrf: "a token".to_string(),
            created_at: at,
            expires_at: UnixSeconds::new(LATE + DAY),
        };
        assert!(
            auth.start_session(
                &session,
                &auth.account(&session.account).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done()
        );
    }
    assert_eq!(auth.session_acts(10).unwrap().len(), 2);
    let now = || UnixSeconds::new(LATE);
    let clean = |watched: &mut AuditClock, now: &dyn Fn() -> UnixSeconds, at: Instant| {
        manager
            .acts()
            .clean_sessions(&auth, watched, now, &|| at)
            .unwrap()
    };
    let mut watched = AuditClock::default();
    // No batch of the ledger looked at the clock yet.
    assert!(!clean(&mut watched, &now, Instant::now()));
    let at = steady(&manager, &mut watched);
    // The clock jumps after the last batch of the ledger, and each entry looks old.
    assert!(!clean(
        &mut watched,
        &|| UnixSeconds::new(LATE + 400 * DAY),
        at
    ));
    assert_eq!(auth.session_acts(10).unwrap().len(), 2);
    // A restart right after does not forget the jump.
    watched = AuditClock::default();
    let late = manager
        .acts()
        .clean(&mut watched, &|| UnixSeconds::new(LATE + 400 * DAY), &|| at);
    assert!(!late.unwrap().unwrap().steady);
    let at = steady(&manager, &mut watched);
    assert!(clean(&mut watched, &now, at));
    let left = auth.session_acts(10).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].detail.as_deref(), Some("s-2"));
    assert!(!clean(&mut watched, &now, at));
    let said = manager.acts().recent(10).unwrap();
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].action, "audit-pruned");
    assert!(matches!(said[0].outcome, state::ActOutcome::Done { .. }));
}
