//! A sync of a secondary catalog zone while a change of signed zones is not at its end: the stored
//! answer of a try comes before the gate, the gate comes before the plan, and nothing is written.

use std::sync::atomic::Ordering;

use super::fixture::{Server, catalog_copy, catalog_id};
use super::tests::{adds, applied, id_of, rows};
use crate::command::CommandError;
use crate::command::applying::owner::tests::{STATES, disk, hold, waits};

/// A try that the preflight refused has its row. In each state of the change that try gets its
/// stored answer, and a new try waits: no row, no revision and no file changes, the staged
/// directories included. After the end the new try applies. Breaks: the gate before the stored
/// answer; the gate after the plan; the gate before the question for the right.
#[test]
fn a_sync_waits_and_a_known_try_keeps_its_answer() {
    let server = Server::new("");
    server
        .load(
            &catalog_id(),
            catalog_copy(1, &[("m1", "one.partner.example", &[])]),
        )
        .unwrap();
    server.refuse.store(true, Ordering::SeqCst);
    server.sync_try(None, 1).unwrap_err();
    server.refuse.store(false, Ordering::SeqCst);
    let (count, revision) = (rows(&server), server.revision());
    for (state, _) in STATES {
        hold(server.manager(), Some(state));
        let files = disk(server.dir.path());
        let known = server.sync_try(None, 1);
        assert!(
            matches!(known, Err(CommandError::AlreadyFailed { .. })),
            "{state:?}: {known:?}"
        );
        let new = server.sync_try(None, 2);
        assert!(new.as_ref().is_err_and(waits), "{state:?}: {new:?}");
        // A release by an account with no right hears that alone, and nothing of the change.
        let none = crate::Authority::Account {
            rights: tadoru_core::rights::Rights::default(),
            word: tadoru_core::rights::Word::Role,
            read: std::time::Instant::now(),
        };
        let digest = zone::catalog::PlanDigest::of(&catalog_id(), [], [], []);
        let release = crate::SyncTry {
            catalog: catalog_id(),
            release: Some(crate::SyncRelease {
                digest,
                authority: none,
                acting: tadoru_core::Acting::server(),
            }),
            attempt: 1,
        };
        let now = tadoru_core::UnixSeconds::new(server.now());
        let zones = server.manager().zones();
        let hidden = zones.submit_catalog_sync(release, 0, now);
        assert!(
            matches!(hidden, Err(CommandError::NotAllowed { .. })),
            "{state:?}: {hidden:?}"
        );
        assert_eq!((rows(&server), server.revision()), (count, revision));
        assert!(
            disk(server.dir.path()) == files,
            "{state:?}: a file changed"
        );
    }
    hold(server.manager(), None);
    let (_, planned) = applied(server.sync_try(None, 2));
    assert_eq!(adds(&planned), [id_of(("m1", "one.partner.example", &[]))]);
}

/// The pointer of the generations is ahead of the served revision, as the publish of a change of
/// signed zones leaves it. The try that moved it gets its stored answer in each state, and a new try
/// waits for the change. The plan of now would answer both of them that the zones are not ready.
/// Breaks: the gate after the plan; the id planned on the pointer.
#[test]
fn a_pointer_ahead_of_the_served_revision_hides_no_answer() {
    let server = Server::new("");
    server
        .load(
            &catalog_id(),
            catalog_copy(1, &[("m1", "one.partner.example", &[])]),
        )
        .unwrap();
    let before = server.revision();
    server.panic_commit.store(true, Ordering::SeqCst);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| server.sync_try(None, 1)))
        .unwrap_err();
    server.panic_commit.store(false, Ordering::SeqCst);
    assert_eq!(server.revision(), before + 1);
    assert_eq!(server.live.snapshot().revision.value(), before);
    let unread = server.sync_try(None, 2);
    assert!(
        matches!(unread, Err(CommandError::ZoneState(_))),
        "{unread:?}"
    );
    for (state, _) in STATES {
        hold(server.manager(), Some(state));
        let files = disk(server.dir.path());
        let known = server.sync_try(None, 1);
        assert!(
            matches!(
                known,
                Err(CommandError::Unfinished {
                    state: tadoru_core::CommandState::Staged,
                    ..
                })
            ),
            "{state:?}: {known:?}"
        );
        let new = server.sync_try(None, 2);
        assert!(new.as_ref().is_err_and(waits), "{state:?}: {new:?}");
        assert!(
            disk(server.dir.path()) == files,
            "{state:?}: a file changed"
        );
    }
}
