//! What a restore leaves of the sessions that its archive carried: it ends them, and the
//! pages that their end frees hold zeros.

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{restore, restore_reporting};

/// A restore of an archive that carried 300 sessions ends them, and the restored `auth.sqlite`
/// holds no forgery token of them, in its file or its write-ahead log, although their end freed
/// whole pages. The control: the archive carried them. Break: `FAST` for `auth.sqlite`, and the
/// freed pages keep them.
#[test]
fn a_restore_leaves_no_session_of_its_archive_in_the_file() {
    let (dir, roots) = adopted();
    let csrf = |n: usize| format!("csrf-of-the-archive-{n:03}-0123456789abcdef0123456789");
    {
        let store = state::AuthStore::open(&roots.state.path).unwrap();
        let held = "$argon2id$v=19$m=19456,t=2,p=1$held";
        let bob = store
            .create_account(
                "bob",
                tadoru_core::Role::Operator,
                None,
                Some(held),
                &state::Actor::nobody("test"),
                UnixSeconds::new(100),
            )
            .unwrap();
        for n in 0..300 {
            let session = state::Session {
                id: format!("session-{n:03}"),
                verifier: format!("verifier-{n:03}"),
                account: bob.id.clone(),
                csrf: csrf(n),
                created_at: UnixSeconds::new(100),
                expires_at: UnixSeconds::new(i64::MAX),
            };
            assert!(store.start_session(&session, held).unwrap());
        }
    }
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let carried = std::fs::read(
        staged
            .directory
            .path()
            .join("state")
            .join(state::auth::FILE),
    )
    .unwrap();
    let holds = |octets: &[u8], n: usize| {
        let marker = csrf(n);
        octets
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
    };
    assert!((0..300).all(|n| holds(&carried, n)));

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let path = roots.state.path.join(state::auth::FILE);
    let file = std::fs::read(&path).unwrap();
    let log = std::fs::read(roots.state.path.join("auth.sqlite-wal")).unwrap_or_default();
    for n in 0..300 {
        assert!(!holds(&file, n) && !holds(&log, n), "{n}");
    }
    assert_eq!(
        state::AuthStore::open(&roots.state.path)
            .unwrap()
            .session("session-000")
            .unwrap(),
        None
    );
}

/// A restore whose cut of the log after the end of the sessions a reader holds says so in its
/// report, with the reason, and the next cut of the server ends it. The sessions still
/// end. Break: a restore that says nothing of its cut.
#[test]
fn a_restore_whose_cut_a_reader_holds_says_so() {
    let (dir, roots) = adopted();
    {
        let store = state::AuthStore::open(&roots.state.path).unwrap();
        let held = "$argon2id$v=19$m=19456,t=2,p=1$held";
        let bob = store
            .create_account(
                "bob",
                tadoru_core::Role::Operator,
                None,
                Some(held),
                &state::Actor::nobody("test"),
                UnixSeconds::new(100),
            )
            .unwrap();
        let session = state::Session {
            id: String::from("carried"),
            verifier: String::from("verifier"),
            account: bob.id.clone(),
            csrf: String::from("csrf"),
            created_at: UnixSeconds::new(100),
            expires_at: UnixSeconds::new(i64::MAX),
        };
        assert!(store.start_session(&session, held).unwrap());
    }
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

    let readers = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let run: Box<dyn FnMut()> = {
        let (path, readers) = (
            roots.state.path.join(state::auth::FILE),
            std::rc::Rc::clone(&readers),
        );
        Box::new(move || {
            let reader = rusqlite::Connection::open(&path).unwrap();
            reader.execute_batch("BEGIN").unwrap();
            let _: i64 = reader
                .query_row("SELECT count(*) FROM sessions", [], |row| row.get(0))
                .unwrap();
            readers.borrow_mut().push(reader);
        })
    };
    super::super::restore::RESTORE_RUNS_AT
        .with(|at| *at.borrow_mut() = Some(("after the merge", run)));
    let mut report = Vec::new();
    let restored = restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report);
    super::super::restore::RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = None);
    restored.unwrap();
    let report = String::from_utf8(report).unwrap();
    assert!(
        report.contains("auth.sqlite was not cut after this change (another connection reads")
            && report.contains("retries every minute"),
        "{report}"
    );
    assert_eq!(readers.borrow().len(), 1);
    readers.borrow_mut().clear();
    let server = state::AuthStore::open(&roots.state.path).unwrap();
    assert_eq!(server.session("carried").unwrap(), None);
    assert_eq!(server.cut_log(), state::LogCut::Cut);
}
