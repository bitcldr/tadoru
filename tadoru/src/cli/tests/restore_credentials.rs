//! What a restore leaves of the sessions that its archive carried: it ends them, and the
//! pages that their end frees hold zeros.

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::restore;

/// A restore of an archive that carried 300 sessions ends them, and the state file with the
/// restored part `auth` holds no forgery token of them, in its file or its write-ahead log,
/// although their end freed whole pages. The control: the archive carried them. Break: turn
/// `secure_delete` off on the connection of the salvage that makes the new state file, and the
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
                state::Vouch::Host,
                &tadoru_core::Acting::cli("test", "test"),
                UnixSeconds::new(100),
            )
            .unwrap()
            .unwrap();
        // Five accounts, because one account keeps at most 64 sessions.
        let crowd: Vec<String> = std::iter::once(bob.id.clone())
            .chain((1..5).map(|n| {
                store
                    .create_account(
                        &format!("bob-{n}"),
                        tadoru_core::Role::Operator,
                        None,
                        Some(held),
                        state::Vouch::Host,
                        &tadoru_core::Acting::cli("test", "test"),
                        UnixSeconds::new(100),
                    )
                    .unwrap()
                    .unwrap()
                    .id
            }))
            .collect();
        for n in 0..300 {
            let session = state::Session {
                id: format!("session-{n:03}"),
                verifier: format!("verifier-{n:03}"),
                account: crowd[n % crowd.len()].clone(),
                csrf: csrf(n),
                created_at: UnixSeconds::new(100),
                expires_at: UnixSeconds::new(i64::MAX),
            };
            assert!(
                store
                    .start_session(
                        &session,
                        &store.account(&session.account).unwrap().unwrap().mark,
                        None
                    )
                    .unwrap()
                    .is_done()
            );
        }
    }
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let carried = std::fs::read(staged.accounts().expect("the accounts of the archive")).unwrap();
    let holds = |octets: &[u8], n: usize| {
        let marker = csrf(n);
        octets
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
    };
    assert!((0..300).all(|n| holds(&carried, n)));

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let path = roots.state.path.join(state::publish::FILE);
    let file = std::fs::read(&path).unwrap();
    let log = std::fs::read(roots.state.path.join("state.sqlite-wal")).unwrap_or_default();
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
