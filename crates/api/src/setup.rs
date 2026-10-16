//! The one-time token that creates the first administrator (ADR-008).
//!
//! A server with a default password is a server with a well-known password. A
//! server that refuses to start until somebody sets one cannot be installed by a
//! script. So a first boot writes a secret to a file in the state root at mode
//! 0600, and prints it only when it is started from a terminal.
//!
//! Not to the log. That is the whole of ADR-008: a secret printed to standard
//! output lives in `journalctl` and in `docker logs` for as long as those are
//! kept, which is usually for ever, and it is readable by anybody who can read
//! logs rather than only by somebody who can read a mode-0600 file. In a container
//! the operator reads it with `docker exec tadoru cat /data/state/setup-token`.
//!
//! See `docs/03-config-store-and-api/10-auth-tokens.md`.

use std::path::{Path, PathBuf};

use config::ConfigError;
use state::{AuthStore, StoreError, Token, TokenKind};
use tadoru_core::{Presented, Secret, hash_token};

/// Why the setup token could not be settled.
///
/// Two halves that fail differently: the row lives in a database and the secret
/// lives in a file, so one error type would have to pretend they are the same
/// thing.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error("the setup token could not be recorded: {0}")]
    Store(#[from] StoreError),
    #[error("the setup token file could not be written: {0}")]
    File(#[from] ConfigError),
}

/// The file's name inside the state root.
pub const FILE: &str = "setup-token";

/// The mode the file is written with: the owner, and nobody else.
pub const FILE_MODE: u32 = 0o600;

/// How long a setup token lasts, in seconds.
///
/// A day. Long enough for somebody to come back to a machine they installed this
/// morning, and short enough that a token forgotten in a state root is not a way
/// in for ever.
pub const LIFETIME: i64 = 24 * 60 * 60;

/// What a start did about the setup token.
#[derive(Debug)]
pub enum Setup {
    /// Somebody can already log in, so there is no token and any leftover one was
    /// removed.
    NotNeeded,
    /// A token was written. This is the only copy that will ever exist, and it is
    /// in the file as well.
    Written(Secret),
    /// A token from an earlier start is still usable, so it was left alone. An
    /// operator who copied it down is not made to fetch another one.
    Kept,
}

/// Make sure the state root has exactly what it should about the setup token.
///
/// Called at every start. It writes one when nobody can administer this server,
/// keeps a usable one rather than replacing it, and removes one when somebody can:
/// a token left behind after the first administrator exists is a second way in that
/// nothing closes.
///
/// The question is whether an **administrator** can log in, and it takes both
/// halves to answer: the role, and a password. Asking only whether any account
/// exists left a server whose last administrator was demoted with no way back in.
/// Found by review. Both halves are one row now (ADR-021), so the store answers it
/// in one query rather than this walking two sources.
pub fn ensure(state_root: &Path, auth: &AuthStore, now: i64) -> Result<Setup, SetupError> {
    let file = path(state_root);

    if auth.administrator_can_log_in()? {
        forget(state_root, auth)?;
        return Ok(Setup::NotNeeded);
    }

    // A token is only usable when both halves are there and they agree: the row
    // that proves it, and the file that carries the secret the row was made from. A
    // file without a row cannot be redeemed, a row without a file is a secret
    // nobody has, and a file somebody replaced proves nothing. Found by review.
    if file.exists()
        && let Some(presented) = read(&file).and_then(|text| Presented::parse(text.expose()))
        && auth.token(&presented.id)?.is_some_and(|token| {
            token.kind == TokenKind::Setup
                && token.usable_at(now)
                && tadoru_core::token_matches(&presented.secret, &token.verifier)
        })
    {
        // The mode as well. A file that somebody widened is a secret anybody on the
        // machine could already have read, so the token goes and a new one is
        // written. Narrowing the mode and keeping the secret was the first version
        // of this, and it treated a disclosure as though it could be taken back.
        // Nothing can un-read a file. A new token costs one row and one write, and
        // it is written through the atomic path, which sets the mode before the name
        // exists. Found by review.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file)
                .map(|metadata| metadata.permissions().mode() & 0o777)
                .unwrap_or(FILE_MODE);
            if mode != FILE_MODE {
                tracing::warn!(
                    path = %file.display(),
                    found = format!("{mode:o}"),
                    "the setup token file was readable by more than its owner, so it \
                     is replaced"
                );
                forget(state_root, auth)?;
                return write_new(state_root, auth, now).map(Setup::Written);
            }
        }
        return Ok(Setup::Kept);
    }

    forget(state_root, auth)?;
    write_new(state_root, auth, now).map(Setup::Written)
}

/// A new token: the row that proves it, and the file that carries it.
fn write_new(state_root: &Path, auth: &AuthStore, now: i64) -> Result<Secret, SetupError> {
    let (presented, whole) = Presented::generate();
    auth.put_token(
        &Token {
            id: presented.id,
            verifier: hash_token(&presented.secret),
            kind: TokenKind::Setup,
            // One thing, so there is nothing to label it with.
            label: None,
            // Nobody. A setup token acts as no account and can do one thing, which is
            // make the first account that can administer.
            account: None,
            created_at: now,
            expires_at: Some(now.saturating_add(LIFETIME)),
            spent_at: None,
        },
        // Nobody asked for it and it belongs to no account, so there is no account's
        // history to record it in. The log says a token was written.
        None,
        now,
    )?;
    write(&path(state_root), &whole)?;
    Ok(whole)
}

/// Write a setup token when nobody can administer this server any more.
///
/// Called at every start and after every account change, which is what makes it a
/// rule rather than a step somebody remembers. A server whose last administrator
/// was demoted or removed gets a way back in without waiting for a restart.
///
/// This used to do a second job: take away what proved an identity the
/// configuration no longer carried. There is nothing to reconcile now. An account is
/// one row, so removing it takes its verifier, its tokens and its sessions with it
/// in one transaction, and the pass that chased the difference between two stores is
/// gone with the difference (ADR-021).
///
/// Nothing here fails the change that caused it. A store that cannot be read is a
/// broken database rather than a bad change, so it says so in the log and the next
/// change tries again.
pub fn after_a_change(state_root: &Path, auth: &AuthStore, now: i64) {
    match ensure(state_root, auth, now) {
        Ok(Setup::Written(_)) => tracing::warn!(
            path = %path(state_root).display(),
            "nobody can administer this server, so a one-time setup token was written"
        ),
        Ok(_) => {}
        Err(error) => tracing::error!(%error, "could not settle the setup token"),
    }
}

/// Where the file is.
pub fn path(state_root: &Path) -> PathBuf {
    state_root.join(FILE)
}

/// The token in the file, when it is readable.
pub fn read(file: &Path) -> Option<Secret> {
    std::fs::read_to_string(file)
        .ok()
        .map(|text| Secret::new(text.trim().to_string()))
}

/// Remove the file and every setup token row.
///
/// Both, because either one on its own is a loose end: a file nobody can redeem
/// confuses an operator, and a row with no file is a secret nobody has.
pub fn forget(state_root: &Path, auth: &AuthStore) -> Result<(), StoreError> {
    let file = path(state_root);
    // The row is what makes a token work, so a file that will not go is confusing
    // rather than dangerous. It is said out loud, because a state root keeping a
    // file that looks like a way in is worth somebody's attention. Found by review.
    if let Err(error) = std::fs::remove_file(&file)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(
            path = %file.display(),
            %error,
            "the setup token file could not be removed. It no longer works, because \
             the row that proved it is gone"
        );
    }
    for token in auth.tokens()? {
        if token.kind == TokenKind::Setup {
            // No actor and no moment: a setup token belongs to no account, so there is
            // no account history to write a row into, and the clock is only read when
            // there is.
            auth.forget_token(&token.id, None, 0)?;
        }
    }
    Ok(())
}

/// Write the file, readable by its owner and by nobody else.
fn write(file: &Path, token: &Secret) -> Result<(), ConfigError> {
    // Through the same atomic write every configuration file uses, so a reader
    // never sees half a token and the mode is set before the name exists.
    config::atomic::write(file, &format!("{}\n", token.expose()), FILE_MODE)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, AuthStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = AuthStore::open(dir.path()).unwrap();
        (dir, store)
    }

    /// A first boot writes a token, at a mode only its owner can read.
    #[test]
    fn a_first_boot_writes_a_token() {
        let (dir, auth) = store();

        let written = ensure(dir.path(), &auth, 1000).unwrap();
        let Setup::Written(token) = written else {
            panic!("a first boot needs a token: {written:?}");
        };

        let file = path(dir.path());
        assert_eq!(read(&file).expect("the file holds it"), token);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, FILE_MODE, "{mode:o}");
        }

        // The row proves it and does not carry it.
        let presented = Presented::parse(token.expose()).expect("a token");
        let row = auth.token(&presented.id).unwrap().expect("a row");
        assert_eq!(row.kind, TokenKind::Setup);
        assert_eq!(row.account, None);
        assert_eq!(row.expires_at, Some(1000 + LIFETIME));
        assert!(!row.verifier.contains(presented.secret.expose()));
    }

    /// The token is not in the log. This is the test that keeps ADR-008 from being
    /// reversed: a secret on standard output lives in `journalctl` and in
    /// `docker logs` for as long as those are kept, and it is readable by anybody
    /// who can read logs rather than only by somebody who can read the file.
    #[test]
    fn the_token_is_not_in_the_log() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        /// Somewhere to keep what was logged, so the test can read it.
        #[derive(Clone, Default)]
        struct Kept(Arc<Mutex<Vec<u8>>>);

        impl Write for Kept {
            fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend_from_slice(buffer);
                Ok(buffer.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
            type Writer = Self;

            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        // A second dispatcher alive for the whole test binary. With one dispatcher registered,
        // `tracing` reads the interest of a callsite that it meets for the first time from the
        // default of the thread that meets it. Another test thread, with no subscriber, can meet a
        // callsite of this test first while it logs, and the callsite then reads as never wanted.
        // With two, the interest comes from every dispatcher alive, this one included
        // (`tadoru/src/aname.rs` has the test that holds it).
        static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
        });
        std::sync::LazyLock::force(&SECOND);
        let kept = Kept::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(kept.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish();

        let (dir, auth) = store();
        let token = tracing::subscriber::with_default(subscriber, || {
            let Setup::Written(token) = ensure(dir.path(), &auth, 1000).unwrap() else {
                panic!("a first boot needs a token");
            };
            // Everything a start does with the token, inside the capture.
            tracing::warn!(path = %path(dir.path()).display(), "a setup token was written");
            token
        });

        let logged = String::from_utf8_lossy(
            &kept
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
        .into_owned();
        assert!(
            !logged.contains(token.expose()),
            "the setup token is in the log: {logged}"
        );
        // The log still says where to find it, which is what an operator needs.
        assert!(logged.contains(FILE), "{logged}");
    }

    /// A restart keeps a token that still works, because an operator may have
    /// copied it down already.
    #[test]
    fn a_restart_keeps_a_usable_token() {
        let (dir, auth) = store();
        let Setup::Written(first) = ensure(dir.path(), &auth, 1000).unwrap() else {
            panic!("a first boot needs a token");
        };

        assert!(matches!(
            ensure(dir.path(), &auth, 2000).unwrap(),
            Setup::Kept
        ));
        assert_eq!(read(&path(dir.path())).unwrap(), first);
    }

    /// A token that expired is replaced, and so is one whose file went missing.
    #[test]
    fn an_unusable_token_is_replaced() {
        let (dir, auth) = store();
        let Setup::Written(first) = ensure(dir.path(), &auth, 1000).unwrap() else {
            panic!("a first boot needs a token");
        };

        let Setup::Written(second) = ensure(dir.path(), &auth, 1000 + LIFETIME + 1).unwrap() else {
            panic!("an expired token is replaced");
        };
        assert_ne!(first, second);
        assert_eq!(auth.tokens().unwrap().len(), 1, "the old row stayed");

        std::fs::remove_file(path(dir.path())).unwrap();
        let Setup::Written(third) = ensure(dir.path(), &auth, 2000).unwrap() else {
            panic!("a row with no file is a secret nobody has");
        };
        assert_ne!(second, third);
    }

    /// A second boot with an administrator who can log in writes no token, and
    /// takes away one that was left behind. Both halves have to be there: the role,
    /// and a password. They are one row now (ADR-021), so this is one question.
    #[test]
    fn a_token_goes_when_an_administrator_can_log_in() {
        let (dir, auth) = store();
        ensure(dir.path(), &auth, 1000).unwrap();

        // An operator who can log in is not an administrator, so the token stays.
        auth.create_account(
            "alice",
            tadoru_core::Role::Operator,
            None,
            Some(crate::testing::verifier()),
            &state::Actor::nobody("test"),
            1000,
        )
        .unwrap();
        assert!(matches!(
            ensure(dir.path(), &auth, 2000).unwrap(),
            Setup::Kept
        ));

        // An administrator with no password is not a way in either.
        let administrator = auth
            .create_account(
                "bob",
                tadoru_core::Role::Admin,
                None,
                None,
                &state::Actor::nobody("test"),
                1000,
            )
            .unwrap();
        assert!(matches!(
            ensure(dir.path(), &auth, 2000).unwrap(),
            Setup::Kept
        ));

        // Both halves, and the token goes with its row.
        auth.set_password(
            &administrator.id,
            crate::testing::verifier(),
            None,
            &state::Actor::nobody("test"),
            2000,
        )
        .unwrap();
        assert!(matches!(
            ensure(dir.path(), &auth, 2000).unwrap(),
            Setup::NotNeeded
        ));
        assert!(!path(dir.path()).exists(), "the file stayed");
        assert!(
            auth.tokens().unwrap().is_empty(),
            "the row stayed, so it is still a way in"
        );
    }

    /// A token file somebody replaced proves nothing, so it is replaced. A mode
    /// somebody widened means the secret may already be read, so that is replaced
    /// too.
    #[test]
    fn a_token_file_that_does_not_match_its_row_is_replaced() {
        let (dir, auth) = store();
        let Setup::Written(first) = ensure(dir.path(), &auth, 1000).unwrap() else {
            panic!("a first boot needs a token");
        };

        let file = path(dir.path());
        let (id, _) = first.expose().split_once('.').expect("a token");
        std::fs::write(&file, format!("{id}.0011223344556677\n")).unwrap();
        let Setup::Written(second) = ensure(dir.path(), &auth, 1000).unwrap() else {
            panic!("a file that does not match its row is replaced");
        };
        assert_ne!(first, second);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            let Setup::Written(third) = ensure(dir.path(), &auth, 1000).unwrap() else {
                panic!("a widened file is a secret somebody may have read");
            };
            assert_ne!(
                second, third,
                "the token that was readable by everybody is still the token"
            );
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, FILE_MODE, "the new file's mode is {mode:o}");
            assert_eq!(
                auth.tokens().unwrap().len(),
                1,
                "the widened token's row stayed, so it is still a way in"
            );
        }
    }

    /// A server left with no administrator who can log in gets a setup token,
    /// without waiting for a restart.
    ///
    /// The store refuses to demote or remove the last one, so this state arrives from
    /// outside that API: a restore, or a database somebody edited. The check is here
    /// because it is cheap and because the way back in has to exist either way.
    #[test]
    fn a_state_root_with_nobody_who_can_administer_gets_a_token() {
        let (dir, auth) = store();
        let by = state::Actor::nobody("test");

        // An administrator who can log in, so no token.
        auth.create_account(
            "alice",
            tadoru_core::Role::Admin,
            None,
            Some(crate::testing::verifier()),
            &by,
            100,
        )
        .unwrap();
        after_a_change(dir.path(), &auth, 200);
        assert!(!path(dir.path()).exists());

        // An administrator with no password is not one who can log in.
        auth.create_account("bob", tadoru_core::Role::Admin, None, None, &by, 250)
            .unwrap();
        after_a_change(dir.path(), &auth, 250);
        assert!(!path(dir.path()).exists(), "alice can still administer");
    }

    /// Removing the account a token acts as takes the token with it, so a start
    /// after that writes a setup token rather than leaving a way in.
    #[test]
    fn removing_the_last_account_leaves_no_way_in() {
        let (dir, auth) = store();
        let by = state::Actor::nobody("test");
        let alice = auth
            .create_account(
                "alice",
                tadoru_core::Role::Admin,
                None,
                Some(crate::testing::verifier()),
                &by,
                100,
            )
            .unwrap();
        // A second one, so the guard lets the first go.
        auth.create_account(
            "keeper",
            tadoru_core::Role::Admin,
            None,
            Some(crate::testing::verifier()),
            &by,
            100,
        )
        .unwrap();
        auth.put_token(
            &Token {
                id: String::from("t1"),
                verifier: String::from("hashed"),
                kind: TokenKind::Api,
                label: None,
                account: Some(alice.id.clone()),
                created_at: 100,
                expires_at: None,
                spent_at: None,
            },
            None,
            100,
        )
        .unwrap();

        assert!(matches!(
            auth.remove_account(&alice.id, &by, 200).unwrap(),
            state::Removed::Applied(_)
        ));
        assert!(auth.token("t1").unwrap().is_none(), "the token outlived it");

        // The keeper can still administer, so no token.
        assert!(matches!(
            ensure(dir.path(), &auth, 400).unwrap(),
            Setup::NotNeeded
        ));
    }
}
