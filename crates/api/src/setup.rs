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
//! the operator reads it with `docker exec ariadne cat /data/state/setup-token`.
//!
//! See `docs/03-config-store-and-api/10-auth-tokens.md`.

use std::path::{Path, PathBuf};

use ariadne_core::{Presented, Secret, hash_token};
use config::ConfigError;
use state::{AuthStore, StoreError, Token, TokenKind};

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
/// halves to answer: a name with the role in `users.toml` and a credential for that
/// name in the store. Asking only whether any credential exists left a server whose
/// last administrator was demoted with no way back in. Found by review.
pub fn ensure(
    state_root: &Path,
    auth: &AuthStore,
    users: &config::Users,
    now: i64,
) -> Result<Setup, SetupError> {
    let file = path(state_root);

    let administrators = users
        .names()
        .filter(|name| {
            users
                .get(name)
                .is_some_and(|user| user.role().may_manage_users())
        })
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let mut somebody_can_administer = false;
    for name in administrators {
        if auth.credential(&name)?.is_some() {
            somebody_can_administer = true;
            break;
        }
    }
    if somebody_can_administer {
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
                && ariadne_core::token_matches(&presented.secret, &token.verifier)
        })
    {
        // The mode as well. A file that somebody widened is a secret anybody on the
        // machine can read, and putting it back is cheaper than writing a new token.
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
                    "the setup token file was readable by more than its owner"
                );
                // A mode that cannot be put back is a secret this cannot protect, so
                // the token is replaced rather than kept: the new one is written
                // through the atomic path, which sets the mode before the name
                // exists. Found by review.
                if std::fs::set_permissions(&file, std::fs::Permissions::from_mode(FILE_MODE))
                    .is_err()
                {
                    forget(state_root, auth)?;
                    return write_new(state_root, auth, now).map(Setup::Written);
                }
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
    auth.put_token(&Token {
        id: presented.id,
        verifier: hash_token(&presented.secret),
        kind: TokenKind::Setup,
        // One thing, so there is nothing to label it with.
        label: None,
        // Nobody. A setup token acts as no user and can do one thing, which is
        // create the first credential.
        user: None,
        created_at: now,
        expires_at: Some(now.saturating_add(LIFETIME)),
        spent_at: None,
    })?;
    write(&path(state_root), &whole)?;
    Ok(whole)
}

/// Take away what proves an identity the running configuration does not carry, and
/// write a setup token when nobody can administer this server any more.
///
/// Called at every start and after every configuration change, which is what makes
/// it a rule rather than a step somebody remembers. Two things happen here and they
/// are the same thing from two sides: a name that left keeps nothing, and a server
/// with no administrator who can log in gets a way back in without a restart.
///
/// Returns the names it forgot. Nothing here fails the change that caused it: the
/// generation is already running, and a store that cannot delete a row is a broken
/// database rather than a bad change. It says so in the log, and the next change
/// tries again.
pub fn follow_identities(
    state_root: &Path,
    auth: &AuthStore,
    users: &config::Users,
    now: i64,
) -> Vec<String> {
    let mut forgotten = Vec::new();

    // Only for a file that exists. The empty set from a **missing** `users.toml` is
    // a first boot, and treating it as a decision would take away every password on
    // the machine because a file went missing. Found by review.
    if users.declared() {
        match auth.credential_names() {
            Ok(names) => {
                for name in names {
                    if users.get(&name).is_some() {
                        continue;
                    }
                    // The row cascades to that name's tokens and sessions, which is
                    // the point: a token is a credential too.
                    match auth.forget_credential(&name) {
                        Ok(_) => forgotten.push(name),
                        Err(error) => tracing::error!(
                            %error,
                            user = %name,
                            "could not take away the credential of somebody who left \
                             users.toml, so it is still there until the next change"
                        ),
                    }
                }
            }
            Err(error) => tracing::error!(%error, "could not read who has a credential"),
        }
    }

    for name in &forgotten {
        tracing::info!(
            user = %name,
            "took away the credential of somebody who is no longer in users.toml"
        );
    }

    // And the way back in, when there is nobody left who can administer this server.
    // A file can name an administrator who has no credential, so demoting the last
    // one who could log in leaves an installation nobody can manage. Doing this here
    // rather than at startup alone means it does not wait for a restart. Found by
    // review.
    match ensure(state_root, auth, users, now) {
        Ok(Setup::Written(_)) => tracing::warn!(
            path = %path(state_root).display(),
            "nobody can administer this server any more, so a one-time setup token \
             was written"
        ),
        Ok(_) => {}
        Err(error) => tracing::error!(%error, "could not settle the setup token"),
    }

    forgotten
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
            auth.forget_token(&token.id)?;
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

        let written = ensure(dir.path(), &auth, &config::Users::default(), 1000).unwrap();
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
        assert_eq!(row.user, None);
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

        let kept = Kept::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(kept.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish();

        let (dir, auth) = store();
        let token = tracing::subscriber::with_default(subscriber, || {
            let Setup::Written(token) =
                ensure(dir.path(), &auth, &config::Users::default(), 1000).unwrap()
            else {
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
        let Setup::Written(first) =
            ensure(dir.path(), &auth, &config::Users::default(), 1000).unwrap()
        else {
            panic!("a first boot needs a token");
        };

        assert!(matches!(
            ensure(dir.path(), &auth, &config::Users::default(), 2000).unwrap(),
            Setup::Kept
        ));
        assert_eq!(read(&path(dir.path())).unwrap(), first);
    }

    /// A token that expired is replaced, and so is one whose file went missing.
    #[test]
    fn an_unusable_token_is_replaced() {
        let (dir, auth) = store();
        let Setup::Written(first) =
            ensure(dir.path(), &auth, &config::Users::default(), 1000).unwrap()
        else {
            panic!("a first boot needs a token");
        };

        let Setup::Written(second) = ensure(
            dir.path(),
            &auth,
            &config::Users::default(),
            1000 + LIFETIME + 1,
        )
        .unwrap() else {
            panic!("an expired token is replaced");
        };
        assert_ne!(first, second);
        assert_eq!(auth.tokens().unwrap().len(), 1, "the old row stayed");

        std::fs::remove_file(path(dir.path())).unwrap();
        let Setup::Written(third) =
            ensure(dir.path(), &auth, &config::Users::default(), 2000).unwrap()
        else {
            panic!("a row with no file is a secret nobody has");
        };
        assert_ne!(second, third);
    }

    /// A second boot with an administrator who can log in writes no token, and
    /// takes away one that was left behind. Both halves have to be there: the role
    /// in `users.toml` and the credential in the store.
    #[test]
    fn a_token_goes_when_an_administrator_can_log_in() {
        let (dir, auth) = store();
        let users = |text: &str| {
            config::Users::validate(
                toml::from_str(text).expect("valid TOML"),
                std::path::Path::new(config::users::FILE),
            )
            .expect("valid users")
        };

        ensure(dir.path(), &auth, &config::Users::default(), 1000).unwrap();
        auth.put_credential("alice", "verifier", None, 1000)
            .unwrap();

        // A credential with nobody naming it is not a way in, so the token stays.
        assert!(matches!(
            ensure(dir.path(), &auth, &config::Users::default(), 2000).unwrap(),
            Setup::Kept
        ));

        // A role with no credential is not a way in either.
        let only_a_role = users("[user.bob]\nrole = \"admin\"\n");
        assert!(matches!(
            ensure(dir.path(), &auth, &only_a_role, 2000).unwrap(),
            Setup::Kept
        ));

        // An operator who can log in is not an administrator.
        let operator = users("[user.a]\nrole = \"admin\"\n[user.alice]\nrole = \"operator\"\n");
        assert!(matches!(
            ensure(dir.path(), &auth, &operator, 2000).unwrap(),
            Setup::Kept
        ));

        // Both halves, and the token goes with its row.
        let administrator = users("[user.alice]\nrole = \"admin\"\n");
        assert!(matches!(
            ensure(dir.path(), &auth, &administrator, 2000).unwrap(),
            Setup::NotNeeded
        ));
        assert!(!path(dir.path()).exists(), "the file stayed");
        assert!(
            auth.tokens().unwrap().is_empty(),
            "the row stayed, so it is still a way in"
        );
    }

    /// A token file somebody replaced proves nothing, so it is replaced. A mode
    /// somebody widened is put back.
    #[test]
    fn a_token_file_that_does_not_match_its_row_is_replaced() {
        let (dir, auth) = store();
        let Setup::Written(first) =
            ensure(dir.path(), &auth, &config::Users::default(), 1000).unwrap()
        else {
            panic!("a first boot needs a token");
        };

        let file = path(dir.path());
        let (id, _) = first.expose().split_once('.').expect("a token");
        std::fs::write(&file, format!("{id}.0011223344556677\n")).unwrap();
        let Setup::Written(second) =
            ensure(dir.path(), &auth, &config::Users::default(), 1000).unwrap()
        else {
            panic!("a file that does not match its row is replaced");
        };
        assert_ne!(first, second);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                ensure(dir.path(), &auth, &config::Users::default(), 1000).unwrap(),
                Setup::Kept
            ));
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, FILE_MODE, "the mode stayed at {mode:o}");
        }
    }

    /// A name that left `users.toml` keeps nothing, and a name that is still there
    /// keeps everything.
    #[test]
    fn what_proves_a_name_follows_the_name() {
        let (dir, auth) = store();
        let users = config::Users::validate(
            toml::from_str("[user.alice]\nrole = \"admin\"\n").expect("valid TOML"),
            std::path::Path::new(config::users::FILE),
        )
        .expect("valid users");

        auth.put_credential("alice", "verifier", None, 100).unwrap();
        auth.put_credential("bob", "verifier", None, 100).unwrap();

        let forgotten = follow_identities(dir.path(), &auth, &users, 200);
        assert_eq!(forgotten, vec![String::from("bob")]);
        assert!(auth.credential("alice").unwrap().is_some());
        assert!(auth.credential("bob").unwrap().is_none());
    }

    /// A `users.toml` that is not there takes nothing away. Otherwise a file that
    /// went missing would cost every password on the machine.
    #[test]
    fn a_missing_users_file_takes_nothing_away() {
        let (dir, auth) = store();
        auth.put_credential("alice", "verifier", None, 100).unwrap();

        let forgotten = follow_identities(dir.path(), &auth, &config::Users::default(), 200);
        assert!(forgotten.is_empty());
        assert!(auth.credential("alice").unwrap().is_some());
    }

    /// A server left with no administrator who can log in gets a setup token,
    /// without waiting for a restart. Demoting the last one who could log in is how
    /// that happens.
    #[test]
    fn losing_the_last_administrator_writes_a_token() {
        let (dir, auth) = store();
        let users = |text: &str| {
            config::Users::validate(
                toml::from_str(text).expect("valid TOML"),
                std::path::Path::new(config::users::FILE),
            )
            .expect("valid users")
        };

        // An administrator who can log in, so no token.
        let before = users("[user.alice]\nrole = \"admin\"\n");
        auth.put_credential("alice", "verifier", None, 100).unwrap();
        follow_identities(dir.path(), &auth, &before, 200);
        assert!(!path(dir.path()).exists());

        // Now the only administrator is somebody with no credential.
        let after = users("[user.bob]\nrole = \"admin\"\n[user.alice]\nrole = \"viewer\"\n");
        follow_identities(dir.path(), &auth, &after, 300);
        assert!(
            path(dir.path()).exists(),
            "nobody can administer this server and no token was written"
        );
    }
}
