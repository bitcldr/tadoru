//! The one-time token that creates the first administrator.
//!
//! A server with a default password is a server with a well-known password. A
//! server that refuses to start until somebody sets one cannot be installed by a
//! script. So a first boot writes a secret to a file in the state root at mode
//! 0600, and prints it only when it is started from a terminal.
//!
//! Not to the log. That is the whole rule: a secret printed to standard output lives in
//! `journalctl` and in `docker logs` for as long as those are kept, which is usually for ever, and
//! it is readable by anybody who can read logs rather than only by somebody who can read a
//! mode-0600 file. In a container the operator reads it with `docker exec tadoru cat
//! /data/state/setup-token`.

use std::path::{Path, PathBuf};

use settings::ConfigError;
use state::{AdministratorLogin, AuthStore, StoreError, Token, TokenKind};
use tadoru_core::{Presented, Secret, UnixSeconds, hash_token};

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
    /// An administrator logs in through a login provider, and this server cannot say whether that works now.
    /// Nothing was written and nothing was removed.
    NotKnown,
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
/// Where the server does not know whether an administrator can log in through a login provider, it
/// writes nothing at all, so a store that takes no write does not stop a start. The log then names the
/// way back.
///
/// The question is whether an **administrator** can log in, and it takes both
/// halves to answer: the role, and a password. Asking only whether any account
/// exists left a server whose last administrator was demoted with no way back in.
/// Found by review. Both halves are one row now, so the store answers it
/// in one query rather than this walking two sources.
///
/// `now` is a time in whole seconds, and neither milliseconds nor a bare number stand in for it:
///
/// ```compile_fail
/// fn start(path: &std::path::Path, auth: &state::AuthStore) {
///     let _ = api::setup::ensure(path, auth, tadoru_core::UnixMillis::new(0));
/// }
/// ```
///
/// ```compile_fail
/// fn start(path: &std::path::Path, auth: &state::AuthStore) {
///     let _ = api::setup::ensure(path, auth, 0_i64);
/// }
/// ```
///
/// The same line with seconds builds:
///
/// ```
/// fn start(path: &std::path::Path, auth: &state::AuthStore) {
///     let _ = api::setup::ensure(path, auth, tadoru_core::UnixSeconds::new(0));
/// }
/// ```
pub fn ensure(state_root: &Path, auth: &AuthStore, now: UnixSeconds) -> Result<Setup, SetupError> {
    match auth.administrator_login(now)? {
        AdministratorLogin::Can => {
            forget(state_root, auth)?;
            return Ok(Setup::NotNeeded);
        }
        AdministratorLogin::NotKnown => {
            tracing::warn!(
                "no administrator has a password, and one logs in through a login provider that this server cannot \
                 judge now, so it writes no setup token. If nobody can log in, set a password on the host with \
                 `tadoru accounts password`"
            );
            return Ok(Setup::NotKnown);
        }
        AdministratorLogin::Cannot => {}
    }
    if usable(state_root, auth, now)? {
        return Ok(Setup::Kept);
    }
    // A widened file is said out loud, because it means the secret may have been read.
    let file = path(state_root);
    if let Some(mode) = widened(&file) {
        tracing::warn!(
            path = %file.display(),
            found = format!("{mode:o}"),
            "the setup token file was readable by more than its owner, so it is replaced"
        );
    }
    forget(state_root, auth)?;
    write_new(state_root, auth, now.value()).map(Setup::Written)
}

/// Whether the setup token in `state_root` works at `now`.
///
/// The one test of a token: `ensure` keeps a token where this says true and writes a new one
/// where it says false, and `GET /api/setup` answers with it. So the two never disagree. It reads
/// and writes nothing else.
///
/// A token is only usable when both halves are there and they agree: the row that proves it, and
/// the file that carries the secret the row was made from. A file without a row cannot be
/// redeemed, a row without a file is a secret nobody has, and a file somebody replaced proves
/// nothing. Found by review.
pub fn usable(state_root: &Path, auth: &AuthStore, now: UnixSeconds) -> Result<bool, StoreError> {
    let file = path(state_root);
    let Some(presented) = read(&file).and_then(|text| Presented::parse(text.expose())) else {
        return Ok(false);
    };
    let matches = auth.token(&presented.id)?.is_some_and(|token| {
        token.kind == TokenKind::Setup
            && token.usable_at(UnixSeconds::new(now.value()))
            && tadoru_core::token_matches(&presented.secret, &token.verifier)
    });
    // The mode as well. A file that somebody widened is a secret anybody on the machine could
    // already have read, so it is not usable, and `ensure` writes a new one. Narrowing the mode
    // and keeping the secret was the first version of this, and it treated a disclosure as though
    // it could be taken back. Found by review.
    Ok(matches && widened(&file).is_none())
}

/// The mode of the file, where somebody other than its owner can read it. A mode that cannot be
/// read counts as narrow, as it did before `usable` was a function of its own.
fn widened(file: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(file)
            .map(|metadata| metadata.permissions().mode() & 0o777)
            .ok()
            .filter(|mode| *mode != FILE_MODE)
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        None
    }
}

/// Whether this server still needs its first administrator, and whether its setup token works.
///
/// The answer of `GET /api/setup`. Only `setup::status` builds one, so `token_usable` is there
/// exactly while `needed` is true. It names no token and no path, because a stranger calls this
/// route.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct SetupState {
    /// True while no account with the role `admin` can log in. That is when a start writes a
    /// setup token. False also while an account with that role has a link to a login provider and this
    /// server cannot judge whether a login there counts, also where nobody logged in there yet.
    needed: bool,
    /// Whether a start would keep the setup token in the state root. There while `needed` is
    /// true. False means that the next start writes a new token: the file is missing, does not
    /// read, or no longer matches its row, its row expired, or, on Unix, its mode is wider than
    /// 0600. Until that start, a token copied before can still redeem.
    #[serde(skip_serializing_if = "Option::is_none")]
    token_usable: Option<bool>,
}

/// Where setup stands, at `now`. It writes nothing: no file, no row and no mode. An open route
/// calls it for a stranger, and a stranger must not make the server write a secret.
pub fn status(
    state_root: &Path,
    auth: &AuthStore,
    now: UnixSeconds,
) -> Result<SetupState, StoreError> {
    Ok(match auth.administrator_login(now)? {
        AdministratorLogin::Can | AdministratorLogin::NotKnown => SetupState {
            needed: false,
            token_usable: None,
        },
        AdministratorLogin::Cannot => SetupState {
            needed: true,
            token_usable: Some(usable(state_root, auth, now)?),
        },
    })
}

/// A new token: the row that proves it, and the file that carries it.
fn write_new(state_root: &Path, auth: &AuthStore, now: i64) -> Result<Secret, SetupError> {
    let (presented, whole) = Presented::generate();
    // Nobody asked for it and it belongs to no account, so there is no account's
    // history to record it in. The log says a token was written.
    auth.put_setup_token(&Token {
        id: presented.id,
        verifier: hash_token(&presented.secret),
        kind: TokenKind::Setup,
        // One thing, so there is nothing to label it with.
        label: None,
        // Nobody. A setup token acts as no account and can do one thing, which is
        // make the first account that can administer.
        account: None,
        created_at: UnixSeconds::new(now),
        expires_at: Some(UnixSeconds::new(now.saturating_add(LIFETIME))),
        spent_at: None,
    })?;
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
/// gone with the difference.
///
/// Nothing here fails the change that caused it. A store that cannot be read is a
/// broken database rather than a bad change, so it says so in the log and the next
/// change tries again.
pub fn after_a_change(state_root: &Path, auth: &AuthStore, now: UnixSeconds) {
    #[cfg(test)]
    gate::pass(state_root);
    match ensure(state_root, auth, now) {
        Ok(Setup::Written(_)) => tracing::warn!(
            path = %path(state_root).display(),
            "nobody can administer this server, so a one-time setup token was written"
        ),
        Ok(_) => {}
        Err(error) => tracing::error!(%error, "could not settle the setup token"),
    }
}

/// A gate of a test in front of [`after_a_change`], one for each state root, so tests that run at
/// once never meet the gate of another.
#[cfg(test)]
pub(crate) mod gate {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, LazyLock, Mutex};

    /// One gate: how many settles reached it, how many went through, and whether it is open.
    #[derive(Debug, Default)]
    pub(crate) struct Gate {
        open: Mutex<bool>,
        opened: Condvar,
        pub(crate) reached: AtomicUsize,
        pub(crate) passed: AtomicUsize,
    }

    impl Gate {
        /// Let every settle that waits, and every later one, through.
        pub(crate) fn open(&self) {
            *self
                .open
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            self.opened.notify_all();
        }
    }

    static GATES: LazyLock<Mutex<HashMap<PathBuf, Arc<Gate>>>> = LazyLock::new(Mutex::default);

    /// A shut gate in front of the settles of one state root, held by the test. Dropped, on a
    /// failure too, it opens and leaves the map, so no settle waits for ever.
    pub(crate) struct Shut {
        root: PathBuf,
        pub(crate) gate: Arc<Gate>,
    }

    impl Drop for Shut {
        fn drop(&mut self) {
            self.gate.open();
            GATES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.root);
        }
    }

    /// A shut gate in front of the settles of `state_root`.
    pub(crate) fn shut(state_root: &Path) -> Shut {
        let gate = Arc::new(Gate::default());
        GATES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(state_root.to_path_buf(), Arc::clone(&gate));
        Shut {
            root: state_root.to_path_buf(),
            gate,
        }
    }

    /// Wait at the gate of `state_root`, where a test put one.
    pub(super) fn pass(state_root: &Path) {
        let gate = GATES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(state_root)
            .cloned();
        let Some(gate) = gate else {
            return;
        };
        gate.reached.fetch_add(1, Ordering::SeqCst);
        let mut open = gate
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*open {
            open = gate
                .opened
                .wait(open)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        gate.passed.fetch_add(1, Ordering::SeqCst);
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
            // It belongs to no account, so there is no account history to write a row into.
            auth.forget_setup_token(&token.id)?;
        }
    }
    Ok(())
}

/// Write the file, readable by its owner and by nobody else.
fn write(file: &Path, token: &Secret) -> Result<(), ConfigError> {
    // Through the same atomic write every configuration file uses, so a reader
    // never sees half a token and the mode is set before the name exists.
    file_io::atomic::write(file, &format!("{}\n", token.expose()), FILE_MODE)
        .map_err(ConfigError::of_file)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, AuthStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = state::testing::auth_store(dir.path()).unwrap();
        (dir, store)
    }

    /// A first boot writes a token, at a mode only its owner can read.
    #[test]
    fn a_first_boot_writes_a_token() {
        let (dir, auth) = store();

        let written = ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap();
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
        assert_eq!(row.expires_at, Some(UnixSeconds::new(1000 + LIFETIME)));
        assert!(!row.verifier.contains(presented.secret.expose()));
    }

    /// The token is not in the log. This is the test that keeps that rule from being reversed: a
    /// secret on standard output lives in `journalctl` and in `docker logs` for as long as those
    /// are kept, and it is readable by anybody who can read logs rather than only by somebody who
    /// can read the file.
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
        // (`Kept::subscriber` of `crates/tasks/src/aname.rs` holds it the same way).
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
            let Setup::Written(token) = ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap()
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
        let Setup::Written(first) = ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap()
        else {
            panic!("a first boot needs a token");
        };

        assert!(matches!(
            ensure(dir.path(), &auth, UnixSeconds::new(2000)).unwrap(),
            Setup::Kept
        ));
        assert_eq!(read(&path(dir.path())).unwrap(), first);
    }

    /// A token that expired is replaced, and so is one whose file went missing.
    #[test]
    fn an_unusable_token_is_replaced() {
        let (dir, auth) = store();
        let Setup::Written(first) = ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap()
        else {
            panic!("a first boot needs a token");
        };

        let Setup::Written(second) =
            ensure(dir.path(), &auth, UnixSeconds::new(1000 + LIFETIME + 1)).unwrap()
        else {
            panic!("an expired token is replaced");
        };
        assert_ne!(first, second);
        assert_eq!(auth.tokens().unwrap().len(), 1, "the old row stayed");

        std::fs::remove_file(path(dir.path())).unwrap();
        let Setup::Written(third) = ensure(dir.path(), &auth, UnixSeconds::new(2000)).unwrap()
        else {
            panic!("a row with no file is a secret nobody has");
        };
        assert_ne!(second, third);
    }

    /// A second boot with an administrator who can log in writes no token, and
    /// takes away one that was left behind. Both halves have to be there: the role,
    /// and a password. They are one row now, so this is one question.
    #[test]
    fn a_token_goes_when_an_administrator_can_log_in() {
        let (dir, auth) = store();
        ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap();

        // An operator who can log in is not an administrator, so the token stays.
        auth.create_account(
            "alice",
            tadoru_core::Role::Operator,
            None,
            Some(crate::testing::verifier()),
            state::Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(1000),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            ensure(dir.path(), &auth, UnixSeconds::new(2000)).unwrap(),
            Setup::Kept
        ));

        // An administrator with no password is not a way in either.
        let administrator = auth
            .create_account(
                "bob",
                tadoru_core::Role::Admin,
                None,
                None,
                state::Vouch::Host,
                &tadoru_core::Acting::cli("test", "test"),
                UnixSeconds::new(1000),
            )
            .unwrap()
            .unwrap();
        assert!(matches!(
            ensure(dir.path(), &auth, UnixSeconds::new(2000)).unwrap(),
            Setup::Kept
        ));

        // Both halves, and the token goes with its row.
        auth.set_password(
            &administrator.id,
            crate::testing::verifier(),
            None,
            state::Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(2000),
        )
        .unwrap();
        assert!(matches!(
            ensure(dir.path(), &auth, UnixSeconds::new(2000)).unwrap(),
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
        let Setup::Written(first) = ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap()
        else {
            panic!("a first boot needs a token");
        };

        let file = path(dir.path());
        let (id, _) = first.expose().split_once('.').expect("a token");
        std::fs::write(&file, format!("{id}.0011223344556677\n")).unwrap();
        let Setup::Written(second) = ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap()
        else {
            panic!("a file that does not match its row is replaced");
        };
        assert_ne!(first, second);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            let Setup::Written(third) = ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap()
            else {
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

    /// Each part of the test of a token counts, and `ensure` agrees with `usable` on each one: a
    /// new token where it says false, and the same token where it says true.
    #[test]
    fn each_part_of_the_test_of_a_token_counts() {
        type Break = fn(&Path, &AuthStore, &Secret) -> i64;
        let cases: &[(&str, Break)] = &[
            ("a token 24 hours old", |_, _, _| 1000 + LIFETIME),
            ("a missing file", |root, _, _| {
                std::fs::remove_file(path(root)).unwrap();
                1000
            }),
            ("a file that does not parse", |root, _, _| {
                std::fs::write(path(root), "not a token\n").unwrap();
                1000
            }),
            ("an id with no row", |root, _, _| {
                let (_, whole) = Presented::generate();
                std::fs::write(path(root), format!("{}\n", whole.expose())).unwrap();
                1000
            }),
            ("a row of the kind api", |root, auth, _| {
                let by = tadoru_core::Acting::cli("test", "test");
                let viewer = tadoru_core::Role::Viewer;
                let bob = auth.create_account(
                    "bob",
                    viewer,
                    None,
                    None,
                    state::Vouch::Host,
                    &by,
                    UnixSeconds::new(1000),
                );
                let (presented, whole) = Presented::generate();
                let row = Token {
                    id: presented.id,
                    verifier: hash_token(&presented.secret),
                    kind: TokenKind::Api,
                    label: None,
                    account: Some(bob.unwrap().unwrap().id),
                    created_at: UnixSeconds::new(1000),
                    expires_at: None,
                    spent_at: None,
                };
                auth.put_token(
                    &row,
                    &tadoru_core::Acting::cli("test", "test"),
                    UnixSeconds::new(1000),
                )
                .unwrap();
                std::fs::write(path(root), format!("{}\n", whole.expose())).unwrap();
                1000
            }),
            (
                "the id of the row and another secret",
                |root, _, written| {
                    let (id, _) = written.expose().split_once('.').expect("a token");
                    std::fs::write(path(root), format!("{id}.0011223344556677\n")).unwrap();
                    1000
                },
            ),
            #[cfg(unix)]
            ("a file at mode 0644", |root, _, _| {
                use std::os::unix::fs::PermissionsExt;
                let widened = std::fs::Permissions::from_mode(0o644);
                std::fs::set_permissions(path(root), widened).unwrap();
                1000
            }),
        ];
        for (case, broken) in cases {
            let (dir, auth) = store();
            let Setup::Written(written) =
                ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap()
            else {
                panic!("a first boot needs a token");
            };
            // The control: the token as a start wrote it.
            assert!(
                usable(dir.path(), &auth, UnixSeconds::new(1000)).unwrap(),
                "{case}"
            );
            let now = broken(dir.path(), &auth, &written);
            assert!(
                !usable(dir.path(), &auth, UnixSeconds::new(now)).unwrap(),
                "{case}"
            );
            let Setup::Written(new) = ensure(dir.path(), &auth, UnixSeconds::new(now)).unwrap()
            else {
                panic!("{case}: ensure kept a token that usable refused");
            };
            assert_ne!(new, written, "{case}");
            assert!(
                usable(dir.path(), &auth, UnixSeconds::new(now)).unwrap(),
                "{case}"
            );
            assert!(matches!(
                ensure(dir.path(), &auth, UnixSeconds::new(now)).unwrap(),
                Setup::Kept
            ));
        }
    }

    /// Setup is needed while no administrator can log in. An operator who can is no
    /// administrator. Once one can, the answer holds `needed` alone.
    #[test]
    fn the_status_follows_the_administrator() {
        let (dir, auth) = store();
        let answer = |now| serde_json::to_value(status(dir.path(), &auth, now).unwrap()).unwrap();
        assert_eq!(
            answer(UnixSeconds::new(1000)),
            serde_json::json!({"needed": true, "token_usable": false})
        );
        ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap();
        assert_eq!(
            answer(UnixSeconds::new(1000)),
            serde_json::json!({"needed": true, "token_usable": true})
        );
        let by = tadoru_core::Acting::cli("test", "test");
        let verifier = Some(crate::testing::verifier());
        auth.create_account(
            "op",
            tadoru_core::Role::Operator,
            None,
            verifier,
            state::Vouch::Host,
            &by,
            UnixSeconds::new(1000),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            answer(UnixSeconds::new(1000)),
            serde_json::json!({"needed": true, "token_usable": true})
        );
        auth.create_account(
            "alice",
            tadoru_core::Role::Admin,
            None,
            verifier,
            state::Vouch::Host,
            &by,
            UnixSeconds::new(1000),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            answer(UnixSeconds::new(1000)),
            serde_json::json!({"needed": false})
        );
    }

    /// Every file under `root`, with its bytes and, on Unix, its mode. Not `state.sqlite-shm`: it is
    /// the shared memory of SQLite, where every reader marks what it reads. The database and its
    /// write-ahead log are in.
    fn every_file(root: &Path) -> Vec<(PathBuf, Vec<u8>, u32)> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap().path();
            if entry.to_string_lossy().ends_with("-shm") {
                continue;
            }
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                std::fs::metadata(&entry).unwrap().permissions().mode()
            };
            #[cfg(not(unix))]
            let mode = 0;
            files.push((entry.clone(), std::fs::read(&entry).unwrap(), mode));
        }
        files.sort();
        files
    }

    /// The status writes nothing, not even for a token that `ensure` would replace.
    #[test]
    fn the_status_writes_nothing() {
        let (dir, auth) = store();
        ensure(dir.path(), &auth, UnixSeconds::new(1000)).unwrap();
        let before = every_file(dir.path());
        let expired = 1000 + LIFETIME;
        let answer = status(dir.path(), &auth, UnixSeconds::new(expired)).unwrap();
        assert_eq!(answer.token_usable, Some(false));
        assert_eq!(every_file(dir.path()), before);
        // The control: a start on the same root writes a new file.
        assert!(matches!(
            ensure(dir.path(), &auth, UnixSeconds::new(expired)).unwrap(),
            Setup::Written(_)
        ));
        assert_ne!(every_file(dir.path()), before);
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
        let by = tadoru_core::Acting::cli("test", "test");

        // An administrator who can log in, so no token.
        auth.create_account(
            "alice",
            tadoru_core::Role::Admin,
            None,
            Some(crate::testing::verifier()),
            state::Vouch::Host,
            &by,
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
        after_a_change(dir.path(), &auth, UnixSeconds::new(200));
        assert!(!path(dir.path()).exists());

        // An administrator with no password is not one who can log in.
        auth.create_account(
            "bob",
            tadoru_core::Role::Admin,
            None,
            None,
            state::Vouch::Host,
            &by,
            UnixSeconds::new(250),
        )
        .unwrap()
        .unwrap();
        after_a_change(dir.path(), &auth, UnixSeconds::new(250));
        assert!(!path(dir.path()).exists(), "alice can still administer");
    }

    /// Removing the account a token acts as takes the token with it, so a start
    /// after that writes a setup token rather than leaving a way in.
    #[test]
    fn removing_the_last_account_leaves_no_way_in() {
        let (dir, auth) = store();
        let by = tadoru_core::Acting::cli("test", "test");
        let alice = auth
            .create_account(
                "alice",
                tadoru_core::Role::Admin,
                None,
                Some(crate::testing::verifier()),
                state::Vouch::Host,
                &by,
                UnixSeconds::new(100),
            )
            .unwrap()
            .unwrap();
        // A second one, so the guard lets the first go.
        auth.create_account(
            "keeper",
            tadoru_core::Role::Admin,
            None,
            Some(crate::testing::verifier()),
            state::Vouch::Host,
            &by,
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
        auth.put_token(
            &Token {
                id: String::from("t1"),
                verifier: String::from("hashed"),
                kind: TokenKind::Api,
                label: None,
                account: Some(alice.id.clone()),
                created_at: UnixSeconds::new(100),
                expires_at: None,
                spent_at: None,
            },
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(100),
        )
        .unwrap();

        assert!(matches!(
            auth.remove_account(&alice.id, state::Vouch::Host, &by, UnixSeconds::new(200))
                .unwrap(),
            state::Removed::Applied(_)
        ));
        assert!(auth.token("t1").unwrap().is_none(), "the token outlived it");

        // The keeper can still administer, so no token.
        assert!(matches!(
            ensure(dir.path(), &auth, UnixSeconds::new(400)).unwrap(),
            Setup::NotNeeded
        ));
    }

    /// Make an administrator with no password, whom the provider let in at 1,000, and count that login or not.
    #[cfg(debug_assertions)]
    fn from_a_provider(auth: &AuthStore, counts: bool) {
        use state::auth::testing::{count_outside, put_outside_identity, put_sign_in_state};
        let by = tadoru_core::Acting::cli("root", "uid 0");
        let now = UnixSeconds::new(1000);
        let role = tadoru_core::Role::Admin;
        let made = auth.create_account("ada", role, None, None, state::Vouch::Host, &by, now);
        let ada = made.unwrap().unwrap();
        let issuer = "https://login.home.example";
        put_sign_in_state(auth, Some(issuer), Some([7; 16]), 30).unwrap();
        put_outside_identity(auth, "link", &ada.id, issuer, Some(now)).unwrap();
        count_outside(auth, counts).unwrap();
    }

    /// The three answers about an administrator of a login provider. With a live login the token goes. Where the server
    /// does not know, the token and its file stay as they are and no new one comes, also in a store that takes no
    /// write. After the days ran out a token comes. Breaks: "not known" writes, removes, or says that setup is needed.
    #[cfg(debug_assertions)]
    #[test]
    fn an_administrator_of_a_provider_decides_about_the_token() {
        let at = UnixSeconds::new(1000);
        let late = UnixSeconds::new(1000 + 30 * 86_400);
        let needed = |dir: &tempfile::TempDir, auth: &AuthStore, now| {
            status(dir.path(), auth, now).unwrap().needed
        };
        let settled =
            |dir: &tempfile::TempDir, auth: &AuthStore, now| ensure(dir.path(), auth, now).unwrap();

        let (dir, auth) = store();
        assert!(matches!(settled(&dir, &auth, at), Setup::Written(_)));
        let written = std::fs::read(path(dir.path())).unwrap();
        from_a_provider(&auth, false);
        assert!(matches!(settled(&dir, &auth, at), Setup::NotKnown));
        assert_eq!(std::fs::read(path(dir.path())).unwrap(), written);
        assert_eq!(auth.tokens().unwrap().len(), 1);
        assert!(!needed(&dir, &auth, at));

        state::auth::testing::count_outside(&auth, true).unwrap();
        assert!(matches!(settled(&dir, &auth, at), Setup::NotNeeded));
        assert!(!path(dir.path()).exists());
        assert!(auth.tokens().unwrap().is_empty());
        assert!(!needed(&dir, &auth, at));

        assert!(needed(&dir, &auth, late));
        assert!(matches!(settled(&dir, &auth, late), Setup::Written(_)));

        // No token is there, and the store takes no write of one.
        let (dir, auth) = store();
        from_a_provider(&auth, false);
        state::auth::testing::break_table(dir.path(), "tokens").unwrap();
        assert!(matches!(settled(&dir, &auth, at), Setup::NotKnown));
        assert!(!needed(&dir, &auth, at));
        assert!(!path(dir.path()).exists());
        state::auth::testing::count_outside(&auth, true).unwrap();
        ensure(dir.path(), &auth, late).unwrap_err();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod settle_tests;
