//! The hooks of the account store, which only a test build and a debug build with the feature
//! `test-support` hold. A build without them has the fallbacks of `auth.rs`, which do nothing.
//!
//! A test of this crate can stop a process after the commit of a delete and before its cut, fail
//! the next cut, and run a hook after the read of the state of a cut. A test of another crate can
//! run a hook where a write of an account command first finds the lock of the file held, through
//! `state_file::testing`, and take the lock of a store through [`testing`].

use std::time::Duration;

use rusqlite::Connection;

/// A test stops a process here, after the commit of a delete and before its cut, as a crash
/// there does: it writes the file that the variable names, and waits to be killed.
#[cfg(test)]
pub(super) const STOP_BEFORE_CUT: &str = "TADORU_TEST_AUTH_STOP_BEFORE_CUT";

#[cfg(test)]
thread_local! {
    /// Whether the next cut on this thread fails, as a cut does on a cause other than a reader,
    /// such as the disk.
    pub(super) static FAIL_NEXT_CUT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// What a test runs in [`super::AuthStore::publish_log_cut`] on this thread, between its read
    /// of the state of the cut and its set of the gauge.
    pub(super) static AFTER_PUBLISH_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The read of the state of a cut in [`super::AuthStore::publish_log_cut`] is done: the hook of a
/// test runs, once.
#[cfg(test)]
pub(super) fn after_publish_read() {
    AFTER_PUBLISH_READ.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
}

/// Outside the tests of this crate, nothing runs after the read of a publication.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn after_publish_read() {}

/// A delete committed and its cut has not run: where [`STOP_BEFORE_CUT`] names a file, the process
/// writes it and waits to be killed, as a crash there leaves the file.
#[cfg(test)]
pub(super) fn stop_before_cut() {
    if let Some(reached) = std::env::var_os(STOP_BEFORE_CUT) {
        let _ = std::fs::write(reached, "");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }
}

/// Outside the tests of this crate, no process stops before a cut.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn stop_before_cut() {}

/// Whether a test asked the next cut on this thread to fail, once.
#[cfg(test)]
pub(super) fn cut_fails() -> bool {
    FAIL_NEXT_CUT.with(|fail| fail.replace(false))
}

/// Outside the tests of this crate, no cut fails for a test.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn cut_fails() -> bool {
    false
}

/// Before the begin of a write of an account command on `connection`, which waits up to `wait`:
/// the watch of `state_file::testing`, which runs the hook of a test at the first busy answer. It
/// says whether it put its handler in place.
pub(super) fn watch_busy(connection: &mut Connection, wait: Duration) -> bool {
    crate::state_file::testing::hooks::watch_busy(connection, wait)
}

/// After the write: the busy timeout of `wait` again, where [`watch_busy`] put its handler in
/// place.
pub(super) fn unwatch_busy(connection: &mut Connection, watched: bool, wait: Duration) {
    crate::state_file::testing::hooks::unwatch_busy(connection, watched, wait);
}

/// Store `factor` for the account `account` in place of the one that it has, with no proof and no first code.
///
/// # Errors
///
/// The errors of the store.
pub fn put_second_factor(
    store: &super::AuthStore,
    account: &str,
    factor: &super::SecondFactor,
) -> Result<(), crate::StoreError> {
    store.write(
        |transaction| {
            transaction
                .execute(
                    "INSERT OR REPLACE INTO second_factors
                         (account, id, sealed, confirmed_at, last_step, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        account,
                        factor.id.0,
                        factor.sealed.0,
                        factor.confirmed_at.map(tadoru_core::UnixSeconds::value),
                        factor.last_step.value(),
                        factor.created_at.value(),
                    ],
                )
                .map(drop)
                .map_err(|error| {
                    crate::StoreError::failed("writing a second factor of a test", &error)
                })
        },
        |()| false,
    )
}

/// Store a recovery code that is not used yet for the account `account`, whose second factor is on.
///
/// # Errors
///
/// The errors of the store.
pub fn put_recovery_code(
    store: &super::AuthStore,
    account: &str,
    code: &tadoru_core::totp::RecoveryCode,
) -> Result<(), crate::StoreError> {
    let verifier = super::recovery_verifier(code);
    store.write(
        |transaction| {
            transaction
                .execute(
                    "INSERT INTO recovery_codes (account, verifier) VALUES (?1, ?2)",
                    rusqlite::params![account, verifier],
                )
                .map(drop)
                .map_err(|error| crate::StoreError::failed("writing a code of a test", &error))
        },
        |()| false,
    )
}

/// Store a second factor for `account` whose seal opens with no key. It is on where `confirmed` has a time, and
/// else a seed that waits for its first code.
///
/// # Errors
///
/// The errors of the store.
pub fn put_closed_factor(
    store: &super::AuthStore,
    account: &str,
    confirmed: Option<tadoru_core::UnixSeconds>,
) -> Result<(), crate::StoreError> {
    let factor = super::SecondFactor {
        id: super::FactorId([7; 16]),
        sealed: super::SealedSeed([1; super::SealedSeed::LEN]),
        confirmed_at: confirmed,
        last_step: tadoru_core::totp::TotpStep::new(0),
        created_at: tadoru_core::UnixSeconds::new(1),
    };
    put_second_factor(store, account, &factor)
}

/// Count the logins from outside in `store`, or stop, as the start of a server does after it compared the settings of
/// the provider.
///
/// # Errors
///
/// Where a statement of the store runs.
pub fn count_outside(store: &super::AuthStore, counts: bool) -> Result<(), crate::StoreError> {
    super::outside::live::count_on(&store.locked(), counts)
        .map_err(|error| crate::StoreError::failed("turning the logins of a test on", &error))
}

/// Store the settings of the login provider that counts: its `issuer`, the `mark` of now, and how many days a login
/// gives rights.
///
/// # Errors
///
/// The errors of the store.
pub fn put_sign_in_state(
    store: &super::AuthStore,
    issuer: Option<&str>,
    mark: Option<[u8; 16]>,
    days: u32,
) -> Result<(), crate::StoreError> {
    store.write(
        |transaction| {
            transaction
                .execute(
                    "INSERT OR REPLACE INTO sign_in_state (one, mark, settings, issuer, login_days)
                     VALUES (1, ?1, zeroblob(32), ?2, ?3)",
                    rusqlite::params![mark, issuer, days],
                )
                .map(drop)
                .map_err(|error| {
                    crate::StoreError::failed("writing the settings of a test", &error)
                })
        },
        |()| false,
    )
}

/// Store the person of `issuer` that `account` is, with the time of the last login there. The link has the id
/// `link`, and a second call changes it.
///
/// # Errors
///
/// The errors of the store.
pub fn put_outside_identity(
    store: &super::AuthStore,
    link: &str,
    account: &str,
    issuer: &str,
    login_at: Option<tadoru_core::UnixSeconds>,
) -> Result<(), crate::StoreError> {
    store.write(
        |transaction| {
            transaction
                .execute(
                    "INSERT INTO outside_identities
                         (id, source, issuer, subject, account, login_at, answer)
                     VALUES (?1, 'oidc', ?2, ?1, ?3, ?4, 0)
                     ON CONFLICT (id) DO UPDATE SET
                         issuer = excluded.issuer, account = excluded.account, login_at = excluded.login_at",
                    rusqlite::params![
                        link,
                        issuer,
                        account,
                        login_at.map(tadoru_core::UnixSeconds::value)
                    ],
                )
                .map(drop)
                .map_err(|error| crate::StoreError::failed("writing a link of a test", &error))
        },
        |()| false,
    )
}

/// Give the person of the link `link` the group `group`, as a login does whose provider has a line of the map for it.
///
/// # Errors
///
/// The errors of the store.
pub fn put_outside_group(
    store: &super::AuthStore,
    link: &str,
    group: &str,
) -> Result<(), crate::StoreError> {
    let failed = |error| crate::StoreError::failed("writing a group of a test", &error);
    store.write(
        |transaction| {
            transaction
                .execute(
                    "INSERT INTO group_map (source, issuer, remote, account_group)
                     SELECT source, issuer, ?2, ?2 FROM outside_identities WHERE id = ?1",
                    [link, group],
                )
                .map_err(failed)?;
            transaction
                .execute(
                    "INSERT INTO outside_members VALUES (?1, last_insert_rowid())",
                    [link],
                )
                .map(drop)
                .map_err(failed)
        },
        |()| false,
    )
}

/// What the tests of another crate need of the account store. Only the feature `test-support`
/// builds it, and only in a build with debug assertions.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub mod testing {
    pub use super::{
        count_outside, put_closed_factor, put_outside_group, put_outside_identity,
        put_recovery_code, put_second_factor, put_sign_in_state,
    };
    // The two that open the state file with a connection of their own are with the open of the
    // state file, the one module that names the file.
    pub use crate::state_file::testing::{WriteHeld, break_table, hold_writes, mend_table};

    /// The lock of a store, held by a test as a long write or a cut of the log holds it.
    #[derive(Debug)]
    pub struct Held<'a> {
        _taken: crate::part_lock::Taken<'a>,
    }

    /// Take the lock of `store` and hold it until the answer is dropped, so every call of the store
    /// waits, as it does behind a write that waits for the disk.
    pub fn hold(store: &super::super::AuthStore) -> Held<'_> {
        Held {
            _taken: store.locked(),
        }
    }

    /// Whether a call of `store` holds its lock now, such as a write that waits for another writer.
    pub fn busy(store: &super::super::AuthStore) -> bool {
        store.connection.try_take().is_none()
    }
}
