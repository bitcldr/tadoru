//! `auth.sqlite`: the accounts, and what proves one.
//!
//! The whole account lives here: the name, the role, the password verifier, the
//! tokens and the sessions (ADR-021). Those parts have one lifecycle, so a create,
//! a rename, a delete, a backup and a restore treat them together. An earlier
//! design kept the name and the role in `users.toml` and the rest here, and that
//! split one object across two consistency boundaries: nothing could change both
//! in one transaction, a rename disconnected a credential, and a restore of one
//! half moved authority between installations.
//!
//! Secrets are still never configuration (ADR-012). What changed is which side the
//! identity is on, not whether a verifier may sit in a file somebody edits.
//!
//! One writer. `synchronous=FULL`, because a lost write here is an account change
//! that appeared to work and did not.
//!
//! This file is the schema and the reading and writing of it.
//! `10-auth-tokens.md` owns what the values mean: how a password becomes a
//! verifier, how a setup token is minted and spent, and what a session is worth.
//!
//! See `docs/03-config-store-and-api/08-state-stores.md`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use tadoru_core::Role;

use crate::error::StoreError;
use crate::open::{Durability, Freed, Migration, open_as};

/// The file name inside the state root.
pub const FILE: &str = "auth.sqlite";

// There is no `totp_seed` column here. Phase 16 builds two-factor login
// (`16-authn-authz/00-phase.md`), and a column nothing reads or writes is a shape that
// phase has to guess right without a single caller to check it against. It arrives with
// the code that uses it. Found by review.

/// How many bytes of randomness an account identifier carries.
///
/// Eight, in hexadecimal, so sixteen characters. It is not a secret: it names a row
/// and it is in a log line. What it must be is unique and never reused, and eight
/// random bytes are that for as many accounts as a homelab will ever have.
const ACCOUNT_ID_BYTES: usize = 8;

/// How many identifiers to try before giving up.
///
/// One is enough at this scale. The loop exists so that a collision is a retry rather
/// than a wrong answer.
const IDENTIFIER_TRIES: usize = 8;

/// Whether this failure is the accounts table's own primary key.
fn taken_identifier(error: &rusqlite::Error) -> bool {
    let text = error.to_string();
    text.contains("UNIQUE") && text.contains("accounts.id")
}

/// Whether this failure is the name another account already has.
///
/// A name collision is the caller's mistake and not a broken database, so it is a
/// refusal rather than a failure. Reported as a failure, it reached the API as a 500
/// and sent an operator looking for the wrong problem. Found by review.
fn taken_name(error: &rusqlite::Error) -> bool {
    let text = error.to_string();
    text.contains("UNIQUE") && text.contains("accounts.name")
}

/// What a caller is told about a name another account has.
const TAKEN_NAME: &str = "another account already has that name";

/// The longest name, verifier or identifier this store accepts.
///
/// These arrive from a caller, so the size is theirs to choose and the bound is
/// ours. A verifier is a hundred characters or so; a token identifier is shorter.
///
/// Past it, the call is **refused** rather than cut. The control store cuts its
/// text, because a summary is a note and losing the end of one beats losing the
/// record that something happened. Nothing here is a note: a user name that was
/// cut aliases two users onto one row, and a verifier that was cut is a
/// credential nobody can present. Found by review.
pub const MAX_TEXT: usize = 1024;

/// Every migration, in order. Append only; never edit one that has shipped.
///
/// Nothing shipped yet, so version 1 is the schema as it stands. Three prerelease
/// migrations used to walk from a `credentials` table to this one, and every state root
/// that ran them was a development root. Keeping them meant keeping the shape of a
/// table nobody has, and a reader had to read three versions to learn one. Found by
/// review. From the first release on, this list only grows.
///
/// A state root written by one of those builds records version 3, and this build
/// refuses to open it, naming both versions. Deleting `auth.sqlite` is the way on:
/// a start with no account writes a setup token (ADR-008).
pub(crate) const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    statements: "
        -- The whole account in one place: who somebody is, what they may do, and
        -- what proves it (ADR-021). The role used to live in a `users.toml`, and that
        -- split one object across two consistency boundaries: a rename disconnected
        -- a credential, a delete waited for a later pass to finish it, and a
        -- restore of one half moved authority between installations.
        CREATE TABLE accounts (
            -- Immutable, and never reused. The name cannot be the key: a name can
            -- be renamed and a name can come back, and either one binds an old
            -- credential to a different person. Found by review.
            id          TEXT    PRIMARY KEY,
            -- What somebody types to log in. Unique, and the rule for what it may
            -- hold is in `tadoru_core::account`.
            name        TEXT    NOT NULL UNIQUE,
            -- Read back into a type, so a role this build does not know is a
            -- refusal rather than a guess at the least privileged.
            role        TEXT    NOT NULL,
            display     TEXT,
            -- Null until the account has a password. An account without one exists
            -- and cannot log in, which is what an administrator adding somebody
            -- leaves behind until that person sets one.
            --
            -- The verifier, not the password. `10-auth-tokens.md` says which
            -- algorithm writes it, and the string carries its own parameters so
            -- that changing them does not need a migration.
            verifier    TEXT,
            created_at  INTEGER NOT NULL,
            updated_at  INTEGER NOT NULL
        ) STRICT;

        -- Tokens that stand in for a password: the one-time setup token (ADR-008)
        -- and the API tokens that follow it. The token itself is not here, only what
        -- proves one: a caller presenting a token is checked against `verifier`, the
        -- same way a password is.
        CREATE TABLE tokens (
            id          TEXT    PRIMARY KEY,
            verifier    TEXT    NOT NULL,
            -- What it is for: `setup` for the first-boot token, `api` for the
            -- rest. Read back into a type, so a label this build does not know
            -- is a refusal rather than a default.
            kind        TEXT    NOT NULL,
            -- What it is for, in the operator's words. Somebody deciding which token
            -- to revoke reads this. Without it the list is a column of identifiers
            -- and a date. Null for the setup token, which is for one thing.
            label       TEXT,
            -- Who it acts as, by identifier rather than by name: a rename keeps the
            -- token working, and a name that comes back inherits nothing. Null for
            -- the setup token, which acts as nobody and can only create the first
            -- account that can administer.
            account     TEXT,
            created_at  INTEGER NOT NULL,
            -- When it stops working, or null for a token that does not expire.
            -- An API token that never expires is a deliberate choice
            -- (`10-auth-tokens.md`), and a setup token always has one.
            expires_at  INTEGER,
            -- When it was used up. A setup token is spent once. An API token is
            -- never spent, and this stays null for it.
            spent_at    INTEGER,
            -- What each kind is. A setup token acts as nobody and always expires,
            -- because one that lived for ever would be a way in that nothing
            -- closes (ADR-008). An API token always acts as somebody, because a
            -- token that acts as nobody can do nothing. Enforced here rather than
            -- in the code that writes it, so no caller can leave it out.
            -- Found by review.
            -- The last line is not a loophole. A newer build can add a kind with
            -- rules of its own, and this build must be able to hold that row and
            -- refuse to read it, which is the same rule as refusing a newer schema
            -- version. What it must not do is quietly accept a **known** kind that
            -- breaks the rules above.
            CHECK (
                (kind = 'setup' AND account IS NULL AND expires_at IS NOT NULL)
                OR (kind = 'api' AND account IS NOT NULL)
                OR kind NOT IN ('setup', 'api')
            ),
            -- A token cannot name an account that does not exist, and it goes when
            -- the account does. Without this a token written while an account was
            -- being removed outlives it. Found by review.
            FOREIGN KEY (account) REFERENCES accounts (id) ON DELETE CASCADE
        ) STRICT;

        CREATE INDEX tokens_by_owner ON tokens (account);

        -- A logged-in browser. A program sends a token on every request and needs
        -- none of this. A browser sends a cookie, and a cookie is sent whether or not
        -- the page meant to send it. So a session carries a second value that only a
        -- page which read it can send back, which is what stops another site from
        -- making a request in this account's name (`10-auth-tokens.md`).
        CREATE TABLE sessions (
            -- Public. It is in the cookie and it is what finds the row.
            id          TEXT    PRIMARY KEY,
            -- What the rest of the cookie is checked against. Never the cookie.
            verifier    TEXT    NOT NULL,
            account     TEXT    NOT NULL,
            -- The value a page echoes in a header. Compared in constant time, the
            -- same as any other secret.
            csrf        TEXT    NOT NULL,
            created_at  INTEGER NOT NULL,
            -- A session always expires. A browser tab left open for a month is
            -- not consent to stay logged in for a month.
            expires_at  INTEGER NOT NULL,

            -- A session cannot name an account that does not exist, and it goes when
            -- the account does. So changing a password is not enough to end other
            -- sessions, and removing the account is. A session is node-local, so this
            -- delete happens on each node as it applies the command that carries the
            -- removal (ADR-023).
            FOREIGN KEY (account) REFERENCES accounts (id) ON DELETE CASCADE
        ) STRICT;

        CREATE INDEX sessions_by_owner ON sessions (account);
        CREATE INDEX sessions_by_expiry ON sessions (expires_at);

        -- What was done to an account, and by whom. The role used to be
        -- configuration, so a role change was a revision in the generation history
        -- and the audit came free. An account is not configuration now, so the
        -- record lives with the object it describes (ADR-021), the same way the
        -- query log records its own redactions.
        --
        -- Append only. Nothing deletes from this table, and a deleted account leaves
        -- its history behind: what happened is what happened, and a row that
        -- disappears with the account cannot answer who removed that account.
        CREATE TABLE account_changes (
            at          INTEGER NOT NULL,
            -- The account that made the change, by identifier, or a word for the
            -- ones nobody is logged in for: `setup` for the first account, `cli` for
            -- the command line.
            actor       TEXT    NOT NULL,
            -- The name that actor had at the time. The identifier is what does not
            -- move, and this is what a person reading the history recognises.
            actor_name  TEXT    NOT NULL,
            -- What was done: `create`, `rename`, `role`, `display`, `password`,
            -- `delete`. Text rather than a type, because this table is read by a
            -- person and appended to by one place.
            action      TEXT    NOT NULL,
            -- Which account it was done to, by identifier.
            account     TEXT    NOT NULL,
            -- The name at the time, so a reader does not have to join a row that may
            -- be gone.
            name        TEXT    NOT NULL,
            -- What changed, in a few words. No secret ever goes here.
            detail      TEXT
        ) STRICT;

        CREATE INDEX account_changes_by_time ON account_changes (at);
    ",
}];

/// What a token is for.
///
/// An enum rather than a string, so a caller cannot invent a kind and a row this
/// build does not understand is a refusal rather than something taken for one of
/// these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// The one-time token a first boot writes, which can only be used to create
    /// the first real credential (ADR-008).
    Setup,
    /// A token that stands in for a user, for a script or a client.
    Api,
}

impl TokenKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Api => "api",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            "setup" => Some(Self::Setup),
            "api" => Some(Self::Api),
            _ => None,
        }
    }
}

/// A token as it is stored: what proves it, what it is for, and its lifetime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub id: String,
    /// What a presented token is checked against. Never the token itself.
    pub verifier: String,
    pub kind: TokenKind,
    /// What it is for, in the words of whoever made it.
    pub label: Option<String>,
    /// Which account it acts as, by identifier, or `None` for the setup token,
    /// which acts as nobody.
    pub account: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub spent_at: Option<i64>,
}

impl Token {
    /// Whether this token can still be presented, at this moment.
    ///
    /// Spent or expired is not usable. Both are checked here rather than by each
    /// caller, because a caller that forgets one accepts a token that should be
    /// dead.
    pub fn usable_at(&self, now: i64) -> bool {
        self.spent_at.is_none() && self.expires_at.is_none_or(|expiry| now < expiry)
    }
}

/// A logged-in browser.
///
/// `id` is public and in the cookie. `verifier` is what the rest of the cookie is
/// checked against, and `csrf` is the value a page has to echo, which a request
/// from another site cannot read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub verifier: String,
    /// Which account it belongs to, by identifier.
    pub account: String,
    pub csrf: String,
    pub created_at: i64,
    pub expires_at: i64,
}

impl Session {
    /// Whether this session can still be presented, at this moment.
    pub fn usable_at(&self, now: i64) -> bool {
        now < self.expires_at
    }
}

/// One account, whole.
///
/// The identity and what proves it in one row, because they have one lifecycle
/// (ADR-021). `verifier` is `None` for an account that exists and cannot log in,
/// which is what an administrator adding somebody leaves behind until that person
/// sets a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Immutable, and never reused. Tokens and sessions hang off this rather than
    /// off the name, so a rename keeps them and a name that comes back does not
    /// inherit them.
    pub id: String,
    pub name: String,
    pub role: Role,
    pub display: Option<String>,
    /// What a presented password is checked against, or `None` for an account with
    /// no password yet.
    pub verifier: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Account {
    /// Whether this account can be logged into at all.
    ///
    /// A verifier has to be there **and** be one a password can be checked against. A
    /// row holding a damaged verifier used to answer yes, so the last administrator who
    /// could really log in was allowed to step down and no setup token was written: a
    /// server nobody could administer and nothing said so. Found by review.
    pub fn can_log_in(&self) -> bool {
        self.verifier
            .as_deref()
            .is_some_and(tadoru_core::verifier_is_usable)
    }
}

/// What to change about an account. Anything left out is left alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Change {
    pub name: Option<String>,
    pub role: Option<Role>,
    /// `Some(None)` clears the display name, and `None` leaves it alone.
    pub display: Option<Option<String>>,
}

/// Who is making a change, for the audit row.
///
/// The name as well as the identifier. The identifier is what does not move, and the
/// name is what a person reading the history recognises, so the row carries both
/// rather than making a reader join a row that may be gone. Found by review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub id: String,
    pub name: String,
}

impl Actor {
    /// The actor for a change nobody is logged in for.
    pub fn nobody(what: &str) -> Self {
        Self {
            id: what.to_string(),
            name: what.to_string(),
        }
    }
}

/// What `change_account` did.
///
/// One outcome type per operation, rather than one shared list of everything that can
/// go wrong with an account. A shared list makes every caller handle what cannot happen
/// to it: a removal had to answer about a name being taken, and a password change about
/// the last administrator. A caller that has to write an arm for an unreachable state
/// writes a guess there (ADR-011: make invalid states unrepresentable). Found by review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changed {
    /// It happened, and this is the account after the change.
    Applied(Account),
    /// There is no such account.
    Missing,
    /// It is the last account that can administer and log in, so its role stays.
    LastAdministrator,
    /// The new name belongs to somebody else.
    NameTaken,
}

/// What `remove_account` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removed {
    /// It is gone, and this is the account that was removed.
    Applied(Account),
    /// There is no such account.
    Missing,
    /// It is the last account that can administer and log in, so it stays.
    LastAdministrator,
}

/// What redeeming a setup token did.
///
/// Two outcomes rather than one account, because a caller that logs "the first
/// administrator was created" after a password was set says something untrue. Found
/// by review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetUp {
    /// There was no administrator, so this is the first account.
    Created(Account),
    /// An administrator nobody could log in as has a password again. The same
    /// account, with its identifier and its history.
    Mended(Account),
}

impl SetUp {
    /// The account either way, for whoever answers the caller with it.
    pub fn account(&self) -> &Account {
        match self {
            Self::Created(account) | Self::Mended(account) => account,
        }
    }

    /// The account, taken.
    pub fn into_account(self) -> Account {
        match self {
            Self::Created(account) | Self::Mended(account) => account,
        }
    }
}

/// What `set_password` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replaced {
    /// The verifier is the new one, and that account's sessions are over.
    Applied,
    /// There is no such account.
    Missing,
    /// The verifier is not the one the caller checked against, so somebody else
    /// changed the password first.
    Moved,
}

/// Something that was done to an account.
///
/// The audit of the accounts, which used to come free from the generation history
/// when a role was configuration (ADR-021).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountChange {
    pub at: i64,
    /// Who did it: an account identifier, or `setup` or `cli`.
    pub actor: String,
    /// The name that actor had at the time, for a reader.
    pub actor_name: String,
    /// `create`, `rename`, `role`, `display`, `password` or `delete`.
    pub action: String,
    /// Which account it was done to.
    pub account: String,
    /// The name at the time, so a reader does not have to join a row that may be
    /// gone.
    pub name: String,
    pub detail: Option<String>,
}

impl AccountChange {
    /// The actors for the changes nobody is logged in for.
    pub const SETUP: &'static str = "setup";
    pub const CLI: &'static str = "cli";
}

/// The accounts, and what proves one: verifiers, tokens, sessions.
///
/// # No full `VACUUM`
///
/// `account_changes` has no `INTEGER PRIMARY KEY`, and `GET /api/accounts/history` hands out its
/// `rowid` as `seq`, which a client holds as a cursor. A full `VACUUM` may number the rows of such
/// a table again, so nothing runs one on this store in place (only the telemetry store does).
/// `auto_vacuum = INCREMENTAL` moves pages and keeps every `rowid`, and the online backup copies
/// the pages as they are. `tadoru rewrite`, with the server stopped, copies the file with `VACUUM
/// INTO`, which keeps every `rowid` in the bundled SQLite, and it compares each row of the copy
/// with its `rowid` to the source before the copy takes the name of the store, so a SQLite that
/// numbers the rows again makes it refuse (ADR-330). A change that runs a full `VACUUM` in place
/// here first gives `account_changes` an `INTEGER PRIMARY KEY` of its own. No code deletes a row of the history, so while the store runs
/// a `seq` never moves and is never handed out twice. A restore of an older backup puts the whole
/// file back: the history is then the archive's, later changes take the numbers after it, and a
/// reader starts again at the first page. A `seq` is a cursor of one server, as each node writes
/// its own `auth.sqlite` (ADR-023).
#[derive(Debug)]
pub struct AuthStore {
    connection: Mutex<Connection>,
    path: PathBuf,
    /// Why the write-ahead log holds frames that the last cut of this store could not take, or
    /// `None` after a cut (ADR-328 points 2 and 3). The gauge [`names::LOG_CUT_PENDING`] follows
    /// it.
    pending: Mutex<Option<String>>,
}

/// The names of the metrics of this store.
pub mod names {
    /// 1 while the write-ahead log of `auth.sqlite` holds frames that the last cut of this
    /// process could not take, and 0 after a cut (ADR-328 point 3).
    pub const LOG_CUT_PENDING: &str = "dns_auth_log_cut_pending";
}

/// What a cut of the write-ahead log of `auth.sqlite` did (ADR-328).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogCut {
    /// Nothing was owed and the log was empty, so nothing ran.
    Clean,
    /// The log was folded into the file and emptied.
    Cut,
    /// A reader, another writer or a failure kept frames in the log, and why. The next cut tries
    /// again.
    Pending(String),
}

/// A test stops a process here, after the commit of a delete and before its cut, as a crash
/// there does: it writes the file that the variable names, and waits to be killed.
#[cfg(test)]
const STOP_BEFORE_CUT: &str = "TADORU_TEST_AUTH_STOP_BEFORE_CUT";

#[cfg(test)]
thread_local! {
    /// Whether the next cut on this thread fails, as a cut does on a cause other than a reader,
    /// such as the disk.
    static FAIL_NEXT_CUT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// What a test runs in [`AuthStore::publish_log_cut`] on this thread, between its read of the
    /// state of the cut and its set of the gauge.
    static AFTER_PUBLISH_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Set the gauge [`names::LOG_CUT_PENDING`] to `pending`, the state of the cut, read under its
/// lock.
fn gauge_of(pending: &Option<String>) {
    metrics::gauge!(names::LOG_CUT_PENDING).set(if pending.is_some() { 1.0 } else { 0.0 });
}

/// The most that `auth.sqlite-wal` keeps on the disk after SQLite resets it, in bytes (ADR-328
/// point 9): a log that a long reader let grow goes back to this, even where a cut never ends.
pub const LOG_LIMIT: i64 = 1024 * 1024;

impl AuthStore {
    /// Open it under the state root, creating and migrating as needed.
    pub fn open(state_root: &Path) -> Result<Self, StoreError> {
        let path = state_root.join(FILE);
        // ON: the cells that a delete drops and the pages that it frees hold zeros, so no
        // verifier of a removed account or an old password stays in them (ADR-328).
        let connection = open_as(&path, Durability::Flush, Freed::Zeroed, MIGRATIONS)?;
        // A log that a long reader let grow goes back to this at its next reset (ADR-328 point 9).
        let limit: i64 = connection
            .query_row(
                &format!("PRAGMA journal_size_limit = {LOG_LIMIT}"),
                [],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        if limit != LOG_LIMIT {
            return Err(StoreError::Unopenable {
                path: path.clone(),
                problem: format!("would not bound its write-ahead log, and reports {limit}"),
            });
        }
        // Per connection, not per database: SQLite defaults it off, so the
        // reference in `tokens` does nothing without this.
        connection
            .pragma_update(None, "foreign_keys", true)
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        // A version number is not enough on its own here. This build's version 1 is the
        // accounts, and a prerelease build's version 1 was a `credentials` table, so the
        // migration runner sees nothing to do and every later call fails with "no such
        // table". Asking the database what it holds is the check that catches all of
        // those states at the door. Every table, not only the accounts: a database with
        // the accounts and no sessions opens and then fails at the first login. Found by
        // review, twice.
        for table in ["accounts", "tokens", "sessions", "account_changes"] {
            let found: Option<String> = connection
                .query_row(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| StoreError::unopenable(&path, &error))?;
            if found.is_none() {
                return Err(StoreError::unopenable(
                    &path,
                    &format!(
                        "this database has no {table} table, so a build this one cannot \
                         read wrote it. There is no release to migrate from: delete the \
                         file, and a start with no account writes a one-time setup token"
                    ),
                ));
            }
        }
        Ok(Self {
            connection: Mutex::new(connection),
            path,
            pending: Mutex::new(None),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Cut the write-ahead log where a cut is owed or the log holds frames, whoever wrote them: the
    /// retry of the server, at its start and every minute (ADR-328 point 2). It never waits for a
    /// reader.
    pub fn cut_log(&self) -> LogCut {
        let connection = self.locked();
        if self.log_cut_pending().is_none() && log_bytes(&self.path) == 0 {
            metrics::gauge!(names::LOG_CUT_PENDING).set(0.0);
            return LogCut::Clean;
        }
        self.cut(&connection)
    }

    /// Set the gauge [`names::LOG_CUT_PENDING`] to what the last cut of this store left: for a
    /// recorder of metrics installed after that cut (AZ-A-008).
    pub fn publish_log_cut(&self) {
        // The lock of the state is held through the set of the gauge, as a cut holds it, so a cut
        // between the read and the set cannot be written over (AZ-R2-001).
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(test)]
        AFTER_PUBLISH_READ.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        gauge_of(&pending);
    }

    /// Why the last cut of this store left frames in the write-ahead log, or `None` where it
    /// ended.
    pub fn log_cut_pending(&self) -> Option<String> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Cut the write-ahead log on `connection`, the connection of this store under its lock, after
    /// a commit that deleted a row or replaced a verifier (ADR-328 point 1). The commit stands
    /// whatever the cut does: a cut that does not end marks the cut pending, and logs it once.
    fn cut(&self, connection: &Connection) -> LogCut {
        #[cfg(test)]
        if let Some(reached) = std::env::var_os(STOP_BEFORE_CUT) {
            let _ = std::fs::write(reached, "");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        }
        let cut = checkpoint(connection, &self.path);
        let now = match &cut {
            LogCut::Pending(problem) => Some(problem.clone()),
            LogCut::Cut | LogCut::Clean => None,
        };
        // The state and its gauge change under one hold of the lock (AZ-R2-001).
        let was = {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let was = std::mem::replace(&mut *pending, now.clone());
            gauge_of(&pending);
            was
        };
        match (was, now) {
            // The line says that the log was not cut, and not that it holds a deleted row: a
            // login leaves frames too (AZ-002).
            (None, Some(problem)) => tracing::warn!(
                path = %self.path.display(),
                %problem,
                "the write-ahead log of auth.sqlite could not be cut, so it can keep older copies \
                 of the rows that changed. The server retries every minute"
            ),
            (Some(_), None) => tracing::info!(
                path = %self.path.display(),
                "the write-ahead log of auth.sqlite is cut"
            ),
            _ => {}
        }
        cut
    }

    /// Make an account, with its audit row, in one transaction.
    ///
    /// The identifier is generated here rather than taken from the caller. It is what
    /// tokens and sessions hang off, so a caller that could choose it could hand a new
    /// account the tokens of an old one.
    ///
    /// `verifier` is `None` for an account that cannot log in yet, which is what an
    /// administrator adding somebody leaves behind until that person sets a password.
    ///
    /// One call rather than a create and then a write for each field. Every mutation
    /// this store exposes keeps its invariants and writes its own history, because two
    /// ways to change an account are two ways to leave one half changed. Found by
    /// review.
    pub fn create_account(
        &self,
        name: &str,
        role: Role,
        display: Option<&str>,
        verifier: Option<&str>,
        by: &Actor,
        now: i64,
    ) -> Result<Account, StoreError> {
        allowed_name(name)?;
        if let Some(display) = display {
            allowed_display(display)?;
        }
        if let Some(verifier) = verifier {
            short_enough("verifier", verifier)?;
        }

        let mut connection = self.locked();
        // Retried on an identifier that is taken, so a collision is not reported as a
        // name that is taken. Two random identifiers colliding does not happen at this
        // scale, and answering the wrong question when it does is the kind of defect
        // nobody finds. Found by review.
        for _ in 0..IDENTIFIER_TRIES {
            let account = Account {
                id: tadoru_core::Secret::generate(ACCOUNT_ID_BYTES)
                    .expose()
                    .to_string(),
                name: name.to_string(),
                role,
                display: display.map(ToString::to_string),
                verifier: verifier.map(ToString::to_string),
                created_at: now,
                updated_at: now,
            };
            let transaction = connection
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|error| StoreError::failed("making an account", &error))?;
            match transaction.execute(
                "INSERT INTO accounts
                     (id, name, role, display, verifier, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![
                    account.id,
                    account.name,
                    account.role.label(),
                    account.display,
                    account.verifier,
                    now
                ],
            ) {
                Ok(_) => {}
                Err(error) if taken_identifier(&error) => continue,
                Err(error) if taken_name(&error) => return Err(StoreError::refused(&TAKEN_NAME)),
                Err(error) => return Err(StoreError::failed("making an account", &error)),
            }
            write_change(
                &transaction,
                &AccountChange {
                    at: now,
                    actor: by.id.clone(),
                    actor_name: by.name.clone(),
                    action: String::from("create"),
                    account: account.id.clone(),
                    name: account.name.clone(),
                    detail: Some(role.label().to_string()),
                },
            )?;
            transaction
                .commit()
                .map_err(|error| StoreError::failed("making an account", &error))?;
            return Ok(account);
        }
        Err(StoreError::failed(
            "making an account",
            &"every identifier this tried was already taken, which means the random \
              source is broken",
        ))
    }

    /// One account, by identifier.
    pub fn account(&self, id: &str) -> Result<Option<Account>, StoreError> {
        let connection = self.locked();
        connection
            .query_row(
                "SELECT id, name, role, display, verifier, created_at, updated_at
                 FROM accounts WHERE id = ?1",
                params![id],
                read_account,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading an account", &error))?
            .transpose()
    }

    /// One account, by the name somebody types to log in.
    pub fn account_named(&self, name: &str) -> Result<Option<Account>, StoreError> {
        let connection = self.locked();
        connection
            .query_row(
                "SELECT id, name, role, display, verifier, created_at, updated_at
                 FROM accounts WHERE name = ?1",
                params![name],
                read_account,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading an account", &error))?
            .transpose()
    }

    /// Every account, by name.
    pub fn accounts(&self) -> Result<Vec<Account>, StoreError> {
        let connection = self.locked();
        let mut statement = connection
            .prepare(
                "SELECT id, name, role, display, verifier, created_at, updated_at
                 FROM accounts ORDER BY name",
            )
            .map_err(|error| StoreError::failed("listing the accounts", &error))?;
        let rows = statement
            .query_map([], read_account)
            .map_err(|error| StoreError::failed("listing the accounts", &error))?;

        let mut accounts = Vec::new();
        for row in rows {
            accounts
                .push(row.map_err(|error| StoreError::failed("listing the accounts", &error))??);
        }
        Ok(accounts)
    }

    /// What was done to the accounts, newest first.
    ///
    /// The order of the writes: see [`AuthStore::account_changes_page`].
    pub fn account_changes(&self, limit: usize) -> Result<Vec<AccountChange>, StoreError> {
        Ok(self
            .account_changes_page(None, limit)?
            .into_iter()
            .map(|(_, change)| change)
            .collect())
    }

    /// One page of what was done to the accounts, newest first, each change with its `seq`.
    ///
    /// `seq` is the `rowid` of the row, and the order is `rowid DESC`, which is the order of the
    /// writes. `before` keeps the rows with a smaller `seq`, so the next page takes the smallest
    /// `seq` of this one. A row written after a read has a larger `seq` than any row on it and
    /// moves none of the older pages.
    ///
    /// `limit` is capped at [`crate::MAX_AUDIT_ROWS`], which is the cap the command audit
    /// already applies for the same reason: a number past `i64` wraps into a negative one
    /// on the way into SQLite, and `LIMIT -1` is every row. Found by review, which saw
    /// the cast here without the clamp beside it. A `before` past `i64` is no `rowid`, so it
    /// keeps every row.
    pub fn account_changes_page(
        &self,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, AccountChange)>, StoreError> {
        let limit = i64::try_from(limit.min(crate::MAX_AUDIT_ROWS)).unwrap_or(i64::MAX);
        let before = before.map_or(i64::MAX, |before| i64::try_from(before).unwrap_or(i64::MAX));
        let connection = self.locked();
        let mut statement = connection
            .prepare(
                "SELECT rowid, at, actor, actor_name, action, account, name, detail
                 FROM account_changes WHERE rowid < ?1 ORDER BY rowid DESC LIMIT ?2",
            )
            .map_err(|error| StoreError::failed("reading the account history", &error))?;
        let rows = statement
            .query_map(params![before, limit], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    AccountChange {
                        at: row.get(1)?,
                        actor: row.get(2)?,
                        actor_name: row.get(3)?,
                        action: row.get(4)?,
                        account: row.get(5)?,
                        name: row.get(6)?,
                        detail: row.get(7)?,
                    },
                ))
            })
            .map_err(|error| StoreError::failed("reading the account history", &error))?;

        let mut changes = Vec::new();
        for row in rows {
            let (seq, change) =
                row.map_err(|error| StoreError::failed("reading the account history", &error))?;
            changes.push((u64::try_from(seq).unwrap_or(0), change));
        }
        Ok(changes)
    }

    /// Change an account: the name, the role, the display name, or any of them.
    ///
    /// One transaction for the check, every field, and the audit rows. Three reasons,
    /// all found by review:
    ///
    /// - The last-administrator check reads the accounts. Done outside a transaction,
    ///   two requests each see the other administrator and both demote.
    /// - A field at a time leaves a `PATCH` half applied when a later field is
    ///   refused: the role changed and the answer said 409 about the name.
    /// - An audit row written after its change is a row that can go missing while the
    ///   change stays.
    pub fn change_account(
        &self,
        id: &str,
        asked: &Change,
        by: &Actor,
        now: i64,
    ) -> Result<Changed, StoreError> {
        if let Some(name) = &asked.name {
            allowed_name(name)?;
        }
        if let Some(Some(display)) = &asked.display {
            allowed_display(display)?;
        }

        let mut connection = self.locked();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("changing an account", &error))?;

        let Some(account) = one_account(&transaction, id)? else {
            return Ok(Changed::Missing);
        };

        // Demoting the last administrator who can log in leaves a server nobody can
        // administer, and the way back is a setup token rather than a file to edit
        // (ADR-021).
        if let Some(role) = asked.role
            && account.role.may_manage_accounts()
            && account.can_log_in()
            && !role.may_manage_accounts()
            && !others_can_administer(&transaction, id)?
        {
            return Ok(Changed::LastAdministrator);
        }

        let mut audit = Vec::new();
        if let Some(role) = asked.role
            && role != account.role
        {
            transaction
                .execute(
                    "UPDATE accounts SET role = ?2, updated_at = ?3 WHERE id = ?1",
                    params![id, role.label(), now],
                )
                .map_err(|error| StoreError::failed("changing a role", &error))?;
            audit.push(("role", Some(role.label().to_string())));
        }
        if let Some(display) = &asked.display {
            transaction
                .execute(
                    "UPDATE accounts SET display = ?2, updated_at = ?3 WHERE id = ?1",
                    params![id, display, now],
                )
                .map_err(|error| StoreError::failed("changing a display name", &error))?;
            audit.push(("display", display.clone()));
        }
        if let Some(name) = &asked.name
            && name != &account.name
        {
            match transaction.execute(
                "UPDATE accounts SET name = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, name, now],
            ) {
                Ok(_) => {}
                Err(error) if error.to_string().contains("UNIQUE") => {
                    return Ok(Changed::NameTaken);
                }
                Err(error) => return Err(StoreError::failed("renaming an account", &error)),
            }
            audit.push(("rename", Some(name.clone())));
        }

        for (action, detail) in &audit {
            write_change(
                &transaction,
                &AccountChange {
                    at: now,
                    actor: by.id.clone(),
                    actor_name: by.name.clone(),
                    action: (*action).to_string(),
                    account: account.id.clone(),
                    name: account.name.clone(),
                    detail: detail.clone(),
                },
            )?;
        }

        let after = one_account(&transaction, id)?;
        transaction
            .commit()
            .map_err(|error| StoreError::failed("changing an account", &error))?;
        match after {
            Some(account) => Ok(Changed::Applied(account)),
            None => Ok(Changed::Missing),
        }
    }

    /// Remove an account, with the same guard and the same audit, in one transaction.
    pub fn remove_account(&self, id: &str, by: &Actor, now: i64) -> Result<Removed, StoreError> {
        let mut connection = self.locked();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("removing an account", &error))?;

        let Some(account) = one_account(&transaction, id)? else {
            return Ok(Removed::Missing);
        };
        // An administrator with no password cannot administer anything, so removing
        // one takes nothing away and the guard does not hold them. The guard used to
        // ask only about the role, and the refusal then said the account "has a
        // password" about an account that has none. Found by review.
        if account.role.may_manage_accounts()
            && account.can_log_in()
            && !others_can_administer(&transaction, id)?
        {
            return Ok(Removed::LastAdministrator);
        }

        transaction
            .execute("DELETE FROM accounts WHERE id = ?1", params![id])
            .map_err(|error| StoreError::failed("removing an account", &error))?;
        write_change(
            &transaction,
            &AccountChange {
                at: now,
                actor: by.id.clone(),
                actor_name: by.name.clone(),
                action: String::from("delete"),
                account: account.id.clone(),
                name: account.name.clone(),
                detail: None,
            },
        )?;
        transaction
            .commit()
            .map_err(|error| StoreError::failed("removing an account", &error))?;
        self.cut(&connection);
        Ok(Removed::Applied(account))
    }

    /// Set a password, end that account's sessions, and record it, in one
    /// transaction.
    ///
    /// `expected` is the verifier the caller checked the current password against.
    /// The write happens only while that is still the verifier on the row, so a
    /// change made while the caller was hashing is not overwritten by a decision
    /// taken before it. Found by review.
    pub fn set_password(
        &self,
        id: &str,
        verifier: &str,
        expected: Option<&str>,
        by: &Actor,
        now: i64,
    ) -> Result<Replaced, StoreError> {
        short_enough("verifier", verifier)?;

        let mut connection = self.locked();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("setting a password", &error))?;

        let Some(account) = one_account(&transaction, id)? else {
            return Ok(Replaced::Missing);
        };
        if let Some(expected) = expected
            && account.verifier.as_deref() != Some(expected)
        {
            return Ok(Replaced::Moved);
        }

        transaction
            .execute(
                "UPDATE accounts SET verifier = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, verifier, now],
            )
            .map_err(|error| StoreError::failed("writing a verifier", &error))?;
        // The sessions opened with the old password go with it, in the same
        // transaction: a password changed after a leak has to take them.
        transaction
            .execute("DELETE FROM sessions WHERE account = ?1", params![id])
            .map_err(|error| StoreError::failed("ending an account's sessions", &error))?;
        write_change(
            &transaction,
            &AccountChange {
                at: now,
                actor: by.id.clone(),
                actor_name: by.name.clone(),
                action: String::from("password"),
                account: account.id.clone(),
                name: account.name.clone(),
                detail: None,
            },
        )?;
        transaction
            .commit()
            .map_err(|error| StoreError::failed("setting a password", &error))?;
        self.cut(&connection);
        Ok(Replaced::Applied)
    }

    /// Start a session, but only while the account's verifier is the one the login
    /// checked.
    ///
    /// A login hashes a password and then writes a session, and a password reset can
    /// land in between. Without this the reset deletes the sessions and the login
    /// then writes one made with the password the reset replaced. Found by review.
    pub fn start_session(&self, session: &Session, expected: &str) -> Result<bool, StoreError> {
        short_enough("session", &session.id)?;
        short_enough("verifier", &session.verifier)?;
        short_enough("account", &session.account)?;
        short_enough("csrf", &session.csrf)?;

        let connection = self.locked();
        let started = connection
            .execute(
                "INSERT INTO sessions (id, verifier, account, csrf, created_at, expires_at)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6
                 FROM accounts WHERE id = ?3 AND verifier = ?7",
                params![
                    session.id,
                    session.verifier,
                    session.account,
                    session.csrf,
                    session.created_at,
                    session.expires_at,
                    expected,
                ],
            )
            .map_err(|error| StoreError::failed("starting a session", &error))?;
        Ok(started > 0)
    }

    /// Store a token. The identifier is the caller's, and it is what a presented
    /// token names.
    ///
    /// `by` is who asked, for a token that acts as an account: the write and the history
    /// row are one transaction, the same as every other change to an account. A token is
    /// a credential, so a history that records a password change and not a token somebody
    /// made is a history that answers half the question. `None` is the setup token, which
    /// belongs to no account and has nothing to record against one. Found by review.
    pub fn put_token(&self, token: &Token, by: Option<&Actor>, now: i64) -> Result<(), StoreError> {
        short_enough("token", &token.id)?;
        short_enough("verifier", &token.verifier)?;
        if let Some(account) = &token.account {
            short_enough("account", account)?;
        }

        let mut connection = self.locked();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("writing a token", &error))?;
        transaction
            .execute(
                "INSERT INTO tokens
                     (id, verifier, kind, account, created_at, expires_at, spent_at, label)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    token.id,
                    token.verifier,
                    token.kind.label(),
                    token.account,
                    token.created_at,
                    token.expires_at,
                    token.spent_at,
                    token.label,
                ],
            )
            .map_err(|error| StoreError::failed("writing a token", &error))?;
        if let (Some(account), Some(by)) = (&token.account, by)
            && let Some(held) = one_account(&transaction, account)?
        {
            write_change(
                &transaction,
                &AccountChange {
                    at: now,
                    actor: by.id.clone(),
                    actor_name: by.name.clone(),
                    action: String::from("token"),
                    account: held.id,
                    name: held.name,
                    detail: Some(token.label.clone().unwrap_or_else(|| token.id.clone())),
                },
            )?;
        }
        transaction
            .commit()
            .map_err(|error| StoreError::failed("writing a token", &error))?;
        Ok(())
    }

    /// Spend a setup token and make the first account that can administer, or
    /// neither.
    ///
    /// One transaction, because the two halves are one act. Spending first and
    /// stopping leaves an installation nobody can log into; writing the account
    /// first and stopping leaves a token somebody else can present. Found by
    /// review: the two calls were the caller's to order, and there is no order
    /// that is safe.
    ///
    /// One transaction is now the whole of it. The earlier design wrote the
    /// identity through the configuration write path and the verifier here, in two
    /// durability domains, so this could only ever be half the act (ADR-021).
    ///
    /// The kind and the expiry are checked here as well, so a caller cannot spend
    /// an API token as though it were the setup token (ADR-008).
    ///
    /// `id` names the token. **The caller has already checked what was presented
    /// against the token's verifier**: that check needs the hashing algorithm,
    /// which is `10-auth-tokens.md`'s and not this crate's. This store cannot
    /// enforce it, and saying so is better than implying otherwise.
    ///
    /// `None` means the token was not usable: it does not exist, it is not a setup
    /// token, it is spent, or it has expired.
    pub fn redeem_setup_token(
        &self,
        id: &str,
        name: &str,
        verifier: &str,
        now: i64,
    ) -> Result<Option<SetUp>, StoreError> {
        allowed_name(name)?;
        short_enough("verifier", verifier)?;

        let account = Account {
            id: tadoru_core::Secret::generate(ACCOUNT_ID_BYTES)
                .expose()
                .to_string(),
            name: name.to_string(),
            role: Role::Admin,
            display: None,
            verifier: Some(verifier.to_string()),
            created_at: now,
            updated_at: now,
        };

        let mut connection = self.locked();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("redeeming a setup token", &error))?;

        // Nobody who can administer may log in yet, checked **inside** the
        // transaction. A token is only written when nobody can (ADR-008), and one
        // that was written before somebody appeared must not still work. Here rather
        // than in the caller because here it cannot race: two requests holding one
        // token are serialised by this transaction, and the second one reads the
        // first one's account. The API used to hold a lock of its own for that, and
        // it does not need one now (ADR-021).
        //
        // The question is whether one can log in, and this asked whether a row
        // existed. A damaged verifier is a row that exists and answers nothing, so
        // the start wrote a token because nobody could log in and this call refused
        // it because somebody was there. Deleting `auth.sqlite` was the only way out
        // and no message said so. Found by review. One function answers the question
        // for both callers now.
        if administrator_can_log_in_on(&transaction)? {
            return Ok(None);
        }

        let spent = transaction
            .execute(
                "UPDATE tokens SET spent_at = ?2
                 WHERE id = ?1
                   AND kind = 'setup'
                   AND spent_at IS NULL
                   AND (expires_at IS NULL OR expires_at > ?2)",
                params![id, now],
            )
            .map_err(|error| StoreError::failed("spending a setup token", &error))?;
        if spent == 0 {
            return Ok(None);
        }

        // The row this name already holds, where that row can manage accounts. The
        // guard above found none that can log in, so such a row is a locked-out
        // administrator: a damaged verifier, or none at all.
        let managers = account_managers();
        let mut wanted: Vec<&str> = vec![name];
        wanted.extend(&managers);
        let locked_out: Option<(String, String, Option<String>, i64)> = transaction
            .query_row(
                &format!(
                    "SELECT id, role, display, created_at FROM accounts
                     WHERE name = ?1 AND role IN ({})",
                    placeholders(managers.len(), 2)
                ),
                rusqlite::params_from_iter(wanted),
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|error| StoreError::failed("looking for an administrator", &error))?;

        let (set_up, action, detail) = match locked_out {
            // Mended rather than replaced, so the identifier and the history stay
            // with the account. This takes over nothing: whoever holds this token
            // already has a server no administrator can log into, and the row they
            // are mending is one of the accounts that cannot. Without this the
            // operator was told their own name was taken and had to guess why.
            Some((id, label, display, created_at)) => {
                let Some(role) = Role::from_label(&label) else {
                    return Err(StoreError::unreadable(
                        "accounts",
                        id,
                        format!("a role this build does not know: {label}"),
                    ));
                };
                transaction
                    .execute(
                        "UPDATE accounts SET verifier = ?2, updated_at = ?3 WHERE id = ?1",
                        params![id, verifier, now],
                    )
                    .map_err(|error| {
                        StoreError::failed("mending the administrator's password", &error)
                    })?;
                // And the sessions opened under the old password go with it, which
                // is the rule `set_verifier` follows for the same reason. A verifier
                // that stopped working does not end a session that was already
                // open, and this setting of a password must not leave one behind.
                transaction
                    .execute("DELETE FROM sessions WHERE account = ?1", params![id])
                    .map_err(|error| StoreError::failed("ending an account's sessions", &error))?;
                let mended = Account {
                    id,
                    name: name.to_string(),
                    role,
                    display,
                    verifier: Some(verifier.to_string()),
                    created_at,
                    updated_at: now,
                };
                // No detail, which is what every other password change writes. The
                // role did not change, and naming it here read as if it had.
                (SetUp::Mended(mended), "password", None)
            }
            // Otherwise a plain insert, and never an upsert. A name that belongs to
            // anybody else is refused: a viewer who can still log in is not this
            // server's locked-out administrator, and a setup token must never be a
            // way into their account. The failure rolls the whole thing back, so the
            // token stays unspent and can be presented again. Found by review.
            None => {
                transaction
                    .execute(
                        "INSERT INTO accounts
                             (id, name, role, display, verifier, created_at, updated_at)
                         VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?5)",
                        params![
                            account.id,
                            account.name,
                            account.role.label(),
                            verifier,
                            now
                        ],
                    )
                    .map_err(|error| {
                        if taken_name(&error) {
                            StoreError::refused(&TAKEN_NAME)
                        } else {
                            StoreError::failed("making the first account", &error)
                        }
                    })?;
                let detail = Some(account.role.label().to_string());
                (SetUp::Created(account), "create", detail)
            }
        };
        let account = set_up.account();

        // The history in the same transaction. The actor is the token rather than a
        // person: nobody was logged in to do this.
        write_change(
            &transaction,
            &AccountChange {
                at: now,
                actor: String::from(AccountChange::SETUP),
                actor_name: String::from(AccountChange::SETUP),
                action: String::from(action),
                account: account.id.clone(),
                name: account.name.clone(),
                detail,
            },
        )?;

        transaction
            .commit()
            .map_err(|error| StoreError::failed("redeeming a setup token", &error))?;
        // A mend replaces a verifier and ends the sessions of the account (ADR-328 point 1).
        self.cut(&connection);
        Ok(Some(set_up))
    }

    pub fn token(&self, id: &str) -> Result<Option<Token>, StoreError> {
        let connection = self.locked();
        connection
            .query_row(
                "SELECT id, verifier, kind, account, created_at, expires_at, spent_at, label
                 FROM tokens WHERE id = ?1",
                params![id],
                read_token,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a token", &error))?
            .transpose()
    }

    /// Every token, newest first, for whoever lists them.
    pub fn tokens(&self) -> Result<Vec<Token>, StoreError> {
        let connection = self.locked();
        let mut statement = connection
            .prepare(
                "SELECT id, verifier, kind, account, created_at, expires_at, spent_at, label
                 FROM tokens ORDER BY created_at DESC, id",
            )
            .map_err(|error| StoreError::failed("listing tokens", &error))?;
        let rows = statement
            .query_map([], read_token)
            .map_err(|error| StoreError::failed("listing tokens", &error))?;

        let mut tokens = Vec::new();
        for row in rows {
            tokens.push(row.map_err(|error| StoreError::failed("listing tokens", &error))??);
        }
        Ok(tokens)
    }

    /// Whether anybody who can change who exists can log in.
    ///
    /// The question the setup token flow asks (ADR-008). `redeem_setup_token` asks
    /// it again inside its own transaction, so the two share one implementation:
    /// two copies of this question drifted apart once, and the start then wrote a
    /// token that the redemption refused.
    pub fn administrator_can_log_in(&self) -> Result<bool, StoreError> {
        administrator_can_log_in_on(&self.locked())
    }

    /// End every session in this database, and say how many went.
    ///
    /// What a restore does. A session is node-local (ADR-023): a cookie one server
    /// issued to one browser, which the machine restoring an archive never issued. The
    /// accounts stay, because carrying them is what the archive is for. Found by review.
    pub fn forget_every_session(&self) -> Result<usize, StoreError> {
        let connection = self.locked();
        let ended = connection
            .execute("DELETE FROM sessions", [])
            .map_err(|error| {
                StoreError::failed("ending the sessions in a restored database", &error)
            })?;
        self.cut(&connection);
        Ok(ended)
    }

    /// Revoke a token. `false` means there was no such token.
    ///
    /// Deleting the row rather than marking it, because a revoked token that is
    /// still in the table is a token somebody can un-revoke, and there is nothing
    /// to keep: what it did is in the audit log, which is a different database.
    /// `by` is who asked, and a token that acts as an account records the revocation in
    /// that account's history, in the transaction that removes it. `None` is the setup
    /// token, which belongs to nobody.
    pub fn forget_token(&self, id: &str, by: Option<&Actor>, now: i64) -> Result<bool, StoreError> {
        let mut connection = self.locked();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("revoking a token", &error))?;
        let owner: Option<String> = transaction
            .query_row(
                "SELECT account FROM tokens WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a token", &error))?
            .flatten();
        let removed = transaction
            .execute("DELETE FROM tokens WHERE id = ?1", params![id])
            .map_err(|error| StoreError::failed("revoking a token", &error))?;
        if removed > 0
            && let (Some(account), Some(by)) = (owner, by)
            && let Some(held) = one_account(&transaction, &account)?
        {
            write_change(
                &transaction,
                &AccountChange {
                    at: now,
                    actor: by.id.clone(),
                    actor_name: by.name.clone(),
                    action: String::from("revoke-token"),
                    account: held.id,
                    name: held.name,
                    detail: Some(id.to_string()),
                },
            )?;
        }
        transaction
            .commit()
            .map_err(|error| StoreError::failed("revoking a token", &error))?;
        if removed > 0 {
            self.cut(&connection);
        }
        Ok(removed > 0)
    }

    /// One session, whatever its state. The caller decides about expiry, because
    /// it has the clock.
    pub fn session(&self, id: &str) -> Result<Option<Session>, StoreError> {
        let connection = self.locked();
        connection
            .query_row(
                "SELECT id, verifier, account, csrf, created_at, expires_at
                 FROM sessions WHERE id = ?1",
                params![id],
                |row| {
                    Ok(Session {
                        id: row.get(0)?,
                        verifier: row.get(1)?,
                        account: row.get(2)?,
                        csrf: row.get(3)?,
                        created_at: row.get(4)?,
                        expires_at: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a session", &error))
    }

    /// End one session. `false` means there was no such session.
    pub fn forget_session(&self, id: &str) -> Result<bool, StoreError> {
        let connection = self.locked();
        let removed = connection
            .execute("DELETE FROM sessions WHERE id = ?1", params![id])
            .map_err(|error| StoreError::failed("ending a session", &error))?;
        if removed > 0 {
            self.cut(&connection);
        }
        Ok(removed > 0)
    }

    /// Remove every session that has expired, and say how many went.
    ///
    /// A session that is over is not usable, so this is housekeeping rather than
    /// enforcement: the read above is what refuses one, and a table nobody prunes
    /// grows for ever.
    pub fn prune_sessions(&self, now: i64) -> Result<usize, StoreError> {
        let connection = self.locked();
        let pruned = connection
            .execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])
            .map_err(|error| StoreError::failed("pruning sessions", &error))?;
        if pruned > 0 {
            self.cut(&connection);
        }
        Ok(pruned)
    }

    /// The lock, taking it back from a panic rather than refusing every call
    /// afterwards. What is inside is a connection, and a panic in the middle of a
    /// statement leaves it usable: the statement is rolled back by SQLite.
    fn locked(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.connection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// One row as a token, or a refusal when the row says something this build does
/// not know.
/// One account, read inside a transaction.
fn one_account(
    transaction: &rusqlite::Transaction<'_>,
    id: &str,
) -> Result<Option<Account>, StoreError> {
    transaction
        .query_row(
            "SELECT id, name, role, display, verifier, created_at, updated_at
             FROM accounts WHERE id = ?1",
            params![id],
            read_account,
        )
        .optional()
        .map_err(|error| StoreError::failed("reading an account", &error))?
        .transpose()
}

/// Whether any account other than this one can administer and log in.
///
/// Inside the transaction that is about to change this account, which is the only
/// place the answer holds: two requests that each read it outside one both see the
/// other administrator and both act. Found by review.
fn others_can_administer(
    transaction: &rusqlite::Transaction<'_>,
    besides: &str,
) -> Result<bool, StoreError> {
    // The verifiers, read out and checked here rather than counted in SQL. "Not null" is
    // not the same as "a password can be checked against it", and only this side can tell
    // the difference. There are a handful of administrators on a homelab server, so the
    // cost of reading them is nothing. Found by review.
    let mut statement = transaction
        .prepare("SELECT verifier FROM accounts WHERE id <> ?1 AND role = ?2")
        .map_err(|error| StoreError::failed("looking for an administrator", &error))?;
    let rows = statement
        .query_map(params![besides, Role::Admin.label()], |row| {
            row.get::<_, Option<String>>(0)
        })
        .map_err(|error| StoreError::failed("looking for an administrator", &error))?;
    for row in rows {
        let verifier =
            row.map_err(|error| StoreError::failed("looking for an administrator", &error))?;
        if verifier
            .as_deref()
            .is_some_and(tadoru_core::verifier_is_usable)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// One audit row, inside the transaction that made the change it describes.
fn write_change(
    transaction: &rusqlite::Transaction<'_>,
    change: &AccountChange,
) -> Result<(), StoreError> {
    short_enough("actor", &change.actor)?;
    short_enough("actor_name", &change.actor_name)?;
    short_enough("name", &change.name)?;
    if let Some(detail) = &change.detail {
        short_enough("detail", detail)?;
    }
    transaction
        .execute(
            "INSERT INTO account_changes
                 (at, actor, actor_name, action, account, name, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                change.at,
                change.actor,
                change.actor_name,
                change.action,
                change.account,
                change.name,
                change.detail,
            ],
        )
        .map_err(|error| StoreError::failed("recording an account change", &error))?;
    Ok(())
}

/// One account row, with a role this build does not know refused rather than
/// guessed at.
/// The roles that can change who exists, as the labels a query matches.
fn account_managers() -> Vec<&'static str> {
    Role::ALL
        .iter()
        .filter(|role| role.may_manage_accounts())
        .map(|role| role.label())
        .collect()
}

/// `?1, ?2, ...` for a list of values, starting at `from`.
fn placeholders(count: usize, from: usize) -> String {
    (from..from + count)
        .map(|n| format!("?{n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether anybody who can change who exists can log in, on this connection.
///
/// Both halves of the question in one query, because they are one row now. An
/// account with the role and no verifier is a server nobody can administer, which
/// is exactly when a setup token is written. Asking only whether a verifier exists
/// somewhere left a server whose last administrator was demoted with no way back
/// in. Found by review.
///
/// It reads the verifiers themselves, because "not null" is not "a password can be
/// checked against it". A damaged one used to answer this question yes, which is
/// how a server nobody could log into ended up with no setup token. Also found by
/// review.
///
/// A transaction derefs to a connection, so the redemption asks this inside its
/// own transaction and the start asks it outside one.
fn administrator_can_log_in_on(connection: &Connection) -> Result<bool, StoreError> {
    let managers = account_managers();
    let mut statement = connection
        .prepare(&format!(
            "SELECT verifier FROM accounts
             WHERE verifier IS NOT NULL AND role IN ({})",
            placeholders(managers.len(), 1)
        ))
        .map_err(|error| StoreError::failed("looking for an administrator", &error))?;
    let rows = statement
        .query_map(rusqlite::params_from_iter(managers), |row| {
            row.get::<_, String>(0)
        })
        .map_err(|error| StoreError::failed("looking for an administrator", &error))?;
    for row in rows {
        let verifier =
            row.map_err(|error| StoreError::failed("looking for an administrator", &error))?;
        if tadoru_core::verifier_is_usable(&verifier) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_account(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<Account, StoreError>> {
    let id: String = row.get(0)?;
    let label: String = row.get(2)?;
    let Some(role) = Role::from_label(&label) else {
        // The same rule as refusing a newer schema, one row at a time. A row naming
        // a role with powers this build cannot enforce is not read as the least
        // privileged one: that either locks somebody out or lets them in.
        return Ok(Err(StoreError::unreadable(
            "accounts",
            id,
            format!("a role this build does not know: {label}"),
        )));
    };
    Ok(Ok(Account {
        id,
        name: row.get(1)?,
        role,
        display: row.get(3)?,
        verifier: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    }))
}

fn read_token(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<Token, StoreError>> {
    let id: String = row.get(0)?;
    let kind_label: String = row.get(2)?;
    let Some(kind) = TokenKind::from_label(&kind_label) else {
        // A newer build writing a kind this one does not know must not have its
        // rows read as something else. The same rule as refusing a newer schema,
        // one row at a time.
        return Ok(Err(StoreError::unreadable(
            "tokens",
            id,
            format!("a token kind this build does not know: {kind_label}"),
        )));
    };
    Ok(Ok(Token {
        id,
        verifier: row.get(1)?,
        kind,
        label: row.get(7)?,
        account: row.get(3)?,
        created_at: row.get(4)?,
        expires_at: row.get(5)?,
        spent_at: row.get(6)?,
    }))
}

/// Refuse text longer than this store accepts.
///
/// Refused rather than cut, because everything here identifies somebody or proves
/// something. A name that was cut aliases two users onto one row.
fn short_enough(field: &'static str, text: &str) -> Result<(), StoreError> {
    if text.len() <= MAX_TEXT {
        return Ok(());
    }
    Err(StoreError::unreadable(
        "accounts",
        field,
        format!(
            "{} bytes, and the most this store accepts is {MAX_TEXT}",
            text.len()
        ),
    ))
}

/// Whether this store will carry that name.
///
/// The rule is `tadoru_core::check_name`, and it is checked here as well as by the
/// caller. The API, the command line and later the cluster all write accounts, so a
/// rule kept only in a handler is a rule the next caller does not have. It bounds the
/// length too, well under `MAX_TEXT`. Found by review.
fn allowed_name(name: &str) -> Result<(), StoreError> {
    tadoru_core::check_name(name).map_err(|error| StoreError::refused(&error))
}

/// Whether this store will carry that display name.
fn allowed_display(display: &str) -> Result<(), StoreError> {
    tadoru_core::check_display(display).map_err(|error| StoreError::refused(&error))
}

/// What the tests of another crate need of the account store. Only the feature `test-support`
/// builds it, and only in a build with debug assertions.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub mod testing {
    use std::path::Path;

    use crate::error::StoreError;

    /// The tables that [`break_table`] takes, the ones that the store checks at its open.
    const TABLES: [&str; 4] = ["accounts", "tokens", "sessions", "account_changes"];

    /// Rename `table` of the `auth.sqlite` under `state_root`, through a connection of its own,
    /// while a store may have it open. Every later read or write of that table fails with a store
    /// error. Only `state` touches the file, so a test of the API that needs a store which fails
    /// at one step calls this and not SQLite. A name that is not a table of the store is refused,
    /// so the call runs one statement on a known table and nothing else.
    pub fn break_table(state_root: &Path, table: &str) -> Result<(), StoreError> {
        if !TABLES.contains(&table) {
            return Err(StoreError::refused(&format!(
                "{table} is not a table of the store"
            )));
        }
        let path = state_root.join(super::FILE);
        let connection = super::Connection::open(&path)
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        connection
            .execute(&format!("ALTER TABLE {table} RENAME TO {table}_broken"), [])
            .map(|_| ())
            .map_err(|error| StoreError::failed("breaking a table", &error))
    }

    /// The lock of a store, held by a test as a long write or a cut of the log holds it.
    #[derive(Debug)]
    pub struct Held<'a>(#[allow(dead_code)] std::sync::MutexGuard<'a, super::Connection>);

    /// Take the lock of `store` and hold it until the answer is dropped, so every call of the store
    /// waits, as it does behind a write that waits for the disk.
    pub fn hold(store: &super::AuthStore) -> Held<'_> {
        Held(store.locked())
    }

    /// Whether a call of `store` holds its lock now, such as a write that waits for another writer.
    pub fn busy(store: &super::AuthStore) -> bool {
        store.connection.try_lock().is_err()
    }

    /// A connection of its own that holds the write lock of a file, as a `tadoru accounts` command
    /// holds it in its transaction. Dropped, it gives the lock back.
    #[derive(Debug)]
    pub struct WriteHeld(super::Connection);

    impl Drop for WriteHeld {
        fn drop(&mut self) {
            let _ = self.0.execute_batch("ROLLBACK");
        }
    }

    /// Take the write lock of the `auth.sqlite` under `state_root` on a connection of its own, so a
    /// write of a store waits for it, up to `BUSY_TIMEOUT`, with the lock of that store held.
    pub fn hold_writes(state_root: &Path) -> Result<WriteHeld, StoreError> {
        let path = state_root.join(super::FILE);
        let connection = super::Connection::open(&path)
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| StoreError::failed("holding the write lock", &error))?;
        Ok(WriteHeld(connection))
    }
}

/// A build without debug assertions holds no module above. A twin of its name makes such a build fail to
/// compile where the gate is lost (`04-command-write-path.md`).
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
mod testing {}

/// Fold the write-ahead log of `path` into its file and empty it, on `connection`, with no wait: a
/// reader or another writer makes it answer at once (ADR-328 point 2). Where its busy timeout
/// does not come back, the next write of this connection fails at once on a lock rather than
/// waits, and says so.
fn checkpoint(connection: &Connection, path: &Path) -> LogCut {
    #[cfg(test)]
    if FAIL_NEXT_CUT.with(|fail| fail.replace(false)) {
        return LogCut::Pending(String::from("a test failed the cut"));
    }
    if let Err(error) = connection.busy_timeout(std::time::Duration::ZERO) {
        return LogCut::Pending(error.to_string());
    }
    let folded = connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, i64>(0)
    });
    if let Err(error) = connection.busy_timeout(crate::open::BUSY_TIMEOUT) {
        tracing::warn!(
            path = %path.display(),
            %error,
            "auth.sqlite could not set back its wait for another writer"
        );
    }
    match folded {
        Err(error) => LogCut::Pending(error.to_string()),
        Ok(busy) if busy != 0 => {
            LogCut::Pending(String::from("another connection reads or writes the file"))
        }
        Ok(_) => match log_bytes(path) {
            0 => LogCut::Cut,
            left => LogCut::Pending(format!("{left} bytes stay in the log")),
        },
    }
}

/// How many bytes the write-ahead log of `path` holds: 0 where it is not there, and `u64::MAX`
/// where it does not read, so a cut runs.
fn log_bytes(path: &Path) -> u64 {
    let mut log = path.as_os_str().to_owned();
    log.push("-wal");
    match std::fs::metadata(PathBuf::from(log)) {
        Ok(found) => found.len(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(_) => u64::MAX,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod zero_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, AuthStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = AuthStore::open(dir.path()).unwrap();
        (dir, store)
    }

    /// Two threads removing at once, and exactly one of them wins.
    ///
    /// The sequential test below says the guard holds when the calls are ordered. This
    /// one says the ordering is the database's to make: two connections, two threads, no
    /// lock between them, and the last administrator still cannot be removed. Review
    /// asked for the concurrent version, and it was right to.
    #[test]
    fn two_threads_cannot_remove_the_last_administrator_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let one = AuthStore::open(dir.path()).unwrap();
        let two = AuthStore::open(dir.path()).unwrap();
        let alice = made(&one, "alice", Role::Admin, Some(verifier()));
        let bob = made(&one, "bob", Role::Admin, Some(verifier()));

        let start = std::sync::Barrier::new(2);
        let (first, second) = std::thread::scope(|scope| {
            let left = scope.spawn(|| {
                start.wait();
                one.remove_account(&alice.id, &by(), 200)
            });
            let right = scope.spawn(|| {
                start.wait();
                two.remove_account(&bob.id, &by(), 201)
            });
            (
                left.join().unwrap().unwrap(),
                right.join().unwrap().unwrap(),
            )
        });

        // One removal, one refusal, whichever way round the threads ran.
        let outcomes = [&first, &second];
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, Removed::Applied(_)))
                .count(),
            1,
            "{first:?} and {second:?}"
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, Removed::LastAdministrator))
                .count(),
            1,
            "{first:?} and {second:?}"
        );

        // And one administrator is left, seen through a third connection.
        let store = AuthStore::open(dir.path()).unwrap();
        let left = store.accounts().unwrap();
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].role.may_manage_accounts(), "{left:?}");
    }

    /// Two writers of one database, and the last administrator survives both.
    ///
    /// This is what the state root's lock used to provide for the account commands, and
    /// what makes dropping it safe: each write takes SQLite's write lock for its whole
    /// transaction, so the guard's read and its write cannot be split by another writer.
    /// Two stores here, on one file, the way the server and the command line are two
    /// processes on one file.
    #[test]
    fn two_writers_cannot_remove_the_last_administrator_between_them() {
        let dir = tempfile::tempdir().unwrap();
        let one = AuthStore::open(dir.path()).unwrap();
        let two = AuthStore::open(dir.path()).unwrap();

        // Two administrators, both able to log in.
        let alice = made(&one, "alice", Role::Admin, Some(verifier()));
        // Read back through the other connection, which is the point of two stores.
        assert_eq!(two.accounts().unwrap().len(), 1);
        let bob = made(&two, "bob", Role::Admin, Some(verifier()));

        // Each store removes the other's account. One of them is the last one left.
        let first = one.remove_account(&alice.id, &by(), 102).unwrap();
        let second = two.remove_account(&bob.id, &by(), 103).unwrap();
        assert!(
            matches!(first, Removed::Applied(_)),
            "the first removal was refused: {first:?}"
        );
        assert!(
            matches!(second, Removed::LastAdministrator),
            "the second removal took the last administrator away: {second:?}"
        );

        // And the survivor is there, seen through the other connection.
        let left = two.accounts().unwrap();
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0].name, "bob");
    }

    /// An account that can log in: the role, and something that proves it.
    ///
    /// An operator rather than an administrator, so a test that removes or demotes it is
    /// not a test about the last administrator. The ones that are about that make their
    /// own administrators.
    fn account(store: &AuthStore, name: &str) -> Account {
        made(store, name, Role::Operator, Some(verifier()))
    }

    /// A verifier a password can be checked against, made once for this test binary.
    ///
    /// A made-up string will not do any more: `can_log_in` asks whether a password can be
    /// checked against the stored value, so a verifier nothing can parse is an account
    /// nobody can log into (`10-auth-tokens.md`). Hashing costs about a tenth of a second,
    /// so it happens once here rather than per test.
    pub(crate) fn verifier() -> &'static str {
        static REAL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            tadoru_core::hash_password(&tadoru_core::Secret::new("a long enough passphrase"))
                .expect("this build can hash a password")
        });
        &REAL
    }

    /// An account, with whatever this test needs about it.
    fn made(store: &AuthStore, name: &str, role: Role, verifier: Option<&str>) -> Account {
        store
            .create_account(name, role, None, verifier, &by(), 100)
            .expect(name)
    }

    /// The actor a test's changes are recorded under.
    fn by() -> Actor {
        Actor::nobody("test")
    }

    /// A rename, for a test that is about what a rename keeps.
    fn rename(store: &AuthStore, id: &str, to: &str, now: i64) -> Changed {
        let change = Change {
            name: Some(to.to_string()),
            ..Change::default()
        };
        store.change_account(id, &change, &by(), now).expect(to)
    }

    /// A role change, for a test that is about what a role decides.
    fn set_role(store: &AuthStore, id: &str, role: Role, now: i64) -> Changed {
        let change = Change {
            role: Some(role),
            ..Change::default()
        };
        store
            .change_account(id, &change, &by(), now)
            .expect("a role change")
    }

    /// Removing one, for a test that is about what goes with it.
    fn forget(store: &AuthStore, id: &str, now: i64) -> Removed {
        store.remove_account(id, &by(), now).expect("a removal")
    }

    fn api_token(id: &str, account: &Account) -> Token {
        Token {
            id: id.to_string(),
            verifier: String::from("hashed"),
            kind: TokenKind::Api,
            label: None,
            account: Some(account.id.clone()),
            created_at: 100,
            expires_at: None,
            spent_at: None,
        }
    }

    fn setup_token(id: &str, expires_at: i64) -> Token {
        Token {
            id: id.to_string(),
            verifier: String::from("hashed"),
            kind: TokenKind::Setup,
            label: None,
            account: None,
            created_at: 100,
            expires_at: Some(expires_at),
            spent_at: None,
        }
    }

    /// Start a session the way a login does, and hand back what was written.
    ///
    /// Through `start_session`, because that is the only way in: a session written
    /// without the check is a login that a password reset in the meantime does not
    /// stop.
    fn open_session(store: &AuthStore, id: &str, account: &Account, expires_at: i64) -> Session {
        let held = account.verifier.clone().expect("a test account has one");
        let opened = session(id, account, expires_at);
        assert!(
            store.start_session(&opened, &held).unwrap(),
            "the account does not hold the verifier this passed"
        );
        opened
    }

    fn session(id: &str, account: &Account, expires_at: i64) -> Session {
        Session {
            id: id.to_string(),
            verifier: String::from("hashed"),
            account: account.id.clone(),
            csrf: String::from("forgery-token"),
            created_at: 100,
            expires_at,
        }
    }

    /// An account is written and read back, by identifier and by name, and a
    /// new one has no password.
    #[test]
    fn an_account_is_written_and_read_back() {
        let (_dir, store) = store();
        let made = store
            .create_account(
                "dfisenko",
                Role::Operator,
                Some("D Fisenko"),
                None,
                &by(),
                100,
            )
            .unwrap();

        assert!(!made.can_log_in(), "a new account has no password");
        let read = store.account(&made.id).unwrap().expect("it was written");
        assert_eq!(read, made);
        assert_eq!(store.account_named("dfisenko").unwrap(), Some(made.clone()));
        assert_eq!(store.account_named("nobody").unwrap(), None);
        assert_eq!(read.role, Role::Operator);
        assert_eq!(read.display.as_deref(), Some("D Fisenko"));

        assert!(matches!(
            store
                .set_password(&made.id, verifier(), None, &by(), 200)
                .unwrap(),
            Replaced::Applied
        ));
        let with_password = store.account(&made.id).unwrap().unwrap();
        assert!(with_password.can_log_in());
        assert_eq!(with_password.updated_at, 200);
    }

    /// One name, one account. Two accounts with one name is the state where a
    /// credential belongs to whichever of them the query happened to find.
    #[test]
    fn two_accounts_cannot_share_a_name() {
        let (_dir, store) = store();
        made(&store, "alice", Role::Admin, None);
        let refused = store
            .create_account("alice", Role::Viewer, None, None, &by(), 200)
            .expect_err("that name is taken");
        // A refusal about the name, not a database failure. The API answers 409 for
        // this one and 500 for the other, so which it is decides what an operator goes
        // looking for. Found by review.
        assert!(matches!(refused, StoreError::Refused { .. }), "{refused:?}");
        assert!(refused.to_string().contains("that name"), "{refused}");
    }

    /// A password change replaces the verifier in one statement, so there is no
    /// moment where the account has none.
    #[test]
    fn a_second_verifier_replaces_the_first() {
        let (_dir, store) = store();
        let made = account(&store, "dfisenko");
        assert!(matches!(
            store
                .set_password(&made.id, "second", None, &by(), 200)
                .unwrap(),
            Replaced::Applied
        ));

        let read = store.account(&made.id).unwrap().unwrap();
        assert_eq!(read.verifier.as_deref(), Some("second"));
        assert_eq!(
            store
                .set_password("no-such-account", "x", None, &by(), 300)
                .unwrap(),
            Replaced::Missing
        );
    }

    /// A rename keeps the tokens and the sessions, because they hang off the
    /// identifier. With the name as the key this is what disconnected a credential
    /// from the person who had it (ADR-021).
    #[test]
    fn a_rename_keeps_what_proves_the_account() {
        let (_dir, store) = store();
        let made = account(&store, "alice");
        store
            .put_token(&api_token("t1", &made), Some(&by()), 100)
            .unwrap();
        open_session(&store, "s1", &made, 500);

        assert!(matches!(
            rename(&store, &made.id, "alice.smith", 200),
            Changed::Applied(_)
        ));

        assert_eq!(store.account_named("alice").unwrap(), None);
        let read = store.account_named("alice.smith").unwrap().unwrap();
        assert_eq!(read.id, made.id, "the identifier moved with the name");
        assert_eq!(
            read.verifier, made.verifier,
            "the password was disconnected"
        );
        assert!(store.token("t1").unwrap().is_some());
        assert!(store.session("s1").unwrap().is_some());
    }

    /// A name that comes back is a different account, so nothing of the old one
    /// works for it. This is the whole reason the identifier exists.
    #[test]
    fn a_name_that_comes_back_inherits_nothing() {
        let (_dir, store) = store();
        let first = account(&store, "alice");
        store
            .put_token(&api_token("t1", &first), Some(&by()), 100)
            .unwrap();
        open_session(&store, "s1", &first, 500);

        assert!(matches!(
            forget(&store, &first.id, 200),
            Removed::Applied(_)
        ));
        let second = account(&store, "alice");

        assert_ne!(second.id, first.id, "the identifier came back");
        assert!(store.token("t1").unwrap().is_none(), "the token came back");
        assert!(store.session("s1").unwrap().is_none());
        assert!(store.account(&first.id).unwrap().is_none());
    }

    /// Removing an account takes its tokens and its sessions with it, in one
    /// transaction rather than through a later pass.
    #[test]
    fn removing_an_account_takes_its_tokens_and_sessions() {
        let (_dir, store) = store();
        let made = account(&store, "dfisenko");
        store
            .put_token(&api_token("t1", &made), Some(&by()), 100)
            .unwrap();
        open_session(&store, "s1", &made, 500);

        assert!(matches!(forget(&store, &made.id, 200), Removed::Applied(_)));
        assert_eq!(store.account(&made.id).unwrap(), None);
        assert_eq!(store.token("t1").unwrap(), None);
        assert_eq!(store.session("s1").unwrap(), None);
        assert_eq!(
            forget(&store, &made.id, 300),
            Removed::Missing,
            "forgetting what is not there is not a change"
        );
    }

    /// The reference carries the deletion, so removing an account takes its
    /// tokens without anything else remembering to.
    #[test]
    fn deleting_an_account_cascades_to_its_tokens() {
        let (_dir, store) = store();
        let made = account(&store, "dfisenko");
        store
            .put_token(&api_token("api", &made), Some(&by()), 100)
            .unwrap();

        // Straight at the parent row, so what removes the token is the cascade.
        {
            let connection = store.locked();
            connection
                .execute("DELETE FROM accounts WHERE id = ?1", params![made.id])
                .unwrap();
        }
        assert_eq!(store.token("api").unwrap(), None);
    }

    /// A password change keeps the account's tokens. The cascade is about the
    /// account going, not about the verifier changing.
    #[test]
    fn changing_a_verifier_keeps_the_tokens() {
        let (_dir, store) = store();
        let made = account(&store, "dfisenko");
        store
            .put_token(&api_token("api", &made), Some(&by()), 100)
            .unwrap();

        assert!(matches!(
            store
                .set_password(&made.id, "second", None, &by(), 200)
                .unwrap(),
            Replaced::Applied
        ));
        assert!(store.token("api").unwrap().is_some(), "the update cascaded");
    }

    /// A role is changed in place, and a role this build does not know is refused
    /// rather than read as the least privileged one.
    #[test]
    fn a_role_is_changed_and_an_unknown_one_is_refused() {
        let (_dir, store) = store();
        let made = account(&store, "alice");

        assert!(matches!(
            set_role(&store, &made.id, Role::Viewer, 200),
            Changed::Applied(_)
        ));
        assert_eq!(store.account(&made.id).unwrap().unwrap().role, Role::Viewer);
        assert_eq!(
            set_role(&store, "no-such-account", Role::Admin, 300),
            Changed::Missing
        );

        // A newer build's role, straight into the table.
        {
            let connection = store.locked();
            connection
                .execute(
                    "UPDATE accounts SET role = 'superuser' WHERE id = ?1",
                    params![made.id],
                )
                .unwrap();
        }
        let refused = store.account(&made.id).expect_err("that role is unknown");
        assert!(refused.to_string().contains("superuser"), "{refused}");
    }

    /// A display name is set and cleared, and it is not what finds the row.
    #[test]
    fn a_display_name_is_set_and_cleared() {
        let (_dir, store) = store();
        let made = account(&store, "alice");

        let shown = |display: Option<&str>, now: i64| {
            let change = Change {
                display: Some(display.map(ToString::to_string)),
                ..Change::default()
            };
            store.change_account(&made.id, &change, &by(), now).unwrap()
        };

        assert!(matches!(shown(Some("Alice"), 200), Changed::Applied(_)));
        assert_eq!(
            store.account(&made.id).unwrap().unwrap().display.as_deref(),
            Some("Alice")
        );
        assert!(matches!(shown(None, 300), Changed::Applied(_)));
        assert_eq!(store.account(&made.id).unwrap().unwrap().display, None);
    }

    /// Every account, by name, which is the order a person reads them in.
    #[test]
    fn the_accounts_are_listed_by_name() {
        let (_dir, store) = store();
        assert!(store.accounts().unwrap().is_empty());
        account(&store, "bob");
        account(&store, "alice");

        let names: Vec<String> = store
            .accounts()
            .unwrap()
            .into_iter()
            .map(|account| account.name)
            .collect();
        assert_eq!(names, vec!["alice", "bob"]);
    }

    /// Expired and spent are both unusable, and the store answers both rather
    /// than leaving each caller to remember one.
    #[test]
    fn a_token_is_usable_until_it_expires() {
        let token = Token {
            expires_at: Some(500),
            ..setup_token("api", 500)
        };
        assert!(token.usable_at(499));
        assert!(!token.usable_at(500), "it is over at its expiry");
        assert!(
            !Token {
                spent_at: Some(200),
                ..token
            }
            .usable_at(300)
        );
    }

    /// A token kind this build does not know is refused rather than taken for one
    /// it does know.
    #[test]
    fn a_token_kind_this_build_does_not_know_is_refused() {
        let (_dir, store) = store();
        {
            let connection = store.locked();
            connection
                .execute(
                    "INSERT INTO tokens (id, verifier, kind, account, created_at)
                     VALUES ('odd', 'hashed', 'from-the-future', NULL, 100)",
                    [],
                )
                .unwrap();
        }
        let refused = store.token("odd").expect_err("that kind is unknown");
        assert!(refused.to_string().contains("from-the-future"), "{refused}");
    }

    /// Newest first, which is the order somebody revoking one reads them in.
    #[test]
    fn tokens_are_listed_newest_first() {
        let (_dir, store) = store();
        let made = account(&store, "alice");
        for (id, created_at) in [("old", 100), ("new", 300), ("middle", 200)] {
            store
                .put_token(
                    &Token {
                        created_at,
                        ..api_token(id, &made)
                    },
                    Some(&by()),
                    100,
                )
                .unwrap();
        }

        let ids: Vec<String> = store
            .tokens()
            .unwrap()
            .into_iter()
            .map(|token| token.id)
            .collect();
        assert_eq!(ids, vec!["new", "middle", "old"]);
    }

    /// The rules about each kind are in the schema, so no caller can leave them
    /// out: a setup token acts as nobody and always expires, and an API token
    /// always acts as somebody.
    #[test]
    fn each_kind_of_token_has_to_make_sense() {
        let (_dir, store) = store();
        let made = account(&store, "alice");

        store
            .put_token(
                &Token {
                    account: Some(made.id.clone()),
                    ..setup_token("wrong", 1_000)
                },
                Some(&by()),
                100,
            )
            .expect_err("a setup token acts as nobody");
        store
            .put_token(
                &Token {
                    expires_at: None,
                    ..setup_token("forever", 1_000)
                },
                Some(&by()),
                100,
            )
            .expect_err("a setup token always expires");
        store
            .put_token(
                &Token {
                    account: None,
                    ..api_token("nobody", &made)
                },
                Some(&by()),
                100,
            )
            .expect_err("an API token acts as somebody");
    }

    /// A token cannot be redeemed once somebody who can administer can log in.
    ///
    /// Checked inside the transaction, so two requests holding one token cannot both
    /// pass it. A token is only written when nobody can administer (ADR-008), and one
    /// that was written before somebody appeared must not still work.
    #[test]
    fn redeeming_is_refused_once_an_administrator_can_log_in() {
        let (_dir, store) = store();
        let made = made(&store, "dfisenko", Role::Admin, Some(verifier()));
        store
            .put_token(&setup_token("setup", 1_000), Some(&by()), 100)
            .unwrap();

        assert!(
            store
                .redeem_setup_token("setup", "mallory", "a second way in", 200)
                .unwrap()
                .is_none(),
            "a second administrator was made"
        );
        assert_eq!(store.account_named("mallory").unwrap(), None);
        let read = store.account(&made.id).unwrap().unwrap();
        assert_eq!(read.verifier, made.verifier, "it was replaced");
        let token = store.token("setup").unwrap().unwrap();
        assert_eq!(token.spent_at, None, "the token was spent for nothing");
    }

    /// A name that is already there is a takeover rather than a setup, so the
    /// insert fails and the whole transaction rolls back: the token stays unspent
    /// and can be presented again. Found by review.
    #[test]
    fn redeeming_does_not_replace_an_account_that_exists() {
        let (_dir, store) = store();
        // A viewer, so the administrator check above is not what refuses this.
        let made = made(&store, "dfisenko", Role::Viewer, Some("the real one"));
        store
            .put_token(&setup_token("setup", 1_000), Some(&by()), 100)
            .unwrap();

        store
            .redeem_setup_token("setup", "dfisenko", "taken over", 200)
            .expect_err("that account already exists");

        let read = store.account(&made.id).unwrap().unwrap();
        assert_eq!(
            read.verifier.as_deref(),
            Some("the real one"),
            "it was replaced"
        );
        assert_eq!(read.role, Role::Viewer, "the role was raised");
        let token = store.token("setup").unwrap().unwrap();
        assert_eq!(token.spent_at, None, "the token was spent for nothing");
    }

    /// A token cannot name an account that does not exist. Without that, a token
    /// written after an account was removed comes back to life. Found by review.
    #[test]
    fn a_token_cannot_name_an_account_that_is_not_there() {
        let (_dir, store) = store();
        let refused = store
            .put_token(
                &Token {
                    account: Some(String::from("no-such-account")),
                    ..setup_token("orphan", 1_000)
                },
                Some(&by()),
                100,
            )
            .expect_err("there is no such account");
        assert!(
            refused.to_string().contains("FOREIGN KEY") || refused.to_string().contains("CHECK"),
            "{refused}"
        );
    }

    /// Text that identifies somebody is refused rather than cut. Two long names
    /// with one prefix would otherwise share a row, and a verifier that was cut
    /// is a credential nobody can present. Found by review.
    #[test]
    fn text_that_is_too_long_is_refused_rather_than_cut() {
        let (_dir, store) = store();
        let long = "n".repeat(MAX_TEXT + 1);

        // A name is refused by the rule for a name, which is stricter than this store's
        // own bound: 64 characters, and only the ones a name may hold.
        let refused = store
            .create_account(&long, Role::Admin, None, None, &by(), 100)
            .expect_err("the name is too long");
        assert!(refused.to_string().contains("longer than"), "{refused}");
        assert_eq!(
            store.account_named(&long).unwrap(),
            None,
            "it stored a prefix"
        );

        // A verifier has no rule of its own, so the store's own bound refuses it.
        let made = account(&store, "dfisenko");
        let refused = store
            .set_password(&made.id, &long, None, &by(), 100)
            .expect_err("the verifier is too long");
        assert!(refused.to_string().contains("accepts"), "{refused}");
    }

    /// A database from a build before the accounts moved here is refused at the door,
    /// whatever version it records. Its version 1 was a `credentials` table, so the
    /// migration runner has nothing to run and every call after it fails with "no such
    /// table". Found by review.
    #[test]
    fn a_database_without_the_accounts_table_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE schema_version (version INTEGER NOT NULL);
                 INSERT INTO schema_version (version) VALUES (1);
                 CREATE TABLE credentials (user TEXT PRIMARY KEY, verifier TEXT NOT NULL);",
            )
            .unwrap();
        drop(connection);

        let refused = AuthStore::open(dir.path()).expect_err("that is not this schema");
        assert!(
            refused.to_string().contains("no accounts table"),
            "{refused}"
        );
    }

    /// The store keeps the rule for a name and a display name itself. The API and the
    /// command line each check it before calling, and a third caller arrives with the
    /// cluster, so a rule kept only in a handler is a rule that caller does not have.
    /// Found by review.
    #[test]
    fn the_store_keeps_the_rule_for_a_name_itself() {
        let (_dir, store) = store();
        for name in ["Alice", "alice smith", "alice\n", ""] {
            store
                .create_account(name, Role::Operator, None, None, &by(), 100)
                .expect_err(name);
        }
        store
            .create_account(
                "bob",
                Role::Operator,
                Some("Bob\nroot logged in"),
                None,
                &by(),
                100,
            )
            .expect_err("a display name cannot write a log line");

        let made = account(&store, "alice");
        store
            .change_account(
                &made.id,
                &Change {
                    name: Some(String::from("Alice")),
                    ..Change::default()
                },
                &by(),
                200,
            )
            .expect_err("a rename follows the same rule");
        assert_eq!(
            store.account_named("alice").unwrap().map(|held| held.name),
            Some(String::from("alice")),
            "the refused rename changed the row"
        );
    }

    /// A verifier nothing can parse is not a way in, so the account holding one does not
    /// count as an administrator who can log in. It used to: the last working
    /// administrator could then step down, and no setup token was written because a
    /// damaged row answered the question yes. Found by review.
    #[test]
    fn a_damaged_verifier_is_not_a_way_in() {
        let (_dir, store) = store();
        let damaged = made(&store, "alice", Role::Admin, Some("not a verifier"));
        assert!(!damaged.can_log_in());
        assert!(
            !store.administrator_can_log_in().unwrap(),
            "a damaged verifier counted as a way in"
        );

        // So the account that really can log in is the last one, and it stays.
        let working = made(&store, "keeper", Role::Admin, Some(verifier()));
        assert!(store.administrator_can_log_in().unwrap());
        assert_eq!(
            store.remove_account(&working.id, &by(), 300).unwrap(),
            Removed::LastAdministrator,
            "the only administrator who can log in was removed"
        );
        // And the damaged one can go, because it takes nothing away.
        assert!(matches!(
            store.remove_account(&damaged.id, &by(), 400).unwrap(),
            Removed::Applied(_)
        ));
    }

    /// The lockout. A damaged verifier leaves nobody able to log in, so the start
    /// writes a setup token. Redeeming it asked whether an administrator row
    /// existed rather than whether one could log in, so the damaged row refused the
    /// token the damaged row had caused. Deleting `auth.sqlite` was the only way
    /// out, and no message said so. Found by review.
    #[test]
    fn a_setup_token_mends_an_administrator_nobody_can_log_in_as() {
        let (_dir, store) = store();
        let damaged = made(&store, "dfisenko", Role::Admin, Some("not a verifier"));
        assert!(!store.administrator_can_log_in().unwrap());
        // Open before the verifier stopped working, which is the order that leaves
        // one behind. Setting a password takes the sessions it was opened with.
        open_session(&store, "older", &damaged, 9_000);
        store
            .put_token(&setup_token("setup", 1_000), Some(&by()), 100)
            .unwrap();

        let mended = store
            .redeem_setup_token("setup", "dfisenko", verifier(), 200)
            .unwrap()
            .expect("the token this server's own state asked for");
        assert_eq!(
            store.session("older").unwrap(),
            None,
            "a session outlived the password that was set over it"
        );

        // The same account, so its history and everything that names it stay with
        // it. A second account under a second name would have been the other way.
        let SetUp::Mended(mended) = mended else {
            panic!("it reported making an account rather than mending one");
        };
        assert_eq!(mended.id, damaged.id, "a second account was made");
        assert_eq!(mended.created_at, damaged.created_at);
        assert_eq!(mended.updated_at, 200);
        assert_eq!(store.accounts().unwrap().len(), 1);
        assert!(store.administrator_can_log_in().unwrap());
        assert_eq!(
            store.account(&damaged.id).unwrap().unwrap().verifier,
            Some(verifier().to_string())
        );
        let token = store.token("setup").unwrap().unwrap();
        assert_eq!(token.spent_at, Some(200), "the token stayed usable");
    }

    /// The mend reaches a locked-out administrator and nobody else. A viewer who can
    /// still log in keeps their account and their role, whatever name the redemption
    /// asks for, because a setup token must never be a way into somebody's account.
    #[test]
    fn a_setup_token_does_not_mend_an_account_that_cannot_administer() {
        let (_dir, store) = store();
        // Nobody can administer, so the guard above is not what refuses this.
        let viewer = made(&store, "dfisenko", Role::Viewer, Some(verifier()));
        store
            .put_token(&setup_token("setup", 1_000), Some(&by()), 100)
            .unwrap();

        store
            .redeem_setup_token("setup", "dfisenko", "taken over", 200)
            .expect_err("that name belongs to somebody who can log in");

        let read = store.account(&viewer.id).unwrap().unwrap();
        assert_eq!(read.role, Role::Viewer, "the role was raised");
        assert_eq!(
            read.verifier.as_deref(),
            Some(verifier()),
            "the verifier was replaced"
        );
        let token = store.token("setup").unwrap().unwrap();
        assert_eq!(token.spent_at, None, "the token was spent for nothing");
    }

    /// A locked-out administrator under one name does not stop a new one under
    /// another. The mend is for the name the operator names, and a name nothing
    /// holds makes an account as it always did.
    #[test]
    fn a_setup_token_still_makes_a_second_name_beside_a_damaged_one() {
        let (_dir, store) = store();
        let damaged = made(&store, "dfisenko", Role::Admin, Some("not a verifier"));
        store
            .put_token(&setup_token("setup", 1_000), Some(&by()), 100)
            .unwrap();

        let made = store
            .redeem_setup_token("setup", "keeper", verifier(), 200)
            .unwrap()
            .expect("a name nothing holds");

        let SetUp::Created(made) = made else {
            panic!("it mended a row whose name the redemption did not give");
        };
        assert_ne!(made.id, damaged.id);
        assert_eq!(made.role, Role::Admin);
        assert_eq!(store.accounts().unwrap().len(), 2);
        assert_eq!(
            store.account(&damaged.id).unwrap().unwrap().verifier,
            Some(String::from("not a verifier")),
            "the damaged row was mended by a redemption that did not name it"
        );
    }

    /// A token that was spent makes nothing, and the spend is what stops it.
    #[test]
    fn a_spent_token_makes_nothing_even_where_nobody_can_administer() {
        let (_dir, store) = store();
        store
            .put_token(
                &Token {
                    spent_at: Some(150),
                    ..setup_token("setup", 1_000)
                },
                Some(&by()),
                100,
            )
            .unwrap();

        // Nobody can administer, so the guard that refuses a second redemption is not
        // what refuses this one. What refuses it is that the token was already spent.
        // The other test proves "once" with an administrator in the way, which is the
        // guard rather than the spend. Found by review.
        assert!(
            store
                .redeem_setup_token("setup", "dfisenko", verifier(), 200)
                .unwrap()
                .is_none(),
            "a spent token was redeemed"
        );
        assert_eq!(store.accounts().unwrap().len(), 0);
    }

    /// Spending the token and making the first account are one act, and it is one
    /// transaction because they are one row's worth of work now (ADR-021).
    #[test]
    fn a_setup_token_is_redeemed_once_and_makes_the_first_account() {
        let (_dir, store) = store();
        store
            .put_token(&setup_token("setup", 1_000), Some(&by()), 100)
            .unwrap();

        let made = store
            .redeem_setup_token("setup", "dfisenko", verifier(), 200)
            .unwrap()
            .expect("it was usable");
        let SetUp::Created(made) = made else {
            panic!("there was nothing to mend");
        };
        assert_eq!(made.role, Role::Admin, "the first account can administer");
        assert!(made.can_log_in());
        assert_eq!(store.account_named("dfisenko").unwrap(), Some(made));

        assert!(
            store
                .redeem_setup_token("setup", "somebody", "other", 300)
                .unwrap()
                .is_none(),
            "it was redeemed twice"
        );
        assert_eq!(
            store.account_named("somebody").unwrap(),
            None,
            "the second redemption made an account anyway"
        );

        // Spent at the moment it was redeemed, and unusable from then on.
        let token = store.token("setup").unwrap().unwrap();
        assert_eq!(token.spent_at, Some(200));
        assert!(!token.usable_at(300), "a spent token is not usable");
    }

    /// An expired setup token, and an API token presented as one, are both
    /// refused. A caller cannot spend the wrong kind (ADR-008).
    #[test]
    fn only_an_unexpired_setup_token_is_redeemable() {
        let (_dir, store) = store();
        store
            .put_token(&setup_token("stale", 200), Some(&by()), 100)
            .unwrap();
        let made = account(&store, "dfisenko");
        store
            .put_token(&api_token("api", &made), Some(&by()), 100)
            .unwrap();

        assert!(
            store
                .redeem_setup_token("stale", "somebody", verifier(), 300)
                .unwrap()
                .is_none(),
            "an expired token was redeemed"
        );
        assert!(
            store
                .redeem_setup_token("api", "somebody", verifier(), 300)
                .unwrap()
                .is_none(),
            "an API token was redeemed as a setup token"
        );
        assert_eq!(store.account_named("somebody").unwrap(), None);
    }

    /// Secrets live here, so nobody else on the machine reads it.
    #[cfg(unix)]
    #[test]
    fn the_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, store) = store();
        let mode = std::fs::metadata(store.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, crate::DATABASE_MODE, "{mode:o}");
    }

    /// A session is written, read back, and gone when it is ended.
    #[test]
    fn a_session_lasts_until_it_is_ended() {
        let (_dir, store) = store();
        let made = account(&store, "alice");
        let opened = open_session(&store, "s1", &made, 200);

        assert_eq!(store.session("s1").unwrap().as_ref(), Some(&opened));
        assert!(opened.usable_at(199));
        assert!(!opened.usable_at(200), "it is over at its expiry");

        assert!(store.forget_session("s1").unwrap());
        assert!(store.session("s1").unwrap().is_none());
        assert!(!store.forget_session("s1").unwrap(), "it went twice");
    }

    /// A session cannot name an account that does not exist, and it goes when the
    /// account does.
    #[test]
    fn a_session_goes_when_the_account_does() {
        let (_dir, store) = store();
        let made = account(&store, "alice");

        assert!(
            !store
                .start_session(
                    &Session {
                        account: String::from("no-such-account"),
                        ..session("s0", &made, 200)
                    },
                    &made.verifier.clone().expect("a test account has one"),
                )
                .unwrap(),
            "it started a session for an account that does not exist"
        );

        open_session(&store, "s1", &made, 200);
        assert!(matches!(forget(&store, &made.id, 300), Removed::Applied(_)));
        assert!(
            store.session("s1").unwrap().is_none(),
            "the session outlived the account"
        );
    }

    /// Expired sessions are pruned, and the ones still running are left.
    #[test]
    fn pruning_takes_the_sessions_that_are_over() {
        let (_dir, store) = store();
        let made = account(&store, "alice");
        for (id, expires_at) in [("old", 150), ("older", 120), ("live", 500)] {
            open_session(&store, id, &made, expires_at);
        }

        assert_eq!(store.prune_sessions(200).unwrap(), 2);
        assert!(store.session("live").unwrap().is_some());
        assert!(store.session("old").unwrap().is_none());
    }

    /// Whether an administrator can log in, which is what decides a setup token.
    /// Both halves: the role, and a password. A demoted administrator and one
    /// with no password are both "nobody can administer this server".
    #[test]
    fn a_state_root_with_nobody_who_can_administer_says_so() {
        let (_dir, store) = store();
        assert!(!store.administrator_can_log_in().unwrap());

        // The role and no password.
        let alice = made(&store, "alice", Role::Admin, None);
        assert!(!store.administrator_can_log_in().unwrap());

        // A password as well.
        store
            .set_password(&alice.id, verifier(), None, &by(), 100)
            .unwrap();
        assert!(store.administrator_can_log_in().unwrap());

        // A password and not the role. One of two steps down, and the other cannot:
        // the guard is what makes "nobody can administer" unreachable from here, so a
        // fresh store is the only way this answers no.
        let keeper = made(&store, "keeper", Role::Admin, Some(verifier()));
        assert!(matches!(
            set_role(&store, &alice.id, Role::Operator, 200),
            Changed::Applied(_)
        ));
        assert!(store.administrator_can_log_in().unwrap());
        assert_eq!(
            forget(&store, &keeper.id, 200),
            Removed::LastAdministrator,
            "the last administrator was removed"
        );
        assert!(store.administrator_can_log_in().unwrap());
    }

    /// A revoked token stops working at once, because the row is gone.
    #[test]
    fn revoking_a_token_removes_it() {
        let (_dir, store) = store();
        let made = account(&store, "alice");
        store
            .put_token(
                &Token {
                    label: Some(String::from("a script")),
                    ..api_token("t1", &made)
                },
                Some(&by()),
                100,
            )
            .unwrap();

        assert!(store.token("t1").unwrap().is_some());
        assert!(store.forget_token("t1", Some(&by()), 200).unwrap());
        assert!(store.token("t1").unwrap().is_none());
        assert!(
            !store.forget_token("t1", Some(&by()), 200).unwrap(),
            "it went twice"
        );
    }

    /// A token is a credential, so making one and revoking one are in the account's
    /// history, with who did it. A history that records a password change and not a
    /// token somebody made answers half the question. Found by review.
    #[test]
    fn a_token_and_its_revocation_are_in_the_history() {
        let (_dir, store) = store();
        let made = account(&store, "alice");
        let by = Actor {
            id: String::from("admin-id"),
            name: String::from("keeper"),
        };
        store
            .put_token(
                &Token {
                    label: Some(String::from("the backup script")),
                    ..api_token("t1", &made)
                },
                Some(&by),
                300,
            )
            .unwrap();
        assert!(store.forget_token("t1", Some(&by), 400).unwrap());

        let history = store.account_changes(10).unwrap();
        let actions: Vec<&str> = history.iter().map(|row| row.action.as_str()).collect();
        assert_eq!(actions, vec!["revoke-token", "token", "create"]);

        // A limit past what `i64` holds is clamped rather than cast. The cast wrapped into a
        // negative number, and `LIMIT -1` is every row. Found by review.
        assert_eq!(
            store.account_changes(usize::MAX).unwrap().len(),
            actions.len(),
            "a limit nothing can hold read something else"
        );
        assert!(
            history
                .iter()
                .all(|row| row.action == "create" || row.actor_name == "keeper"),
            "{history:?}"
        );
        assert_eq!(
            history[1].detail.as_deref(),
            Some("the backup script"),
            "the row does not say which token"
        );
        assert!(history.iter().all(|row| row.account == made.id));
    }

    /// A restore ends every session in the database it restored. A session is one
    /// node's, and the machine restoring an archive never issued the ones in it
    /// (ADR-023). The accounts stay, because carrying them is what the archive is for.
    /// Found by review.
    #[test]
    fn a_restore_ends_the_sessions_it_carried() {
        let (_dir, store) = store();
        let alice = account(&store, "alice");
        open_session(&store, "one", &alice, 500);
        open_session(&store, "two", &alice, 500);

        assert_eq!(store.forget_every_session().unwrap(), 2);
        assert!(store.session("one").unwrap().is_none());
        assert!(store.session("two").unwrap().is_none());
        assert_eq!(
            store.account_named("alice").unwrap().map(|held| held.id),
            Some(alice.id),
            "it took the account with the sessions"
        );
    }

    /// A password change ends that account's sessions and leaves everybody
    /// else's.
    #[test]
    fn ending_one_accounts_sessions_leaves_the_others() {
        let (_dir, store) = store();
        let alice = account(&store, "alice");
        let bob = account(&store, "bob");
        open_session(&store, "alice-session", &alice, 500);
        open_session(&store, "bob-session", &bob, 500);

        assert!(matches!(
            store
                .set_password(&alice.id, "a new one", None, &by(), 200)
                .unwrap(),
            Replaced::Applied
        ));
        assert!(store.session("alice-session").unwrap().is_none());
        assert!(store.session("bob-session").unwrap().is_some());
    }

    /// The last administrator who can log in stays, and the check is inside the
    /// transaction that would change them. Two callers that each read it outside one
    /// both see the other administrator and both act. Found by review.
    #[test]
    fn the_last_administrator_who_can_log_in_stays() {
        let (_dir, store) = store();
        let alice = made(&store, "alice", Role::Admin, Some(verifier()));
        let bob = made(&store, "bob", Role::Admin, Some(verifier()));
        let by = Actor::nobody("test");

        // One of two can step down.
        let demote = Change {
            role: Some(Role::Viewer),
            ..Change::default()
        };
        assert!(matches!(
            store.change_account(&bob.id, &demote, &by, 200).unwrap(),
            Changed::Applied(_)
        ));

        // The last one cannot, and neither can they be removed.
        assert_eq!(
            store.change_account(&alice.id, &demote, &by, 300).unwrap(),
            Changed::LastAdministrator
        );
        assert_eq!(
            store.remove_account(&alice.id, &by, 300).unwrap(),
            Removed::LastAdministrator
        );
        assert_eq!(store.account(&alice.id).unwrap().unwrap().role, Role::Admin);

        // An administrator with no password does not count, because they cannot log
        // in. That is the state a setup token exists for.
        made(&store, "carol", Role::Admin, None);
        assert_eq!(
            store.change_account(&alice.id, &demote, &by, 400).unwrap(),
            Changed::LastAdministrator
        );
    }

    /// A change to more than one field is one transaction, so a refusal leaves none
    /// of it. A field at a time promoted an account and then answered 409 about the
    /// name. Found by review.
    #[test]
    fn a_change_that_is_refused_changes_nothing() {
        let (_dir, store) = store();
        let alice = made(&store, "alice", Role::Admin, Some(verifier()));
        made(&store, "keeper", Role::Admin, Some(verifier()));
        account(&store, "taken");
        let by = Actor::nobody("test");

        let asked = Change {
            name: Some(String::from("taken")),
            role: Some(Role::Viewer),
            display: Some(Some(String::from("Alice"))),
        };
        assert_eq!(
            store.change_account(&alice.id, &asked, &by, 200).unwrap(),
            Changed::NameTaken
        );

        let after = store.account(&alice.id).unwrap().unwrap();
        assert_eq!(after.name, "alice", "the name changed");
        assert_eq!(after.role, Role::Admin, "the role changed anyway");
        assert_eq!(after.display, None, "the display name changed anyway");
        let changed = store
            .account_changes(10)
            .unwrap()
            .into_iter()
            .any(|row| row.action != "create");
        assert!(!changed, "a refused change is in the history");
    }

    /// `count` token changes on one account, each at the time `at(n)` gives; the history then holds
    /// the `create` row first.
    fn token_changes(store: &AuthStore, count: usize, at: impl Fn(usize) -> i64) {
        let account = made(store, "alice", Role::Admin, Some(verifier()));
        for n in 0..count {
            let token = api_token(&format!("t{n}"), &account);
            store.put_token(&token, Some(&by()), at(n)).unwrap();
        }
    }

    /// The pages of the history cover each change once, in the order of the writes, and a change
    /// written between two reads moves no row of the older pages.
    #[test]
    fn the_pages_of_the_account_history_cover_each_change_once() {
        let (_dir, store) = store();
        token_changes(&store, 249, |n| 1000 + i64::try_from(n).unwrap());
        let mut seen = Vec::new();
        let mut before = None;
        let mut lengths = Vec::new();
        // Bounded, so a cursor that does not move fails here rather than looping.
        for _ in 0..10 {
            let page = store.account_changes_page(before, 100).unwrap();
            if page.is_empty() {
                break;
            }
            lengths.push(page.len());
            before = page.last().map(|(seq, _)| *seq);
            seen.extend(page.into_iter().map(|(seq, _)| seq));
        }
        assert_eq!(lengths, [100, 100, 50]);
        assert_eq!(seen, (1..=250).rev().collect::<Vec<u64>>());

        let top = store.account_changes_page(None, 100).unwrap();
        let cursor = top.last().map(|(seq, _)| *seq);
        let account = store.account_named("alice").unwrap().unwrap();
        store
            .put_token(&api_token("late", &account), Some(&by()), 5000)
            .unwrap();
        let next = store.account_changes_page(cursor, 100).unwrap();
        let seqs: Vec<u64> = next.iter().map(|(seq, _)| *seq).collect();
        assert_eq!(seqs, (51..=150).rev().collect::<Vec<u64>>());
        let newest = store.account_changes_page(None, 1).unwrap();
        assert_eq!(
            newest[0].0, 251,
            "control: the new row is on the first page"
        );
        assert!(
            store.account_changes_page(Some(1), 10).unwrap().is_empty(),
            "nothing is older than the first row"
        );
        let all = store.account_changes_page(None, 1000).unwrap();
        for before in [252, u64::MAX, u64::try_from(i64::MAX).unwrap() + 1] {
            assert_eq!(
                store.account_changes_page(Some(before), 1000).unwrap(),
                all,
                "before {before}"
            );
        }
    }

    /// The order is the order of the writes: a row written after the clock stepped back is listed
    /// first, though its `at` is the oldest.
    #[test]
    fn the_account_history_follows_the_writes_and_not_the_clock() {
        let (_dir, store) = store();
        token_changes(&store, 3, |n| 2000 - i64::try_from(n).unwrap() * 100);
        let page = store.account_changes_page(None, 10).unwrap();
        let ats: Vec<i64> = page.iter().map(|(_, change)| change.at).collect();
        assert_eq!(ats, [1800, 1900, 2000, 100], "{page:?}");
    }

    /// A backup, restored, answers the same `seq` for each row, so a page that a reader had open
    /// goes on after the restore.
    #[test]
    fn a_backup_keeps_the_seq_of_the_account_history() {
        let (dir, store) = store();
        token_changes(&store, 49, |n| 1000 + i64::try_from(n).unwrap());
        // A gap in the middle, so a copy that numbered the rows again would show.
        rusqlite::Connection::open(store.path())
            .unwrap()
            .execute("DELETE FROM account_changes WHERE rowid = 25", [])
            .unwrap();
        let copy = tempfile::tempdir().unwrap();
        let target = copy.path().join("auth.sqlite");
        crate::backup::online_backup(store.path(), &target).unwrap();
        let restored = AuthStore::open(copy.path()).unwrap();
        let kept = restored.account_changes_page(None, 1000).unwrap();
        assert_eq!(kept, store.account_changes_page(None, 1000).unwrap());
        let seqs: Vec<u64> = kept.iter().map(|(seq, _)| *seq).collect();
        let at = seqs.iter().position(|seq| *seq == 26).unwrap();
        assert_eq!(seqs[at + 1], 24, "the copy closed the gap");
        assert_eq!(seqs.len(), 49);
        drop(dir);
    }

    /// A change that happens writes its audit rows in the same transaction, with the
    /// actor's name as well as their identifier.
    #[test]
    fn a_change_records_itself_with_who_made_it() {
        let (_dir, store) = store();
        let alice = made(&store, "alice", Role::Admin, Some(verifier()));
        made(&store, "keeper", Role::Admin, Some(verifier()));
        let by = Actor {
            id: String::from("account-9"),
            name: String::from("keeper"),
        };

        let asked = Change {
            name: Some(String::from("alice.cooper")),
            role: Some(Role::Operator),
            display: Some(Some(String::from("Alice"))),
        };
        assert!(matches!(
            store.change_account(&alice.id, &asked, &by, 200).unwrap(),
            Changed::Applied(_)
        ));

        let history: Vec<AccountChange> = store
            .account_changes(10)
            .unwrap()
            .into_iter()
            .filter(|row| row.action != "create")
            .collect();
        assert_eq!(history.len(), 3, "{history:?}");
        for row in &history {
            assert_eq!(row.actor, "account-9");
            assert_eq!(row.actor_name, "keeper");
            assert_eq!(row.account, alice.id);
            // The name at the time, not the name it became.
            assert_eq!(row.name, "alice");
        }
        let actions: std::collections::BTreeSet<&str> =
            history.iter().map(|row| row.action.as_str()).collect();
        assert_eq!(actions, ["display", "rename", "role"].into_iter().collect());
    }

    /// A password is written only while the verifier is the one the caller checked.
    /// Otherwise a change made while the caller was hashing is overwritten by a
    /// decision taken before it. Found by review.
    #[test]
    fn a_password_is_not_written_over_a_newer_one() {
        let (_dir, store) = store();
        let alice = account(&store, "alice");
        let by = Actor::nobody("test");
        let first = alice.verifier.clone().expect("a verifier");

        // Somebody else changes it first.
        assert!(matches!(
            store
                .set_password(&alice.id, "the newer one", None, &by, 200)
                .unwrap(),
            Replaced::Applied
        ));

        // The caller who checked the old one is refused rather than overwriting it.
        assert_eq!(
            store
                .set_password(&alice.id, "from the old check", Some(&first), &by, 300)
                .unwrap(),
            Replaced::Moved
        );
        assert_eq!(
            store
                .account(&alice.id)
                .unwrap()
                .unwrap()
                .verifier
                .as_deref(),
            Some("the newer one")
        );
    }

    /// A password change ends the sessions in the same transaction, and a login that
    /// checked the old password cannot then start one. Found by review.
    #[test]
    fn a_password_change_fences_a_login_that_was_in_flight() {
        let (_dir, store) = store();
        let alice = account(&store, "alice");
        let by = Actor::nobody("test");
        let first = alice.verifier.clone().expect("a verifier");
        open_session(&store, "old", &alice, 500);

        assert!(matches!(
            store
                .set_password(&alice.id, "the newer one", None, &by, 200)
                .unwrap(),
            Replaced::Applied
        ));
        assert!(
            store.session("old").unwrap().is_none(),
            "the sessions outlived the password"
        );

        // The login was hashing while that happened, so its session is refused.
        assert!(
            !store
                .start_session(&session("late", &alice, 500), &first)
                .unwrap(),
            "a session was started with the password that was replaced"
        );
        assert!(store.session("late").unwrap().is_none());

        // And a login against the new one works.
        assert!(
            store
                .start_session(&session("fresh", &alice, 500), "the newer one")
                .unwrap()
        );
    }
}
