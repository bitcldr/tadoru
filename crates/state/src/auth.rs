//! The part `auth` of the state file: the accounts, and what proves one.
//!
//! The whole account lives here: the name, the role, the password verifier, the
//! tokens and the sessions. Those parts have one lifecycle, so a create,
//! a rename, a delete, a backup and a restore treat them together. An earlier
//! design kept the name and the role in `users.toml` and the rest here, and that
//! split one object across two consistency boundaries: nothing could change both
//! in one transaction, a rename disconnected a credential, and a restore of one
//! half moved authority between installations.
//!
//! Secrets are still never configuration. What changed is which side the identity is on, not
//! whether a verifier may sit in a file somebody edits.
//!
//! One writer. `synchronous=FULL`, because a lost write here is an account change
//! that appeared to work and did not.
//!
//! The part is never made again: a start that finds it damaged refuses, and a restore is the way
//! back. Only the start and the restore make the state file, so no account command makes a file
//! that hides a loss. Each write of the server goes through the write queue of the process: the
//! ask, the mutex of the part by the deadline of the ask, then one `BEGIN IMMEDIATE` inside the
//! queue. An account command beside the server is another process, which the queue does not
//! order: its writes wait for the lock of SQLite through the busy timeout of its connection.
//!
//! This file is the schema and the reading and writing of it. What the values mean is decided by
//! `tadoru_core::verifier` and by the code of the setup token and of the session in the crate
//! `api`: how a password becomes a verifier, how a setup token is minted and spent, and what a
//! session is worth.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sqlite_base::part::{Busy, Part};
use sqlite_base::write::{Checkpoint, WriteQueue};
use tadoru_core::{Acting, Role, UnixSeconds, WayIn};

use crate::error::StoreError;
use crate::open::Migration;
use crate::part_lock::{PartLock, Taken};

/// The longest wait of a write of a command of a person, such as `tadoru accounts`, for the lock
/// of the state file. The write queue of the server does not order another process, so its writers
/// can take the lock before such a command again and again: the command waits longer than the
/// deadline of a write of the server.
pub const COMMAND_WAIT: Duration = Duration::from_secs(30);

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
/// The part has no prerelease state root: the state file came after the last of them.
pub(crate) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: "
        -- The whole account in one place: who somebody is, what they may do, and what proves it.
        -- The role used to live in a `users.toml`, and that split one object across two consistency
        -- boundaries: a rename disconnected a credential, a delete waited for a later pass to
        -- finish it, and a restore of one half moved authority between installations.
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
            -- The verifier, not the password, as `tadoru_core::verifier` writes it. The string
            -- carries its own parameters so that changing them does not need a migration.
            verifier    TEXT,
            created_at  INTEGER NOT NULL,
            updated_at  INTEGER NOT NULL
        ) STRICT;

        -- Tokens that stand in for a password: the one-time setup token and the API tokens that
        -- follow it. The token itself is not here, only what proves one: a caller presenting a
        -- token is checked against `verifier`, the same way a password is.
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
            -- When it stops working, or null for a token that does not expire. An API token that
            -- never expires is a deliberate choice, and a setup token always has one.
            expires_at  INTEGER,
            -- When it was used up. A setup token is spent once. An API token is
            -- never spent, and this stays null for it.
            spent_at    INTEGER,
            -- What each kind is. A setup token acts as nobody and always expires, because one that
            -- lived for ever would be a way in that nothing closes. An API token always acts as
            -- somebody, because a token that acts as nobody can do nothing. Enforced here rather
            -- than in the code that writes it, so no caller can leave it out. Found by review. The
            -- last line is not a loophole. A newer build can add a kind with rules of its own, and
            -- this build must be able to hold that row and refuse to read it, which is the same
            -- rule as refusing a newer schema version. What it must not do is quietly accept a
            -- **known** kind that breaks the rules above.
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

        -- A logged-in browser. A program sends a token on every request and needs none of this. A
        -- browser sends a cookie, and a cookie is sent whether or not the page meant to send it. So
        -- a session carries a second value that only a page which read it can send back, which is
        -- what stops another site from making a request in this account's name.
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

            -- A session cannot name an account that does not exist, and it goes when the account
            -- does. So changing a password is not enough to end other sessions, and removing the
            -- account is. A session is node-local, so this delete happens on each node as it
            -- applies the command that carries the removal.
            FOREIGN KEY (account) REFERENCES accounts (id) ON DELETE CASCADE
        ) STRICT;

        CREATE INDEX sessions_by_owner ON sessions (account);
        CREATE INDEX sessions_by_expiry ON sessions (expires_at);

        -- What was done to an account, and by whom. The role used to be configuration, so a role
        -- change was a revision in the generation history and the audit came free. An account is
        -- not configuration now, so the record lives with the object it describes, the same way the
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
    },
    Migration {
        version: 2,
        statements: "
        -- A group of accounts. It gives its role and its rights to each member. The name says
        -- `account`, because `clients.toml` has groups of clients.
        CREATE TABLE account_groups (
            -- Immutable, and never used again.
            id          TEXT    PRIMARY KEY,
            name        TEXT    NOT NULL UNIQUE,
            -- `limited`, or the role of an account. Read back into a type, so a word that this
            -- build does not know refuses each member.
            role        TEXT    NOT NULL,
            created_at  INTEGER NOT NULL,
            updated_at  INTEGER NOT NULL
        ) STRICT;

        -- The members that an administrator added by hand.
        CREATE TABLE group_members (
            account_group TEXT NOT NULL REFERENCES account_groups (id) ON DELETE CASCADE,
            account       TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
            PRIMARY KEY (account_group, account)
        ) STRICT;

        CREATE INDEX group_members_by_account ON group_members (account);

        -- A right on a part of the server, of one account or of one group.
        CREATE TABLE section_rights (
            account       TEXT REFERENCES accounts (id) ON DELETE CASCADE,
            account_group TEXT REFERENCES account_groups (id) ON DELETE CASCADE,
            section       TEXT NOT NULL,
            level         TEXT NOT NULL,
            CHECK ((account IS NULL) <> (account_group IS NULL))
        ) STRICT;

        CREATE UNIQUE INDEX section_rights_by_account ON section_rights (account, section)
            WHERE account IS NOT NULL;
        CREATE UNIQUE INDEX section_rights_by_group ON section_rights (account_group, section)
            WHERE account_group IS NOT NULL;

        -- A right on one zone, by its apex: a zone can move to another id and keeps its name.
        CREATE TABLE zone_rights (
            account       TEXT REFERENCES accounts (id) ON DELETE CASCADE,
            account_group TEXT REFERENCES account_groups (id) ON DELETE CASCADE,
            -- In lower case, with the root dot, and in one spelling of each escape.
            apex          TEXT NOT NULL,
            level         TEXT NOT NULL,
            CHECK ((account IS NULL) <> (account_group IS NULL))
        ) STRICT;

        CREATE UNIQUE INDEX zone_rights_by_account ON zone_rights (account, apex)
            WHERE account IS NOT NULL;
        CREATE UNIQUE INDEX zone_rights_by_group ON zone_rights (account_group, apex)
            WHERE account_group IS NOT NULL;
    ",
    },
    // How the actor of a change came to the server, the public identifier of the session or the token,
    // and the address. `ADD COLUMN` touches no row, so a row from before this migration holds none.
    Migration {
        version: 3,
        statements: "
        ALTER TABLE account_changes ADD COLUMN how TEXT;
        ALTER TABLE account_changes ADD COLUMN credential TEXT;
        ALTER TABLE account_changes ADD COLUMN client TEXT;
    ",
    },
    // The logins, the logouts and the ends of a session.
    Migration {
        version: 4,
        statements: session_acts::MIGRATION_4,
    },
    // The role and the display name before a change. The detail of a row has the one after it. A row
    // from before the column does not say, and an empty text is no display name.
    Migration {
        version: 5,
        statements: "ALTER TABLE account_changes ADD COLUMN was TEXT;",
    },
    // The end of the time that the audit keeps the acts of the sessions.
    Migration {
        version: 6,
        statements: session_acts::MIGRATION_6,
    },
    // An account that is off, and the mark of an account. The columns of the sessions and of the tokens
    // are empty until something writes them.
    Migration {
        version: 7,
        statements: in_use::MIGRATION_7,
    },
    // When a session last proved its caller. The tokens have their column from version 7.
    Migration {
        version: 8,
        statements: "ALTER TABLE sessions ADD COLUMN last_used_at INTEGER;",
    },
    Migration {
        version: second_factor::SINCE,
        statements: second_factor::MIGRATION,
    },
    Migration {
        version: outside::SINCE,
        statements: outside::MIGRATION,
    },
];

/// The version of the part that this build writes.
pub(crate) fn newest() -> u32 {
    MIGRATIONS
        .iter()
        .map(|step| step.version)
        .max()
        .unwrap_or(0)
}

/// What a token is for.
///
/// An enum rather than a string, so a caller cannot invent a kind and a row this
/// build does not understand is a refusal rather than something taken for one of
/// these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// The one-time token a first boot writes, which can only be used to create
    /// the first real credential.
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
    pub created_at: UnixSeconds,
    pub expires_at: Option<UnixSeconds>,
    pub spent_at: Option<UnixSeconds>,
}

impl Token {
    /// Whether this token can still be presented, at this moment.
    ///
    /// Spent or expired is not usable. Both are checked here rather than by each
    /// caller, because a caller that forgets one accepts a token that should be
    /// dead.
    pub fn usable_at(&self, now: UnixSeconds) -> bool {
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
    pub created_at: UnixSeconds,
    pub expires_at: UnixSeconds,
}

impl Session {
    /// Whether this session can still be presented, at this moment.
    pub fn usable_at(&self, now: UnixSeconds) -> bool {
        now < self.expires_at
    }
}

/// One account, whole.
///
/// The identity and what proves it in one row, because they have one lifecycle.
/// `verifier` is `None` for an account that exists and cannot log in,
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
    pub created_at: UnixSeconds,
    pub updated_at: UnixSeconds,
    /// Since when it is off, or `None` for an account in use. Nobody logs in to one that is off, and its
    /// tokens rest.
    pub disabled_at: Option<UnixSeconds>,
    /// What a slow check of this account stands on.
    pub mark: AccountMark,
}

impl Account {
    /// Whether this account can be logged into at all.
    ///
    /// A verifier has to be there **and** be one a password can be checked against. A
    /// row holding a damaged verifier used to answer yes, so the last administrator who
    /// could really log in was allowed to step down and no setup token was written: a
    /// server nobody could administer and nothing said so. Found by review.
    pub fn can_log_in(&self) -> bool {
        self.disabled_at.is_none() && self.has_password()
    }

    /// Whether it has a password that one can be checked against, also where it is off.
    pub fn has_password(&self) -> bool {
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
    /// `true` turns the account off, and `false` on again.
    pub disabled: Option<bool>,
}

/// What `change_account` did.
///
/// One outcome type per operation, rather than one shared list of everything that can go wrong with
/// an account. A shared list makes every caller handle what cannot happen to it: a removal had to
/// answer about a name being taken, and a password change about the last administrator. A caller
/// that has to write an arm for an unreachable state writes a guess there, so the type makes those
/// states unrepresentable. Found by review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changed {
    /// It happened.
    Applied {
        /// The account after the change.
        account: Account,
        /// What the switch of the account did, or `None` where it did not move: the change left it alone,
        /// or the account was already as asked.
        switched: Option<Switched>,
    },
    /// There is no such account.
    Missing,
    /// It is the last account that can administer and log in, so its role stays.
    LastAdministrator,
    /// The new name belongs to somebody else.
    NameTaken,
    /// It needs a proof of the person, and none stands. Nothing changed.
    Unproved(Unproved),
}

/// What the switch of an account did, by the rows that its own transaction read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switched {
    /// The account went off, and this many sessions that still counted ended.
    Off { sessions: usize },
    /// The account is on again. This many of its API tokens did not end, and `resting` of them wait for a login of the
    /// person at the provider. A command on the host cannot judge such a login, so there they always wait.
    On { tokens: usize, resting: usize },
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
    /// Nobody who can do it stands behind it. Nothing changed.
    Unproved(Unproved),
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

/// Why a setup token made no administrator. Nothing is written, and the token is not spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotRedeemed {
    /// The token does not exist, it is no setup token, it is spent, or it ran out. Or an administrator can log in.
    Unusable,
    /// [`AdministratorLogin::NotKnown`]: the token of somebody else must not take over a server that has an
    /// administrator.
    NotKnown,
}

/// What `set_password` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replaced {
    /// The verifier is the new one, and that account's sessions and API tokens are over.
    Applied {
        /// How many API tokens of the account ended with the old password.
        tokens_ended: usize,
    },
    /// There is no such account.
    Missing,
    /// It needs a proof of the person, and none stands. Nothing changed.
    Unproved(Unproved),
    /// The verifier is not the one the caller checked against, so somebody else
    /// changed the password first.
    Moved,
    /// The second factor of the account is on, so its current password alone changes nothing.
    FactorOn,
    /// The code of the second factor was right, and another write used it first.
    CodeUsed,
}

/// What was done to an account: the words of the column `action` that this build knows.
///
/// The column stays free text. A newer build can write a word that is not here, and the history
/// still lists its row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountAction {
    Create,
    Rename,
    Role,
    Display,
    Password,
    Delete,
    Token,
    RevokeToken,
    GroupCreate,
    GroupRename,
    GroupRole,
    GroupDelete,
    /// The account of the row came into a group.
    MemberAdd,
    MemberRemove,
    /// A right of the account of the row came, went or changed its level.
    Right,
    GroupRight,
    /// The account was turned off: its sessions ended, and its tokens rest.
    Disable,
    Enable,
    /// The second factor and the recovery codes of the account were taken away, and sessions of it ended.
    FactorOff,
    /// The second factor of the account came on, with new recovery codes, and its other sessions ended.
    FactorOn,
    /// The account got new recovery codes in place of the old ones.
    RecoveryCodes,
    /// A group of a login provider gives the group of the row from now on.
    GroupMap,
    GroupUnmap,
    /// The link of the account to a login provider was taken away.
    LinkRemove,
    /// The account got a link to a login provider.
    LinkAdd,
    /// A login changed the groups that a login provider gives the account.
    ProviderGroups,
}

impl AccountAction {
    /// Every action.
    pub const ALL: [Self; 26] = [
        Self::Create,
        Self::Rename,
        Self::Role,
        Self::Display,
        Self::Password,
        Self::Delete,
        Self::Token,
        Self::RevokeToken,
        Self::GroupCreate,
        Self::GroupRename,
        Self::GroupRole,
        Self::GroupDelete,
        Self::MemberAdd,
        Self::MemberRemove,
        Self::Right,
        Self::GroupRight,
        Self::Disable,
        Self::Enable,
        Self::FactorOff,
        Self::FactorOn,
        Self::RecoveryCodes,
        Self::GroupMap,
        Self::GroupUnmap,
        Self::LinkRemove,
        Self::LinkAdd,
        Self::ProviderGroups,
    ];

    /// The word that the store holds for this action.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Rename => "rename",
            Self::Role => "role",
            Self::Display => "display",
            Self::Password => "password",
            Self::Delete => "delete",
            Self::Token => "token",
            Self::RevokeToken => "revoke-token",
            Self::GroupCreate => "group-create",
            Self::GroupRename => "group-rename",
            Self::GroupRole => "group-role",
            Self::GroupDelete => "group-delete",
            Self::MemberAdd => "member-add",
            Self::MemberRemove => "member-remove",
            Self::Right => "right",
            Self::GroupRight => "group-right",
            Self::Disable => "disable",
            Self::Enable => "enable",
            Self::FactorOff => "totp-off",
            Self::FactorOn => "totp-on",
            Self::RecoveryCodes => "recovery-codes",
            Self::GroupMap => "group-map",
            Self::GroupUnmap => "group-unmap",
            Self::LinkRemove => "link-remove",
            Self::LinkAdd => "link-add",
            Self::ProviderGroups => "provider-groups",
        }
    }

    /// The action that a word names, or `None` for one this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|action| action.label() == label)
    }
}

/// Every account in `connection`, by name.
fn every_account(connection: &Connection) -> Result<Vec<Account>, StoreError> {
    let failed = |error| StoreError::failed("listing the accounts", &error);
    let mut statement = connection
        .prepare(
            "SELECT id, name, role, display, verifier, created_at, updated_at, disabled_at, mark
             FROM accounts ORDER BY name",
        )
        .map_err(failed)?;
    let rows = statement.query_map([], read_account).map_err(failed)?;
    let mut accounts = Vec::new();
    for row in rows {
        accounts.push(row.map_err(failed)??);
    }
    Ok(accounts)
}

/// Something that was done to an account.
///
/// The audit of the accounts, which used to come free from the generation history
/// when a role was configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountChange {
    pub at: UnixSeconds,
    /// Who did it: an account identifier, or `setup` or `cli`.
    pub actor: String,
    /// The name that actor had at the time, for a reader.
    pub actor_name: String,
    /// `None` for a word this build does not know. The column takes no `NULL`, so no row is
    /// written without an action.
    pub action: Option<AccountAction>,
    /// Which account it was done to, or which group of accounts, by identifier.
    pub account: String,
    /// The name at the time, so a reader does not have to join a row that may be
    /// gone.
    pub name: String,
    pub detail: Option<String>,
    /// What `detail` was before, for a new role and a new display name, where an empty text is no
    /// display name. `None` for each other action, whose detail or name says it, and for a row from
    /// before the column.
    pub was: Option<String>,
    /// How the actor came to the server. `None` for a row from before the column, and for a word that
    /// this build does not know.
    pub how: Option<WayIn>,
    /// The public identifier of the session or the token of the actor, and never of a token that the
    /// change made or revoked.
    pub credential: Option<String>,
    /// The address of the actor. `None` on the socket and in a row from before the column.
    pub client: Option<IpAddr>,
}

impl AccountChange {
    /// The actors for the changes nobody is logged in for.
    pub const SETUP: &'static str = Acting::SETUP;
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
/// numbers the rows again makes it refuse. A change that runs a full `VACUUM` in place
/// here first gives `account_changes` an `INTEGER PRIMARY KEY` of its own. The version of the map of a login
/// provider counts on the same numbers. No code deletes a row of the history, so while the store runs
/// a `seq` never moves and is never handed out twice. A restore of an older backup puts the whole
/// file back: the history is then the archive's, later changes take the numbers after it, and a
/// reader starts again at the first page. A `seq` is a cursor of one server, as each node writes
/// its own state file.
#[derive(Debug)]
pub struct AuthStore {
    connection: PartLock,
    /// The state file, whose write-ahead log the cut empties.
    path: PathBuf,
    /// How the connection waits for the lock of the file: by the deadline of each write of the
    /// server, or by the busy timeout of a command of a person.
    busy: Busy,
    /// Why the write-ahead log holds frames that the last cut of this store could not take, or
    /// `None` after a cut. The gauge [`names::LOG_CUT_PENDING`] follows it.
    pending: Mutex<Option<String>>,
    /// The last uses of the credentials that the next write takes.
    uses: last_use::LastUses,
    /// The number of the newest answer of a login provider.
    answers: outside::login::Answers,
}

/// The names of the metrics of this store.
pub mod names {
    /// 1 while the write-ahead log of `state.sqlite` holds frames that the last cut of this
    /// process could not take, and 0 after a cut.
    pub const LOG_CUT_PENDING: &str = "dns_auth_log_cut_pending";
}

/// What a cut of the write-ahead log of `state.sqlite` did.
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

/// Set the gauge [`names::LOG_CUT_PENDING`] to `pending`, the state of the cut, read under its
/// lock.
fn gauge_of(pending: &Option<String>) {
    metrics::gauge!(names::LOG_CUT_PENDING).set(if pending.is_some() { 1.0 } else { 0.0 });
}

/// The most that `state.sqlite-wal` keeps on the disk after SQLite resets it, in bytes: a log that a
/// long reader let grow goes back to this, even where a cut never ends.
pub const LOG_LIMIT: i64 = 1024 * 1024;

impl AuthStore {
    /// Open the part in the state file of `state_root`, for a command of a person beside the
    /// server, such as `tadoru accounts`: its writes wait up to [`COMMAND_WAIT`] for the lock of
    /// the file. The file must stand, so the call makes no file and no directory: a start or a
    /// restore makes it. A start of the server opens the part from `OpenedState` alone.
    ///
    /// # Errors
    ///
    /// The errors of the open of a part, among them [`StoreError::NoStateFile`] where no start
    /// made the file, and [`StoreError::PublicationPending`] where a publication of a new file
    /// stands, which a start or a restore finishes.
    pub fn open(state_root: &Path) -> Result<Self, StoreError> {
        Self::open_waiting(state_root, Busy::Timeout(COMMAND_WAIT))
    }

    /// Open the part, with `busy` as the way that its connection waits for the lock of the file.
    pub(crate) fn open_waiting(state_root: &Path, busy: Busy) -> Result<Self, StoreError> {
        // The open sets `secure_delete = ON`: the cells that a delete drops and the pages that it
        // frees hold zeros, so no verifier of a removed account or an old password stays in them.
        // It sets the limit of the log and `foreign_keys` too, which the reference in `tokens`
        // needs.
        crate::state_file::hooks::count_a_writer_open();
        let connection = sqlite_base::part::open_part(state_root, Part::Auth, MIGRATIONS, busy)?;
        // The file that the open resolved, which the cut and the messages name. Only an
        // administrator names the state file.
        let path = connection
            .path()
            .map_or_else(|| state_root.to_path_buf(), PathBuf::from);
        // A log that a long reader let grow goes back to this at its next reset.
        let limit: i64 = connection
            .query_row("PRAGMA journal_size_limit", [], |row| row.get(0))
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        if limit != LOG_LIMIT {
            return Err(StoreError::Unopenable {
                path: path.clone(),
                problem: format!("would not bound its write-ahead log, and reports {limit}"),
            });
        }
        // A version number is not enough on its own here: a part whose row says version 1 and
        // that lost a table opens, and then fails at the first login. Asking the file what it
        // holds is the check that catches it at the door. Every table, not only the accounts.
        // Found by review, twice.
        tables_stand(&connection, &path)?;
        outside::live::count_on(&connection, false)
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        let answers = outside::login::Answers::of(&connection)
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        Ok(Self {
            connection: PartLock::new(Part::Auth, connection),
            path,
            busy,
            pending: Mutex::new(None),
            uses: last_use::LastUses::default(),
            answers,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Cut the write-ahead log where a cut is owed or the log holds frames, whoever wrote them: the
    /// retry of the server, at its start and every minute. It never waits for a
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
    /// recorder of metrics installed after that cut.
    pub fn publish_log_cut(&self) {
        // The lock of the state is held through the set of the gauge, as a cut holds it, so a cut
        // between the read and the set cannot be written over.
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hooks::after_publish_read();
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
    /// a commit that deleted a row or replaced a verifier. The commit stands
    /// whatever the cut does: a cut that does not end marks the cut pending, and logs it once.
    fn cut(&self, connection: &Connection) -> LogCut {
        hooks::stop_before_cut();
        let cut = checkpoint(connection, &self.path, self.busy);
        let now = match &cut {
            LogCut::Pending(problem) => Some(problem.clone()),
            LogCut::Cut | LogCut::Clean => None,
        };
        // The state and its gauge change under one hold of the lock.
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
            // The line says that the log was not cut, and not that it holds a deleted row: a login
            // leaves frames too.
            (None, Some(problem)) => tracing::warn!(
                path = %self.path.display(),
                %problem,
                "the write-ahead log of the state file could not be cut, so it can keep older copies \
                 of the rows that changed. The server retries every minute"
            ),
            (Some(_), None) => tracing::info!(
                path = %self.path.display(),
                "the write-ahead log of the state file is cut"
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
    /// An administrator, and an account that has a password from the start, need a proof of the person
    /// behind `vouch`. Without one nothing is made.
    ///
    /// One call rather than a create and then a write for each field. Every mutation
    /// this store exposes keeps its invariants and writes its own history, because two
    /// ways to change an account are two ways to leave one half changed. Found by
    /// review.
    #[allow(
        clippy::too_many_arguments,
        reason = "each part of an account is one argument, and none has a good default"
    )]
    pub fn create_account(
        &self,
        name: &str,
        role: Role,
        display: Option<&str>,
        verifier: Option<&str>,
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<Result<Account, Unproved>, StoreError> {
        allowed_name(name)?;
        if let Some(display) = display {
            allowed_display(display)?;
        }
        if let Some(verifier) = verifier {
            short_enough("verifier", verifier)?;
        }

        // Retried on an identifier that is taken, so a collision is not reported as a
        // name that is taken. Two random identifiers colliding does not happen at this
        // scale, and answering the wrong question when it does is the kind of defect
        // nobody finds. Found by review. Each try is a write of its own: a try that meets a
        // taken identifier wrote nothing.
        for _ in 0..IDENTIFIER_TRIES {
            let account = Account {
                id: new_account_id(),
                name: name.to_string(),
                role,
                display: display.map(ToString::to_string),
                verifier: verifier.map(ToString::to_string),
                created_at: now,
                updated_at: now,
                disabled_at: None,
                mark: AccountMark::generate(),
            };
            let made = self.write_proved(
                |transaction| {
                    let needed = role == Role::Admin || verifier.is_some();
                    if let Err(unproved) = vouch.stands(transaction, needed)? {
                        return Ok(Err(unproved));
                    }
                    match insert_account(transaction, &account) {
                        Ok(_) => {}
                        Err(error) if taken_identifier(&error) => return Ok(Ok(false)),
                        Err(error) if taken_name(&error) => {
                            return Err(StoreError::refused(&TAKEN_NAME));
                        }
                        Err(error) => return Err(StoreError::failed("making an account", &error)),
                    }
                    write_change(
                        transaction,
                        now,
                        by,
                        AccountAction::Create,
                        (&account.id, &account.name),
                        Some(role.label()),
                    )?;
                    Ok(Ok(true))
                },
                // An identifier that is taken gives the proof back for the next try.
                |made| *made == Ok(true),
                |_| false,
            )?;
            match made {
                Ok(true) => return Ok(Ok(account)),
                Ok(false) => {}
                Err(unproved) => return Ok(Err(unproved)),
            }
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
                "SELECT id, name, role, display, verifier, created_at, updated_at, disabled_at, mark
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
                "SELECT id, name, role, display, verifier, created_at, updated_at, disabled_at, mark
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
        every_account(&self.locked())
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
                "SELECT rowid, at, actor, actor_name, action, account, name, detail, how,
                        credential, client, was
                 FROM account_changes WHERE rowid < ?1 ORDER BY rowid DESC LIMIT ?2",
            )
            .map_err(|error| StoreError::failed("reading the account history", &error))?;
        let rows = statement
            .query_map(params![before, limit], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    AccountChange {
                        at: UnixSeconds::new(row.get(1)?),
                        actor: row.get(2)?,
                        actor_name: row.get(3)?,
                        action: AccountAction::from_label(&row.get::<_, String>(4)?),
                        account: row.get(5)?,
                        name: row.get(6)?,
                        detail: row.get(7)?,
                        how: row
                            .get::<_, Option<String>>(8)?
                            .and_then(|word| WayIn::from_label(&word)),
                        credential: row.get(9)?,
                        client: row
                            .get::<_, Option<String>>(10)?
                            .and_then(|text| text.parse().ok()),
                        was: row.get(11)?,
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
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<Changed, StoreError> {
        if let Some(name) = &asked.name {
            allowed_name(name)?;
        }
        if let Some(Some(display)) = &asked.display {
            allowed_display(display)?;
        }

        self.write_proved(
            |transaction| changed(transaction, id, asked, vouch, by, now),
            |changed| matches!(changed, Changed::Applied { .. }),
            // An account that went off lost its sessions.
            |changed| {
                matches!(
                    changed,
                    Changed::Applied {
                        switched: Some(Switched::Off { .. }),
                        ..
                    }
                )
            },
        )
    }

    /// Remove an account, with the same guard and the same audit, in one transaction.
    pub fn remove_account(
        &self,
        id: &str,
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<Removed, StoreError> {
        self.write_proved(
            |transaction| match vouch.stands(transaction, false)? {
                Ok(()) => removed(transaction, id, by, now),
                Err(unproved) => Ok(Removed::Unproved(unproved)),
            },
            |removed| matches!(removed, Removed::Applied(_)),
            |removed| matches!(removed, Removed::Applied(_)),
        )
    }

    /// Set a password, end that account's sessions and API tokens, and record it, in one
    /// transaction.
    ///
    /// `expected` is what the caller stood on, such as its session and the current password. The write
    /// happens only while all of it holds, so a change made while the caller was hashing is not overwritten
    /// by a decision taken before it, and a session that ended by then changes nothing. Found by review.
    /// Without one it takes the account as it is, and an account that is off stays off. A write that stands
    /// on nothing replaces the password of somebody else, so it needs a proof of the person behind `vouch`.
    pub fn set_password(
        &self,
        id: &str,
        verifier: &str,
        expected: Option<Stood<'_>>,
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<Replaced, StoreError> {
        short_enough("verifier", verifier)?;

        self.write_proved(
            |transaction| {
                let account = one_account(transaction, id)?;
                // The own password is the proof of its own change and needs no right. A proof that comes is
                // spent in any case.
                let asks = expected.is_none() || matches!(vouch, Vouch::Person(..));
                if asks
                    && let Err(unproved) =
                        vouch.stands(transaction, expected.is_none() && account.is_some())?
                {
                    return Ok(Replaced::Unproved(unproved));
                }
                let Some(account) = account else {
                    return Ok(Replaced::Missing);
                };
                if let Some(expected) = expected {
                    match expected.holds(transaction, &account)? {
                        PasswordWrite::Done => {}
                        PasswordWrite::Moved => return Ok(Replaced::Moved),
                        PasswordWrite::FactorOn => return Ok(Replaced::FactorOn),
                        PasswordWrite::CodeUsed => return Ok(Replaced::CodeUsed),
                    }
                }

                transaction
                    .execute(
                        "UPDATE accounts SET verifier = ?2, updated_at = ?3, mark = ?4 WHERE id = ?1",
                        params![id, verifier, now.value(), AccountMark::generate().bytes()],
                    )
                    .map_err(|error| StoreError::failed("writing a verifier", &error))?;
                write_change(
                    transaction,
                    now,
                    by,
                    AccountAction::Password,
                    (&account.id, &account.name),
                    None,
                )?;
                let tokens_ended =
                    end_every_way_in(transaction, &account.id, &account.name, by, now)?;
                Ok(Replaced::Applied { tokens_ended })
            },
            |replaced| matches!(replaced, Replaced::Applied { .. }),
            |replaced| matches!(replaced, Replaced::Applied { .. }),
        )
    }

    /// Start a session, but only while the account is on and has the mark that the login read with the
    /// password it checked.
    ///
    /// A login hashes a password and then writes a session, and a password reset can
    /// land in between. Without this the reset deletes the sessions and the login
    /// then writes one made with the password the reset replaced. Found by review. The same holds for an
    /// account that goes off, and for one that is on again by then: only the mark tells that one.
    ///
    /// A second factor that is on refuses a session with no code, whatever the mark is: the password alone proves
    /// nobody then. The write asks for itself, so a factor that came on during the hash refuses it too. A code is
    /// used up here, and only where all else holds.
    ///
    /// The login is in the ledger of the sessions, in the same write. The name is the one that the
    /// account has in that write. The session keeps where it came from, `from`, and the sessions of the
    /// account past [`SESSIONS_OF_AN_ACCOUNT`] end in that write too.
    pub fn start_session<'a>(
        &self,
        session: &Session,
        stands: impl Into<LoginStands<'a>>,
        from: impl Into<LoginFrom>,
    ) -> Result<PasswordWrite, StoreError> {
        let LoginStands { mark, code } = stands.into();
        if code.is_some_and(|code| !code.is_of(&session.account)) {
            return Err(StoreError::refused(
                &"the code of a second factor starts a session of its own account alone",
            ));
        }
        let from = from.into();
        // Whether the limit of the sessions ended one, which the cut of the log then has to know.
        let ended = std::cell::Cell::new(false);
        short_enough("session", &session.id)?;
        short_enough("verifier", &session.verifier)?;
        short_enough("account", &session.account)?;
        short_enough("csrf", &session.csrf)?;

        self.write_proved(
            |transaction| {
                if code.is_none() && second_factor::refuses_password(transaction, &session.account)
                {
                    return Ok(PasswordWrite::FactorOn);
                }
                let started = transaction
                    .execute(
                        "INSERT INTO sessions (id, verifier, account, csrf, created_at, expires_at)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6
                 FROM accounts WHERE id = ?3 AND mark = ?7 AND disabled_at IS NULL",
                        params![
                            session.id,
                            session.verifier,
                            session.account,
                            session.csrf,
                            session.created_at.value(),
                            session.expires_at.value(),
                            mark.bytes(),
                        ],
                    )
                    .map_err(|error| StoreError::failed("starting a session", &error))?;
                if started == 0 {
                    return Ok(PasswordWrite::Moved);
                }
                if let Some(code) = code
                    && !code.use_up(transaction, session.created_at)?
                {
                    return Ok(PasswordWrite::CodeUsed);
                }
                ended.set(logged_in(transaction, session, &from)?);
                Ok(PasswordWrite::Done)
            },
            |written| written.is_done(),
            |_| ended.get(),
        )
    }

    /// Store a token that acts as an account. The identifier is the caller's, and it is what a presented
    /// token names.
    ///
    /// The write and the history row are one transaction, the same as every other change to an
    /// account. A token is a credential, so a history that records a password change and not a token
    /// somebody made is a history that answers half the question.
    pub fn put_token(
        &self,
        token: &Token,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let Some(account) = token.account.as_deref() else {
            return Err(StoreError::refused(
                &"a token with no account has no history to record it in",
            ));
        };
        self.write(
            |transaction| {
                if one_account(transaction, account)?
                    .is_some_and(|found| found.disabled_at.is_some())
                {
                    return Err(StoreError::refused(&"the account of the token is off"));
                }
                insert_token(transaction, token)?;
                record_token(transaction, token, by, now)
            },
            |()| false,
        )
    }

    /// Store the setup token. It acts as no account, so no history records it.
    pub fn put_setup_token(&self, token: &Token) -> Result<(), StoreError> {
        if token.kind != TokenKind::Setup {
            return Err(StoreError::refused(&"only a setup token has no history"));
        }
        self.write(|transaction| insert_token(transaction, token), |()| false)
    }

    /// Store an API token that acts as its account, for the person that `proved` names, but only while all that
    /// the proof stood on holds. [`PasswordWrite::Moved`] means that something changed while the caller was hashing: the
    /// password or the role changed, the account went or was turned off, or the session ended.
    ///
    /// A new password ends every API token of the account. Without this check a token made with
    /// the old password could land just after that, and outlive the change. The rule is the one of
    /// [`AuthStore::start_session`], and the token and its history row are one transaction, as in
    /// [`AuthStore::put_token`].
    pub fn put_api_token(
        &self,
        token: &Token,
        proved: &PersonProved,
        by: &Acting,
        clock: impl Fn() -> UnixSeconds,
    ) -> Result<PasswordWrite, StoreError> {
        let Some(account) = token
            .account
            .as_deref()
            .filter(|account| token.kind == TokenKind::Api && *account == proved.account())
        else {
            return Err(StoreError::refused(
                &"the proof of a person makes an API token of the own account alone",
            ));
        };
        short_enough("token", &token.id)?;
        short_enough("verifier", &token.verifier)?;
        short_enough("account", account)?;

        self.write_proved(
            |transaction| {
                let now = clock();
                let stands = proved.spend(transaction, now)?;
                if stands.is_done() {
                    insert_token(transaction, token)?;
                    record_token(transaction, token, by, now)?;
                }
                Ok(stands)
            },
            |written| written.is_done(),
            |_| false,
        )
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
    /// durability domains, so this could only ever be half the act.
    ///
    /// The kind and the expiry are checked here as well, so a caller cannot spend
    /// an API token as though it were the setup token.
    ///
    /// `id` names the token. **The caller has already checked what was presented against the
    /// token's verifier**: that check needs the hashing algorithm, which is
    /// `tadoru_core::verifier`'s and not this crate's. This store cannot enforce it, and saying so
    /// is better than implying otherwise.
    ///
    /// `client` is the address of the caller, for the history.
    ///
    /// [`NotRedeemed`] says why the token did nothing.
    pub fn redeem_setup_token(
        &self,
        id: &str,
        name: &str,
        verifier: &str,
        client: Option<IpAddr>,
        clock: impl Fn() -> UnixSeconds,
    ) -> Result<Result<SetUp, NotRedeemed>, StoreError> {
        // Nobody is logged in to do this, so each row of it has the token as its actor.
        let by = Acting::setup(id, client);
        allowed_name(name)?;
        short_enough("verifier", verifier)?;

        self.write(
            |transaction| {
                // The time of the write and not of the request: the hash and the wait for the write can
                // take longer than the token has left.
                let now = clock();
                let account = Account {
                    id: new_account_id(),
                    name: name.to_string(),
                    role: Role::Admin,
                    display: None,
                    verifier: Some(verifier.to_string()),
                    created_at: now,
                    updated_at: now,
                    disabled_at: None,
                    mark: AccountMark::generate(),
                };
                // Nobody who can administer may log in yet, checked **inside** the
                // transaction. A token is only written when nobody can, and one
                // that was written before somebody appeared must not still work. Here rather
                // than in the caller because here it cannot race: two requests holding one
                // token are serialised by this transaction, and the second one reads the
                // first one's account. The API used to hold a lock of its own for that, and
                // it does not need one now.
                //
                // The question is whether one can log in, and this asked whether a row
                // existed. A damaged verifier is a row that exists and answers nothing, so
                // the start wrote a token because nobody could log in and this call refused
                // it because somebody was there. Deleting the file of the accounts was the only way out
                // and no message said so. Found by review. One function answers the question
                // for both callers now.
                match administrator_login_on(transaction, now)? {
                    AdministratorLogin::Cannot => {}
                    AdministratorLogin::Can => return Ok(Err(NotRedeemed::Unusable)),
                    AdministratorLogin::NotKnown => return Ok(Err(NotRedeemed::NotKnown)),
                }

                let spent = transaction
                    .execute(
                        "UPDATE tokens SET spent_at = ?2
                 WHERE id = ?1
                   AND kind = 'setup'
                   AND spent_at IS NULL
                   AND (expires_at IS NULL OR expires_at > ?2)",
                        params![id, now.value()],
                    )
                    .map_err(|error| StoreError::failed("spending a setup token", &error))?;
                if spent == 0 {
                    return Ok(Err(NotRedeemed::Unusable));
                }

                // The row this name already holds, where that row can manage accounts. The
                // guard above found none that can log in, so such a row is a locked-out
                // administrator: a damaged verifier, none at all, or an account that is off.
                let managers = account_managers();
                let mut wanted: Vec<&str> = vec![name];
                wanted.extend(&managers);
                let locked_out: Option<(String, String, Option<String>, i64, bool)> = transaction
                    .query_row(
                        &format!(
                            "SELECT id, role, display, created_at, disabled_at IS NOT NULL FROM accounts
                     WHERE name = ?1 AND role IN ({})",
                            placeholders(managers.len(), 2)
                        ),
                        rusqlite::params_from_iter(wanted),
                        |row| {
                            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?))
                        },
                    )
                    .optional()
                    .map_err(|error| StoreError::failed("looking for an administrator", &error))?;

                let (set_up, action, detail) = match locked_out {
                    // Mended rather than replaced, so the identifier and the history stay
                    // with the account. This takes over nothing: whoever holds this token
                    // already has a server no administrator can log into, and the row they
                    // are mending is one of the accounts that cannot. Without this the
                    // operator was told their own name was taken and had to guess why.
                    Some((id, label, display, created_at, was_off)) => {
                        let Some(role) = Role::from_label(&label) else {
                            return Err(StoreError::unreadable(
                                "accounts",
                                id,
                                format!("a role this build does not know: {label}"),
                            ));
                        };
                        transaction
                            .execute(
                                "UPDATE accounts SET verifier = ?2, updated_at = ?3, mark = ?4,
                                     disabled_at = NULL
                                 WHERE id = ?1",
                                params![id, verifier, now.value(), account.mark.bytes()],
                            )
                            .map_err(|error| {
                                StoreError::failed("mending the administrator's password", &error)
                            })?;
                        // And the sessions and the API tokens made under the old password go
                        // with it, which is the rule `set_password` follows for the same reason.
                        // A verifier that stopped working does not end a session or a token
                        // that was already there, and this setting of a password must not
                        // leave one behind.
                        end_every_way_in(transaction, &id, name, &by, now)?;
                        // On again too, or the new password opens nothing. No token works again: they
                        // are gone by now.
                        if was_off {
                            write_change(
                                transaction,
                                now,
                                &by,
                                AccountAction::Enable,
                                (&id, name),
                                None,
                            )?;
                        }
                        // The second factor goes too, or this way back ends at a phone that is lost.
                        factor_off::mended(transaction, (&id, name), &by, now)?;
                        let mended = Account {
                            id,
                            name: name.to_string(),
                            role,
                            display,
                            verifier: Some(verifier.to_string()),
                            created_at: UnixSeconds::new(created_at),
                            updated_at: now,
                            disabled_at: None,
                            mark: account.mark.clone(),
                        };
                        // No detail, which is what every other password change writes. The
                        // role did not change, and naming it here read as if it had.
                        (SetUp::Mended(mended), AccountAction::Password, None)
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
                             (id, name, role, display, verifier, created_at, updated_at, mark)
                         VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?5, ?6)",
                                params![
                                    account.id,
                                    account.name,
                                    account.role.label(),
                                    verifier,
                                    now.value(),
                                    account.mark.bytes(),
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
                        (SetUp::Created(account), AccountAction::Create, detail)
                    }
                };
                let account = set_up.account();

                // The history in the same transaction. The actor is the token rather than a
                // person: nobody was logged in to do this.
                write_change(
                    transaction,
                    now,
                    &by,
                    action,
                    (&account.id, &account.name),
                    detail.as_deref(),
                )?;

                Ok(Ok(set_up))
            },
            // A mend replaces a verifier and ends the sessions of the account.
            |set_up| matches!(set_up, Ok(SetUp::Mended(_))),
        )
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

    /// Whether anybody who can change who exists can log in at `now`.
    ///
    /// The question the setup token flow asks. `redeem_setup_token` asks
    /// it again inside its own transaction, so the two share one implementation:
    /// two copies of this question drifted apart once, and the start then wrote a
    /// token that the redemption refused.
    pub fn administrator_login(&self, now: UnixSeconds) -> Result<AdministratorLogin, StoreError> {
        administrator_login_on(&self.locked(), now)
    }

    /// End every session in this database, and say how many went.
    ///
    /// What a restore does. A session is node-local: a cookie one server
    /// issued to one browser, which the machine restoring an archive never issued. The
    /// accounts stay, because carrying them is what the archive is for. Found by review.
    pub fn forget_every_session(&self) -> Result<usize, StoreError> {
        self.write(
            |transaction| {
                transaction
                    .execute("DELETE FROM sessions", [])
                    .map_err(|error| {
                        StoreError::failed("ending the sessions in a restored database", &error)
                    })
            },
            |_| true,
        )
    }

    /// Revoke the token `id` for `asker`: its own, or any one for an administrator, as the store says in this write. So
    /// a right that went after the check of the request revokes nothing. `clock` is read inside the write.
    ///
    /// Deleting the row rather than marking it, because a revoked token that is
    /// still in the table is a token somebody can un-revoke, and there is nothing
    /// to keep: what it did is in the audit log, which is a different database.
    /// The revocation is in the history of the account, in the transaction that removes the token.
    /// `by` is who asked. The setup token is none of these: see [`AuthStore::forget_setup_token`].
    pub fn forget_token(
        &self,
        asker: &Asker,
        id: &str,
        by: &Acting,
        clock: &dyn Fn() -> UnixSeconds,
    ) -> Result<TokenRevoked, StoreError> {
        self.write(
            |transaction| {
                let now = clock();
                let Some(admin) = sessions::administers(transaction, asker, now)? else {
                    return Ok(TokenRevoked::Unproved);
                };
                let owner: Option<Option<String>> = transaction
                    .query_row(
                        "SELECT account FROM tokens WHERE id = ?1",
                        params![id],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|error| StoreError::failed("reading a token", &error))?;
                let owner = match owner {
                    None => return Ok(TokenRevoked::NotThere),
                    Some(None) => {
                        return Err(StoreError::refused(
                            &"a token with no account has no history to record its end in",
                        ));
                    }
                    Some(Some(owner)) => owner,
                };
                if !(admin || owner == asker.account) {
                    return Ok(TokenRevoked::NotTheirs);
                }
                transaction
                    .execute("DELETE FROM tokens WHERE id = ?1", params![id])
                    .map_err(|error| StoreError::failed("revoking a token", &error))?;
                if let Some(held) = one_account(transaction, &owner)? {
                    write_change(
                        transaction,
                        now,
                        by,
                        AccountAction::RevokeToken,
                        (&held.id, &held.name),
                        Some(id),
                    )?;
                }
                Ok(TokenRevoked::Revoked)
            },
            |ended| *ended == TokenRevoked::Revoked,
        )
    }

    /// Remove a setup token, which acts as no account, so no history records it. `false` means there
    /// was no setup token with this identifier.
    pub fn forget_setup_token(&self, id: &str) -> Result<bool, StoreError> {
        self.write(
            |transaction| {
                transaction
                    .execute(
                        "DELETE FROM tokens WHERE id = ?1 AND kind = ?2",
                        params![id, TokenKind::Setup.label()],
                    )
                    .map(|removed| removed > 0)
                    .map_err(|error| StoreError::failed("removing a setup token", &error))
            },
            |removed| *removed,
        )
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
                read_session,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a session", &error))
    }

    /// Remove every session that has expired, and say how many went.
    ///
    /// A session that is over is not usable, so this is housekeeping rather than
    /// enforcement: the read above is what refuses one, and a table nobody prunes
    /// grows for ever.
    ///
    /// The time is a [`UnixSeconds`], so a bare number is refused:
    ///
    /// ```compile_fail,E0308
    /// fn takes(store: &state::AuthStore) {
    ///     let _ = store.prune_sessions(1_000_i64);
    /// }
    /// ```
    ///
    /// The same call with a time builds:
    ///
    /// ```
    /// fn takes(store: &state::AuthStore) {
    ///     let _ = store.prune_sessions(tadoru_core::UnixSeconds::new(1_000));
    /// }
    /// ```
    pub fn prune_sessions(&self, now: UnixSeconds) -> Result<usize, StoreError> {
        self.write(
            |transaction| {
                transaction
                    .execute(
                        "DELETE FROM sessions WHERE expires_at <= ?1",
                        params![now.value()],
                    )
                    .map_err(|error| StoreError::failed("pruning sessions", &error))
            },
            |pruned| *pruned > 0,
        )
    }

    /// The lock. A panic in the middle of a statement leaves the connection usable: SQLite rolls
    /// the statement back, and the take puts the connection back as it unwinds.
    fn locked(&self) -> Taken<'_> {
        self.connection.take()
    }

    /// [`AuthStore::write`] for a write that a proof allows. Where `wrote` says that an answer of `body` is a
    /// refusal, all that `body` did is taken back, so a refused act uses no proof up: not a code, and nothing else
    /// that the proof changed. An answer that is no refusal commits, also where it found nothing to change.
    fn write_proved<T>(
        &self,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
        wrote: impl FnOnce(&T) -> bool,
        cuts: impl FnOnce(&T) -> bool,
    ) -> Result<T, StoreError> {
        let step = |transaction: &Transaction<'_>, statement: &str| {
            transaction
                .execute_batch(statement)
                .map_err(|error| StoreError::failed("keeping a proof for a refused write", &error))
        };
        self.write(
            |transaction| {
                step(transaction, "SAVEPOINT proved")?;
                let value = body(transaction)?;
                if !wrote(&value) {
                    step(transaction, "ROLLBACK TO proved")?;
                }
                step(transaction, "RELEASE proved")?;
                Ok(value)
            },
            cuts,
        )
    }

    /// Run `body` as one write of the part, in one `BEGIN IMMEDIATE`, commit it, and cut the
    /// write-ahead log where `cuts` says so of its answer: after a delete of a verifier or a
    /// session. An error of `body` or a panic rolls it back.
    ///
    /// A write of the server goes through the write queue of the process: the ask, the mutex of
    /// the part by the deadline of the ask, then the write inside the queue. A write of a command
    /// of a person takes the mutex and waits for the lock of the file through its busy timeout, as
    /// the queue orders no other process. The cut runs with the mutex still held.
    fn write<T>(
        &self,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
        cuts: impl FnOnce(&T) -> bool,
    ) -> Result<T, StoreError> {
        let (value, connection) = match self.busy {
            Busy::Handled => {
                let ask = WriteQueue::of_the_process().ask();
                let mut connection = self.connection.take_by(ask.deadline())?;
                let value = ask.write(&mut connection, body)?;
                (value, connection)
            }
            Busy::Timeout(wait) => {
                let mut connection = self.locked();
                let watched = hooks::watch_busy(&mut connection, wait);
                let written = (|| -> Result<T, StoreError> {
                    let transaction = connection
                        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                        .map_err(|error| busy_or_failed("beginning a write", wait, &error))?;
                    let value = body(&transaction)?;
                    transaction
                        .commit()
                        .map_err(|error| busy_or_failed("committing a write", wait, &error))?;
                    Ok(value)
                })();
                hooks::unwatch_busy(&mut connection, watched, wait);
                let value = written?;
                (value, connection)
            }
        };
        if cuts(&value) {
            self.cut(&connection);
        }
        Ok(value)
    }
}

/// The error of `operation` of a write of a command of a person, which waited up to `wait` for the
/// lock of the state file: where another writer still held it, words that say so and to run the
/// command again, since nothing changed.
fn busy_or_failed(operation: &'static str, wait: Duration, error: &rusqlite::Error) -> StoreError {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            StoreError::Failed {
                operation,
                problem: format!(
                    "another writer held the state file for {} seconds, so nothing was changed. \
                     Run the command again",
                    wait.as_secs()
                ),
            }
        }
        _ => StoreError::failed(operation, error),
    }
}

/// The tables of the part, each of which its open checks. The first [`TABLES_AT_1`] are those of
/// version 1.
pub(crate) const TABLES: [&str; 15] = [
    "accounts",
    "tokens",
    "sessions",
    "account_changes",
    "account_groups",
    "group_members",
    "section_rights",
    "zone_rights",
    "session_acts",
    "second_factors",
    "recovery_codes",
    "sign_in_state",
    "outside_identities",
    "group_map",
    "outside_members",
];

/// How many of [`TABLES`] the part has at version 1, which an archive of an older build holds.
const TABLES_AT_1: usize = 4;

/// How many of [`TABLES`] the part has at the versions 2 and 3.
const TABLES_AT_2: usize = 8;

/// How many of [`TABLES`] the part has from version 4 until the second factors.
const TABLES_AT_4: usize = 9;

/// How many of [`TABLES`] the part has from the second factors until the logins from outside.
const TABLES_AT_9: usize = 11;

/// Refuse a part of the state file at `path` that lacks one of [`TABLES`], read on `connection`.
pub(crate) fn tables_stand(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    match missing_table(connection, "main", newest())
        .map_err(|error| StoreError::unopenable(path, &error))?
    {
        None => Ok(()),
        Some(table) => Err(StoreError::unopenable(
            path,
            &format!(
                "its part {} has no {table} table, so the accounts do not read. A start does not \
                 make the accounts again: restore an archive",
                Part::Auth
            ),
        )),
    }
}

/// The first of the [`TABLES`] of `version` that does not stand in the database `schema` of
/// `connection`, or `None`. `schema` is a plain name that the caller names, never a text of a file.
pub(crate) fn missing_table(
    connection: &Connection,
    schema: &str,
    version: u32,
) -> rusqlite::Result<Option<&'static str>> {
    let tables = match version {
        0 | 1 => TABLES_AT_1,
        2 | 3 => TABLES_AT_2,
        4..second_factor::SINCE => TABLES_AT_4,
        second_factor::SINCE..outside::SINCE => TABLES_AT_9,
        _ => TABLES.len(),
    };
    for table in TABLES.into_iter().take(tables) {
        let found: Option<String> = connection
            .query_row(
                &format!(
                    "SELECT name FROM \"{schema}\".sqlite_master WHERE type = 'table' AND name = ?1"
                ),
                params![table],
                |row| row.get(0),
            )
            .optional()?;
        if found.is_none() {
            return Ok(Some(table));
        }
    }
    Ok(None)
}

/// The change of [`AuthStore::change_account`], inside its write.
fn changed(
    transaction: &Transaction<'_>,
    id: &str,
    asked: &Change,
    vouch: Vouch<'_>,
    by: &Acting,
    now: UnixSeconds,
) -> Result<Changed, StoreError> {
    let account = one_account(transaction, id)?;
    let needed = match &account {
        // One that is not there needs no proof, so the answer says that it is not there.
        None => false,
        Some(account) => {
            let raised = asked.role == Some(Role::Admin) && account.role != Role::Admin;
            let on_again = asked.disabled == Some(false) && account.disabled_at.is_some();
            raised
                || on_again
                    && (asked.role.unwrap_or(account.role) == Role::Admin
                        || groups::one_gives_admin(transaction, id)?)
        }
    };
    if let Err(unproved) = vouch.stands(transaction, needed)? {
        return Ok(Changed::Unproved(unproved));
    }
    let Some(account) = account else {
        return Ok(Changed::Missing);
    };

    // Demoting the last administrator who can log in, or turning that one off, leaves a server nobody can
    // administer, and the way back is a setup token rather than a file to edit. The two are judged
    // together, by what the account can do after the whole change.
    let off = asked.disabled.unwrap_or(account.disabled_at.is_some());
    if account.role.may_manage_accounts()
        && account.can_log_in()
        && (off || !asked.role.unwrap_or(account.role).may_manage_accounts())
        && !others_can_administer(transaction, id)?
    {
        return Ok(Changed::LastAdministrator);
    }

    // The rename first, so a name that another account holds refuses before any field changed:
    // an answer of the write commits, and the refusal must leave the account as it was.
    let renamed = match &asked.name {
        Some(name) if name != &account.name => {
            match transaction.execute(
                "UPDATE accounts SET name = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, name, now.value()],
            ) {
                Ok(_) => {}
                Err(error) if error.to_string().contains("UNIQUE") => {
                    return Ok(Changed::NameTaken);
                }
                Err(error) => return Err(StoreError::failed("renaming an account", &error)),
            }
            Some(name.clone())
        }
        _ => None,
    };

    let mut audit = Vec::new();
    if let Some(role) = asked.role
        && role != account.role
    {
        transaction
            .execute(
                "UPDATE accounts SET role = ?2, updated_at = ?3, mark = ?4 WHERE id = ?1",
                params![
                    id,
                    role.label(),
                    now.value(),
                    AccountMark::generate().bytes()
                ],
            )
            .map_err(|error| StoreError::failed("changing a role", &error))?;
        let was = account.role.label().to_string();
        audit.push((
            AccountAction::Role,
            Some(role.label().to_string()),
            Some(was),
        ));
    }
    if let Some(display) = &asked.display {
        transaction
            .execute(
                "UPDATE accounts SET display = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, display, now.value()],
            )
            .map_err(|error| StoreError::failed("changing a display name", &error))?;
        let was = account.display.clone().unwrap_or_default();
        audit.push((AccountAction::Display, display.clone(), Some(was)));
    }
    if let Some(name) = renamed {
        audit.push((AccountAction::Rename, Some(name), None));
    }
    let mut switched = None;
    if off != account.disabled_at.is_some() {
        if off {
            audit.push((AccountAction::Disable, None, None));
        } else {
            let (tokens, resting) = in_use::tokens_again(transaction, id, now)?;
            let said = in_use::again_said(tokens, resting);
            audit.push((AccountAction::Enable, said, None));
            switched = Some(Switched::On { tokens, resting });
        }
        in_use::switch(transaction, id, off, now)?;
    }

    for (action, detail, was) in &audit {
        write_row_with(
            transaction,
            now,
            by,
            action.label(),
            (&account.id, &account.name),
            (detail.as_deref(), was.as_deref()),
        )?;
    }

    // After the row of the switch, so the history says first why the sessions ended.
    if off && account.disabled_at.is_none() {
        let sessions = session_acts::end_sessions(transaction, id, by, now)?;
        switched = Some(Switched::Off { sessions });
    }

    match one_account(transaction, id)? {
        Some(account) => Ok(Changed::Applied { account, switched }),
        None => Ok(Changed::Missing),
    }
}

/// The removal of [`AuthStore::remove_account`], inside its write.
fn removed(
    transaction: &Transaction<'_>,
    id: &str,
    by: &Acting,
    now: UnixSeconds,
) -> Result<Removed, StoreError> {
    let Some(account) = one_account(transaction, id)? else {
        return Ok(Removed::Missing);
    };
    // An administrator with no password cannot administer anything, so removing
    // one takes nothing away and the guard does not hold them. The guard used to
    // ask only about the role, and the refusal then said the account "has a
    // password" about an account that has none. Found by review.
    if account.role.may_manage_accounts()
        && account.can_log_in()
        && !others_can_administer(transaction, id)?
    {
        return Ok(Removed::LastAdministrator);
    }

    // Before the account goes, because its sessions go with it and leave nothing to record.
    session_acts::end_sessions(transaction, id, by, now)?;
    transaction
        .execute("DELETE FROM accounts WHERE id = ?1", params![id])
        .map_err(|error| StoreError::failed("removing an account", &error))?;
    write_change(
        transaction,
        now,
        by,
        AccountAction::Delete,
        (&account.id, &account.name),
        None,
    )?;
    Ok(Removed::Applied(account))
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
            "SELECT id, name, role, display, verifier, created_at, updated_at, disabled_at, mark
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
    administrator_on(transaction, Some(besides))
}

/// A new identifier of an account.
fn new_account_id() -> String {
    tadoru_core::Secret::generate(ACCOUNT_ID_BYTES)
        .expose()
        .to_string()
}

/// The row of a new account, inside a write.
fn insert_account(transaction: &Transaction<'_>, account: &Account) -> rusqlite::Result<usize> {
    transaction.execute(
        "INSERT INTO accounts
             (id, name, role, display, verifier, created_at, updated_at, mark)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)",
        params![
            account.id,
            account.name,
            account.role.label(),
            account.display,
            account.verifier,
            account.created_at.value(),
            account.mark.bytes(),
        ],
    )
}

/// What each login leaves beside the row of its session: its act, where it came from, and the end of the sessions of
/// the account past their limit. Whether a session ended.
fn logged_in(
    transaction: &Transaction<'_>,
    session: &Session,
    from: &LoginFrom,
) -> Result<bool, StoreError> {
    let name: String = transaction
        .query_row(
            "SELECT name FROM accounts WHERE id = ?1",
            params![session.account],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading an account", &error))?;
    let by = session_acts::own(&session.account, &name, &session.id, from.address());
    session_acts::write_act(
        transaction,
        session.created_at,
        &by,
        SessionAction::Login,
        &session.account,
        &session.id,
    )?;
    sessions::opened(transaction, session, from)
}

/// One audit row, inside the transaction that made the change it describes.
fn write_change(
    transaction: &rusqlite::Transaction<'_>,
    at: UnixSeconds,
    by: &Acting,
    action: AccountAction,
    account: (&str, &str),
    detail: Option<&str>,
) -> Result<(), StoreError> {
    write_row(transaction, at, by, action.label(), account, detail)
}

/// One audit row with the word of its action: what `by` did to `subject`, an account or a group, by
/// its identifier and its name at the time.
fn write_row(
    transaction: &rusqlite::Transaction<'_>,
    at: UnixSeconds,
    by: &Acting,
    action: &str,
    subject: (&str, &str),
    detail: Option<&str>,
) -> Result<(), StoreError> {
    write_row_with(transaction, at, by, action, subject, (detail, None))
}

/// [`write_row`], with what the detail was before.
fn write_row_with(
    transaction: &rusqlite::Transaction<'_>,
    at: UnixSeconds,
    by: &Acting,
    action: &str,
    subject: (&str, &str),
    (detail, was): (Option<&str>, Option<&str>),
) -> Result<(), StoreError> {
    let (id, name) = subject;
    short_enough("actor", by.id())?;
    short_enough("actor_name", by.name())?;
    if let Some(credential) = by.credential() {
        short_enough("credential", credential)?;
    }
    short_enough("name", name)?;
    if let Some(detail) = detail {
        short_enough("detail", detail)?;
    }
    if let Some(was) = was {
        short_enough("was", was)?;
    }
    transaction
        .execute(
            "INSERT INTO account_changes
                 (at, actor, actor_name, action, account, name, detail, how, credential, client,
                  was)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                at.value(),
                by.id(),
                by.name(),
                action,
                id,
                name,
                detail,
                by.how().label(),
                by.credential(),
                by.client().map(|client| client.to_string()),
                was,
            ],
        )
        .map_err(|error| StoreError::failed("recording an account change", &error))?;
    Ok(())
}

/// The row of a new token, inside a write.
fn insert_token(transaction: &Transaction<'_>, token: &Token) -> Result<(), StoreError> {
    short_enough("token", &token.id)?;
    short_enough("verifier", &token.verifier)?;
    if let Some(account) = &token.account {
        short_enough("account", account)?;
    }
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
                token.created_at.value(),
                token.expires_at.map(UnixSeconds::value),
                token.spent_at.map(UnixSeconds::value),
                token.label,
            ],
        )
        .map_err(|error| StoreError::failed("writing a token", &error))?;
    Ok(())
}

/// The history row of a new token that acts as an account, in the transaction that writes it. A
/// token of no account, which is the setup token, has no row.
fn record_token(
    transaction: &rusqlite::Transaction<'_>,
    token: &Token,
    by: &Acting,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let Some(account) = &token.account else {
        return Ok(());
    };
    let Some(held) = one_account(transaction, account)? else {
        return Ok(());
    };
    write_change(
        transaction,
        now,
        by,
        AccountAction::Token,
        (&held.id, &held.name),
        Some(token.label.as_deref().unwrap_or(&token.id)),
    )
}

/// End the sessions and the API tokens of one account, in the transaction of its new password,
/// and say how many tokens ended.
///
/// A password changed after a leak has to end every way in that the old password opened. A
/// session is one, and so is a token, which a session can make and which never expires on its
/// own. Each token that ends gets a row `revoke-token` in the history, with its identifier, so the
/// owner of an automation that stopped can read why. The setup token acts as nobody, so it stays.
fn end_every_way_in(
    transaction: &rusqlite::Transaction<'_>,
    account: &str,
    name: &str,
    by: &Acting,
    now: UnixSeconds,
) -> Result<usize, StoreError> {
    session_acts::end_sessions(transaction, account, by, now)?;
    end_api_tokens(transaction, account, name, by, now)
}

/// End the API tokens of one account, each with its row, and say how many ended.
fn end_api_tokens(
    transaction: &rusqlite::Transaction<'_>,
    account: &str,
    name: &str,
    by: &Acting,
    now: UnixSeconds,
) -> Result<usize, StoreError> {
    let ended: Vec<String> = {
        let mut statement = transaction
            .prepare("DELETE FROM tokens WHERE account = ?1 AND kind = 'api' RETURNING id")
            .map_err(|error| StoreError::failed("ending an account's tokens", &error))?;
        let rows = statement
            .query_map(params![account], |row| row.get(0))
            .map_err(|error| StoreError::failed("ending an account's tokens", &error))?;
        rows.collect::<Result<_, _>>()
            .map_err(|error| StoreError::failed("ending an account's tokens", &error))?
    };
    for id in &ended {
        write_change(
            transaction,
            now,
            by,
            AccountAction::RevokeToken,
            (account, name),
            Some(id),
        )?;
    }
    Ok(ended.len())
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
///
/// A password comes first, because it counts whatever a login provider does.
fn administrator_login_on(
    connection: &Connection,
    now: UnixSeconds,
) -> Result<AdministratorLogin, StoreError> {
    match administrator_on(connection, None)? {
        true => Ok(AdministratorLogin::Can),
        false => outside::live::administrator_from_outside(connection, now),
    }
}

/// Whether an account that is on has the own role of an administrator and a password that one can be checked
/// against. `besides` is left out. A role from a group does not count: somebody else can take the group
/// away, and the server then has nobody.
fn administrator_on(connection: &Connection, besides: Option<&str>) -> Result<bool, StoreError> {
    let managers = account_managers();
    let mut statement = connection
        .prepare(&format!(
            "SELECT verifier FROM accounts
             WHERE id IS NOT ?1 AND verifier IS NOT NULL AND disabled_at IS NULL AND role IN ({})",
            placeholders(managers.len(), 2)
        ))
        .map_err(|error| StoreError::failed("looking for an administrator", &error))?;
    let rows = statement
        .query_map(
            rusqlite::params_from_iter(
                std::iter::once(besides).chain(managers.into_iter().map(Some)),
            ),
            |row| row.get::<_, String>(0),
        )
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
        created_at: UnixSeconds::new(row.get(5)?),
        updated_at: UnixSeconds::new(row.get(6)?),
        disabled_at: row.get::<_, Option<i64>>(7)?.map(UnixSeconds::new),
        mark: AccountMark::from_store(row.get(8)?),
    }))
}

fn read_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
        id: row.get(0)?,
        verifier: row.get(1)?,
        account: row.get(2)?,
        csrf: row.get(3)?,
        created_at: UnixSeconds::new(row.get(4)?),
        expires_at: UnixSeconds::new(row.get(5)?),
    })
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
        created_at: UnixSeconds::new(row.get(4)?),
        expires_at: row.get::<_, Option<i64>>(5)?.map(UnixSeconds::new),
        spent_at: row.get::<_, Option<i64>>(6)?.map(UnixSeconds::new),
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

mod admin_proof;
pub(crate) mod groups;
mod in_use;
mod last_use;
mod rehash;
mod vouch;
pub use in_use::{
    AccountCredential, AccountMark, PasswordChecked, PasswordWrite, PersonProved, ProvedBy, Stood,
    TokenInUse,
};
pub use vouch::{Unproved, Vouch};
pub(crate) mod outside;
pub use outside::links::LinkRemoved;
pub use outside::live::{AdministratorLogin, TokensResting};
pub use outside::login::{AnswersBefore, NewSession, OutsideLoggedIn, OutsideLogin};
pub use outside::map::{GroupMap, MapLine, MapSet, MapVersion, MappedLine};
pub use outside::{MAX_ISSUERS_WITH_LINES, MAX_LINES_OF_ISSUER};
pub(crate) mod second_factor;
pub use second_factor::code::{CodeChecked, CodeVerdict, LoginStands, NoSeed, recovery_verifier};
pub use second_factor::enroll::{
    CodesRenewed, Confirming, FactorBegun, FactorConfirmed, NewFactor, RecoveryCodes, SeedChecked,
    SeedWaiting, WaitingSeed,
};
pub use second_factor::{
    Factor, FactorId, FactorOn, NoRandom, NotOpened, NotSealed, SealKey, SealedSeed, SealingKey,
    SecondFactor,
};
mod factor_off;
pub use factor_off::{FactorRemoved, FactorTaken, FactorsRemoved};
mod sessions;
mod token_ends;
mod tokens_for;
pub use sessions::{
    Asker, ListedSession, LoginFrom, SESSIONS_OF_AN_ACCOUNT, SessionsEnded, TokenRevoked,
};
pub use tokens_for::{ListedToken, TokenMade};
mod session_acts;
pub use session_acts::{SESSION_ACTS_OF_AN_ACCOUNT, SessionAct, SessionAction};

#[cfg(any(test, feature = "test-support"))]
pub(crate) mod older;

/// What the tests of another crate need of the account store. Only the feature `test-support`
/// builds it, and only in a build with debug assertions.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use hooks::testing;
// The stop before a cut, and the cells of a failed cut and of a hook after the read of a
// publication, for the tests of this crate.
#[cfg(test)]
use hooks::{AFTER_PUBLISH_READ, FAIL_NEXT_CUT, STOP_BEFORE_CUT};

/// Fold the write-ahead log of the state file at `path` into the file and empty it, on
/// `connection`, through the helper of maintenance of the write queue: with no wait, so a reader or
/// a writer of another process makes it answer at once. A connection of a command of a person
/// waits on a busy lock, and a checkpoint of the helper never waits, so its wait is off for the cut
/// and back after it. Where that wait does not come back, the next write of the connection fails
/// at once on a lock rather than waits, and says so.
pub(crate) fn checkpoint(connection: &Connection, path: &Path, busy: Busy) -> LogCut {
    if hooks::cut_fails() {
        return LogCut::Pending(String::from("a test failed the cut"));
    }
    if let Busy::Timeout(_) = busy
        && let Err(error) = connection.busy_timeout(Duration::ZERO)
    {
        return LogCut::Pending(error.to_string());
    }
    let folded = WriteQueue::of_the_process().ask().checkpoint(connection);
    if let Busy::Timeout(wait) = busy
        && let Err(error) = connection.busy_timeout(wait)
    {
        tracing::warn!(
            path = %path.display(),
            %error,
            "the part auth could not set back its wait for another writer"
        );
    }
    match folded {
        Err(error) => LogCut::Pending(error.to_string()),
        Ok(Checkpoint::Busy) => {
            LogCut::Pending(String::from("another connection reads or writes the file"))
        }
        Ok(Checkpoint::Cut) => match log_bytes(path) {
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

/// A build without the hooks of the tests has their fallbacks, which give what the store does
/// alone: no stop before a cut, no cut that fails, no hook after the read of a publication, and no
/// watch of a busy write.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use std::time::Duration;

    use rusqlite::Connection;

    #[inline(always)]
    pub(super) fn after_publish_read() {}

    #[inline(always)]
    pub(super) fn stop_before_cut() {}

    #[inline(always)]
    pub(super) fn cut_fails() -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn watch_busy(_: &mut Connection, _: Duration) -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn unwatch_busy(_: &mut Connection, _: bool, _: Duration) {}
}

/// The hooks of the account store, which only a test build and a debug build with the feature
/// `test-support` hold.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks;
#[cfg(test)]
pub(crate) use hooks::put_second_factor;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod zero_tests;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod queue_tests;
