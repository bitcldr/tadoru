//! `auth.sqlite`: what proves somebody is who they say they are.
//!
//! Secrets are never configuration (ADR-012). `users.toml` says who exists and
//! what they can do; this says what proves it. The two are in one phase without
//! one leaking into the other because they are in different files with different
//! modes, and this one is 0600.
//!
//! One writer, which is the auth manager. `synchronous=FULL`, because a lost
//! write here is a credential change that appeared to work and did not.
//!
//! This file is the schema and the reading and writing of it.
//! `10-auth-tokens.md` owns what the values mean: how a password becomes a
//! verifier, how a setup token is minted and spent, and what a session is worth.
//!
//! See `docs/03-config-store-and-api/08-state-stores.md`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::StoreError;
use crate::open::{Durability, Migration, open};

/// The file name inside the state root.
pub const FILE: &str = "auth.sqlite";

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
const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    statements: "
        -- What proves a person is who they say they are. One row per user named
        -- in `users.toml`; the row here holds no roles and no display name,
        -- because those are configuration and this is not.
        CREATE TABLE credentials (
            user        TEXT    PRIMARY KEY,
            -- The verifier, not the password. `10-auth-tokens.md` says which
            -- algorithm writes it, and the string carries its own parameters so
            -- that changing them does not need a migration.
            verifier    TEXT    NOT NULL,
            -- A shared secret for a time-based one-time password, when the user
            -- has one. Its own column rather than a second table, because it
            -- belongs to exactly one user and is read with the verifier.
            totp_seed   TEXT,
            created_at  INTEGER NOT NULL,
            updated_at  INTEGER NOT NULL
        ) STRICT;

        -- Tokens that stand in for a credential: the one-time setup token
        -- (ADR-008) and the API tokens that follow it. The token itself is not
        -- here, only what proves one: a caller presenting a token is checked
        -- against `verifier`, the same way a password is.
        CREATE TABLE tokens (
            id          TEXT    PRIMARY KEY,
            verifier    TEXT    NOT NULL,
            -- What it is for: `setup` for the first-boot token, `api` for the
            -- rest. Read back into a type, so a label this build does not know
            -- is a refusal rather than a default.
            kind        TEXT    NOT NULL,
            -- Who it acts as. Null for the setup token, which acts as nobody
            -- and can only create the first credential.
            user        TEXT,
            created_at  INTEGER NOT NULL,
            -- When it stops working, or null for a token that does not expire.
            -- An API token that never expires is a deliberate choice
            -- (`10-auth-tokens.md`), and a setup token always has one.
            expires_at  INTEGER,
            -- When it was used up. A setup token is spent once; an API token is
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
                (kind = 'setup' AND user IS NULL AND expires_at IS NOT NULL)
                OR (kind = 'api' AND user IS NOT NULL)
                OR kind NOT IN ('setup', 'api')
            ),
            -- A token cannot name a user who does not exist, and it goes when
            -- the user does. Without this a token written after a user was
            -- forgotten would come back to life when that name was reused.
            -- Found by review.
            FOREIGN KEY (user) REFERENCES credentials (user) ON DELETE CASCADE
        ) STRICT;

        CREATE INDEX tokens_by_user ON tokens (user);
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
    /// Who it acts as, or `None` for the setup token, which acts as nobody.
    pub user: Option<String>,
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

/// What proves an identity: verifiers, tokens and second factors.
#[derive(Debug)]
pub struct AuthStore {
    connection: Mutex<Connection>,
    path: PathBuf,
}

impl AuthStore {
    /// Open it under the state root, creating and migrating as needed.
    pub fn open(state_root: &Path) -> Result<Self, StoreError> {
        let path = state_root.join(FILE);
        let connection = open(&path, Durability::Flush, MIGRATIONS)?;
        // Per connection, not per database: SQLite defaults it off, so the
        // reference in `tokens` does nothing without this.
        connection
            .pragma_update(None, "foreign_keys", true)
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        Ok(Self {
            connection: Mutex::new(connection),
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Store or replace what proves this user.
    ///
    /// Replacing is what a password change is, and it is one statement so that a
    /// change cannot leave a user with no verifier for a moment.
    pub fn put_credential(
        &self,
        user: &str,
        verifier: &str,
        totp_seed: Option<&str>,
        now: i64,
    ) -> Result<(), StoreError> {
        short_enough("user", user)?;
        short_enough("verifier", verifier)?;
        if let Some(seed) = totp_seed {
            short_enough("totp_seed", seed)?;
        }

        let connection = self.locked();
        connection
            .execute(
                "INSERT INTO credentials (user, verifier, totp_seed, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT(user) DO UPDATE SET
                     verifier = excluded.verifier,
                     totp_seed = excluded.totp_seed,
                     updated_at = excluded.updated_at",
                params![user, verifier, totp_seed, now],
            )
            .map_err(|error| StoreError::failed("writing a credential", &error))?;
        Ok(())
    }

    /// What proves this user, and their second factor when they have one.
    pub fn credential(&self, user: &str) -> Result<Option<(String, Option<String>)>, StoreError> {
        let connection = self.locked();
        connection
            .query_row(
                "SELECT verifier, totp_seed FROM credentials WHERE user = ?1",
                params![user],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a credential", &error))
    }

    /// Forget a user's credential, which is what removing a user means here.
    ///
    /// Their tokens go with it. A token that acts as a user who no longer has a
    /// credential would be a way in that no password change closes.
    pub fn forget_credential(&self, user: &str) -> Result<bool, StoreError> {
        let connection = self.locked();
        // One statement, because the tokens go with the row: the reference in
        // `tokens` cascades. Deleting them here as well would work and would hide
        // whether the cascade does, which is the thing a test should be able to
        // see. Found by review.
        let removed = connection
            .execute("DELETE FROM credentials WHERE user = ?1", params![user])
            .map_err(|error| StoreError::failed("forgetting a credential", &error))?;
        Ok(removed > 0)
    }

    /// Store a token. The identifier is the caller's, and it is what a presented
    /// token names.
    pub fn put_token(&self, token: &Token) -> Result<(), StoreError> {
        short_enough("token", &token.id)?;
        short_enough("verifier", &token.verifier)?;
        if let Some(user) = &token.user {
            short_enough("user", user)?;
        }

        let connection = self.locked();
        connection
            .execute(
                "INSERT INTO tokens
                     (id, verifier, kind, user, created_at, expires_at, spent_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    token.id,
                    token.verifier,
                    token.kind.label(),
                    token.user,
                    token.created_at,
                    token.expires_at,
                    token.spent_at,
                ],
            )
            .map_err(|error| StoreError::failed("writing a token", &error))?;
        Ok(())
    }

    /// Spend a setup token and write the first credential, or neither.
    ///
    /// One transaction, because the two halves are one act. Spending first and
    /// stopping leaves an installation nobody can log into; writing the
    /// credential first and stopping leaves a token somebody else can present.
    /// Found by review: the two calls were the caller's to order, and there is no
    /// order that is safe.
    ///
    /// The kind and the expiry are checked here as well, so a caller cannot spend
    /// an API token as though it were the setup token (ADR-008).
    ///
    /// `id` names the token. **The caller has already checked what was presented
    /// against the token's verifier**: that check needs the hashing algorithm,
    /// which is `10-auth-tokens.md`'s and not this crate's. This store cannot
    /// enforce it, and saying so is better than implying otherwise.
    ///
    /// `false` means the token was not usable: it does not exist, it is not a
    /// setup token, it is spent, or it has expired.
    pub fn redeem_setup_token(
        &self,
        id: &str,
        user: &str,
        verifier: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        short_enough("user", user)?;
        short_enough("verifier", verifier)?;

        let mut connection = self.locked();
        let transaction = connection
            .transaction()
            .map_err(|error| StoreError::failed("redeeming a setup token", &error))?;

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
            return Ok(false);
        }

        // A plain insert, not an upsert. This writes the **first** credential, so
        // a name that already exists is a mistake rather than a password change:
        // the setup token would otherwise be a way to take over an account that
        // is already there. The failure rolls the whole thing back, so the token
        // stays unspent and can be presented again. Found by review.
        transaction
            .execute(
                "INSERT INTO credentials (user, verifier, totp_seed, created_at, updated_at)
                 VALUES (?1, ?2, NULL, ?3, ?3)",
                params![user, verifier, now],
            )
            .map_err(|error| StoreError::failed("writing the first credential", &error))?;

        transaction
            .commit()
            .map_err(|error| StoreError::failed("redeeming a setup token", &error))?;
        Ok(true)
    }

    pub fn token(&self, id: &str) -> Result<Option<Token>, StoreError> {
        let connection = self.locked();
        connection
            .query_row(
                "SELECT id, verifier, kind, user, created_at, expires_at, spent_at
                 FROM tokens WHERE id = ?1",
                params![id],
                read_token,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a token", &error))?
            .transpose()
    }

    /// Mark a token used up, and say whether this call was the one that did it.
    ///
    /// `false` means it was already spent. The check and the write are one
    /// statement, so two callers presenting one setup token cannot both be told
    /// they spent it (ADR-008).
    pub fn spend_token(&self, id: &str, now: i64) -> Result<bool, StoreError> {
        let connection = self.locked();
        let spent = connection
            .execute(
                "UPDATE tokens SET spent_at = ?2 WHERE id = ?1 AND spent_at IS NULL",
                params![id, now],
            )
            .map_err(|error| StoreError::failed("spending a token", &error))?;
        Ok(spent > 0)
    }

    /// Every token, newest first, for whoever lists them.
    pub fn tokens(&self) -> Result<Vec<Token>, StoreError> {
        let connection = self.locked();
        let mut statement = connection
            .prepare(
                "SELECT id, verifier, kind, user, created_at, expires_at, spent_at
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
fn read_token(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<Token, StoreError>> {
    let id: String = row.get(0)?;
    let label: String = row.get(2)?;
    let Some(kind) = TokenKind::from_label(&label) else {
        // A newer build writing a kind this one does not know must not have its
        // rows read as something else. The same rule as refusing a newer schema,
        // one row at a time.
        return Ok(Err(StoreError::unreadable(
            "tokens",
            id,
            format!("a token kind this build does not know: {label}"),
        )));
    };
    Ok(Ok(Token {
        id,
        verifier: row.get(1)?,
        kind,
        user: row.get(3)?,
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
        "credentials",
        field,
        format!(
            "{} bytes, and the most this store accepts is {MAX_TEXT}",
            text.len()
        ),
    ))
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

    #[test]
    fn a_credential_is_written_and_read_back() {
        let (_dir, store) = store();
        store
            .put_credential("dfisenko", "$argon2id$v=19$fake", None, 100)
            .unwrap();

        let (verifier, seed) = store
            .credential("dfisenko")
            .unwrap()
            .expect("it was written");
        assert_eq!(verifier, "$argon2id$v=19$fake");
        assert_eq!(seed, None);
        assert_eq!(store.credential("nobody").unwrap(), None);
    }

    /// A password change replaces the verifier in one statement, so there is no
    /// moment where the user has none.
    #[test]
    fn a_second_credential_for_one_user_replaces_the_first() {
        let (_dir, store) = store();
        store
            .put_credential("dfisenko", "first", None, 100)
            .unwrap();
        store
            .put_credential("dfisenko", "second", Some("seed"), 200)
            .unwrap();

        let (verifier, seed) = store.credential("dfisenko").unwrap().unwrap();
        assert_eq!(verifier, "second");
        assert_eq!(seed.as_deref(), Some("seed"));
    }

    /// A token that acts as a user goes when the user does. Otherwise it is a way
    /// in that no password change closes.
    #[test]
    fn forgetting_a_user_forgets_their_tokens() {
        let (_dir, store) = store();
        store
            .put_credential("dfisenko", "verifier", None, 100)
            .unwrap();
        store
            .put_token(&Token {
                id: "token-1".into(),
                verifier: "hashed".into(),
                kind: TokenKind::Api,
                user: Some("dfisenko".into()),
                created_at: 100,
                expires_at: None,
                spent_at: None,
            })
            .unwrap();

        assert!(store.forget_credential("dfisenko").unwrap());
        assert_eq!(store.credential("dfisenko").unwrap(), None);
        assert_eq!(store.token("token-1").unwrap(), None);
        assert!(
            !store.forget_credential("dfisenko").unwrap(),
            "forgetting what is not there is not a change"
        );
    }

    /// A setup token is spent once, and the store decides which caller did it
    /// (ADR-008).
    #[test]
    fn a_token_is_spent_exactly_once() {
        let (_dir, store) = store();
        store
            .put_token(&Token {
                id: "setup".into(),
                verifier: "hashed".into(),
                kind: TokenKind::Setup,
                user: None,
                created_at: 100,
                expires_at: Some(1_000),
                spent_at: None,
            })
            .unwrap();

        assert!(store.spend_token("setup", 200).unwrap());
        assert!(
            !store.spend_token("setup", 300).unwrap(),
            "it was spent twice"
        );

        let token = store.token("setup").unwrap().unwrap();
        assert_eq!(token.spent_at, Some(200));
        assert!(!token.usable_at(300), "a spent token is not usable");
    }

    /// Expired and spent are both unusable, and the store answers both rather
    /// than leaving each caller to remember one.
    #[test]
    fn a_token_is_usable_until_it_expires() {
        let token = Token {
            id: "api".into(),
            verifier: "hashed".into(),
            kind: TokenKind::Api,
            user: Some("dfisenko".into()),
            created_at: 100,
            expires_at: Some(500),
            spent_at: None,
        };
        assert!(token.usable_at(499));
        assert!(!token.usable_at(500), "the moment it expires it is done");

        let forever = Token {
            expires_at: None,
            ..token
        };
        assert!(forever.usable_at(i64::MAX), "no expiry means no expiry");
    }

    /// A kind this build does not know is a refusal, not a default. An older
    /// binary reading a newer row must not take it for something else.
    ///
    /// The row goes in because the schema constrains the kinds this build knows
    /// and leaves the rest alone, which is what lets a newer build write one.
    #[test]
    fn a_token_kind_this_build_does_not_know_is_refused() {
        let (_dir, store) = store();
        {
            let connection = store.locked();
            connection
                .execute(
                    "INSERT INTO tokens (id, verifier, kind, created_at)
                     VALUES ('odd', 'hashed', 'from-the-future', 100)",
                    [],
                )
                .unwrap();
        }

        let error = store.token("odd").expect_err("the kind is unknown");
        assert!(error.to_string().contains("from-the-future"), "{error}");
    }

    #[test]
    fn tokens_are_listed_newest_first() {
        let (_dir, store) = store();
        store
            .put_credential("dfisenko", "verifier", None, 100)
            .unwrap();
        for (id, at) in [("old", 100), ("new", 300), ("middle", 200)] {
            store
                .put_token(&Token {
                    id: id.into(),
                    verifier: "hashed".into(),
                    kind: TokenKind::Api,
                    user: Some("dfisenko".into()),
                    created_at: at,
                    expires_at: None,
                    spent_at: None,
                })
                .unwrap();
        }

        let listed: Vec<String> = store.tokens().unwrap().into_iter().map(|t| t.id).collect();
        assert_eq!(listed, ["new", "middle", "old"]);
    }

    /// A setup token that never expires, and an API token that acts as nobody,
    /// are both refused by the schema rather than by whoever writes one
    /// (ADR-008). Found by review.
    #[test]
    fn each_kind_of_token_has_to_make_sense() {
        let (_dir, store) = store();
        store
            .put_credential("dfisenko", "verifier", None, 100)
            .unwrap();

        let token = |kind: TokenKind, user: Option<&str>, expires_at: Option<i64>| Token {
            id: format!("{}-{user:?}-{expires_at:?}", kind.label()),
            verifier: "hashed".into(),
            kind,
            user: user.map(ToString::to_string),
            created_at: 100,
            expires_at,
            spent_at: None,
        };

        store
            .put_token(&token(TokenKind::Setup, None, Some(1_000)))
            .expect("a setup token that expires and acts as nobody");
        store
            .put_token(&token(TokenKind::Setup, None, None))
            .expect_err("a setup token that never expires");
        store
            .put_token(&token(TokenKind::Setup, Some("dfisenko"), Some(1_000)))
            .expect_err("a setup token that acts as somebody");
        store
            .put_token(&token(TokenKind::Api, None, None))
            .expect_err("an API token that acts as nobody");
    }

    /// The reference carries the deletion, so forgetting a user takes their
    /// tokens with it without anything else remembering to.
    #[test]
    fn deleting_a_credential_cascades_to_its_tokens() {
        let (_dir, store) = store();
        store
            .put_credential("dfisenko", "verifier", None, 100)
            .unwrap();
        store
            .put_token(&Token {
                id: "api".into(),
                verifier: "hashed".into(),
                kind: TokenKind::Api,
                user: Some("dfisenko".into()),
                created_at: 100,
                expires_at: None,
                spent_at: None,
            })
            .unwrap();

        // Straight at the parent row, so what removes the token is the cascade.
        {
            let connection = store.locked();
            connection
                .execute("DELETE FROM credentials WHERE user = 'dfisenko'", [])
                .unwrap();
        }
        assert_eq!(store.token("api").unwrap(), None);
    }

    /// A password change keeps the user's tokens. The cascade is about the user
    /// going, not about the verifier changing.
    #[test]
    fn changing_a_credential_keeps_the_tokens() {
        let (_dir, store) = store();
        store
            .put_credential("dfisenko", "first", None, 100)
            .unwrap();
        store
            .put_token(&Token {
                id: "api".into(),
                verifier: "hashed".into(),
                kind: TokenKind::Api,
                user: Some("dfisenko".into()),
                created_at: 100,
                expires_at: None,
                spent_at: None,
            })
            .unwrap();

        store
            .put_credential("dfisenko", "second", None, 200)
            .unwrap();
        assert!(store.token("api").unwrap().is_some(), "the upsert cascaded");
    }

    /// Redeeming writes the **first** credential. A name that is already there is
    /// a takeover rather than a setup, so it is refused and the token stays
    /// unspent. Found by review.
    #[test]
    fn redeeming_does_not_replace_a_credential_that_exists() {
        let (_dir, store) = store();
        store
            .put_credential("dfisenko", "the real one", None, 100)
            .unwrap();
        store
            .put_token(&Token {
                id: "setup".into(),
                verifier: "hashed".into(),
                kind: TokenKind::Setup,
                user: None,
                created_at: 100,
                expires_at: Some(1_000),
                spent_at: None,
            })
            .unwrap();

        store
            .redeem_setup_token("setup", "dfisenko", "taken over", 200)
            .expect_err("that user already exists");

        let (verifier, _) = store.credential("dfisenko").unwrap().unwrap();
        assert_eq!(verifier, "the real one", "it was replaced");
        let token = store.token("setup").unwrap().unwrap();
        assert_eq!(token.spent_at, None, "the token was spent for nothing");
    }

    /// A token cannot name a user who does not exist. Without that, a token
    /// written after a user was forgotten comes back to life when the name is
    /// reused. Found by review.
    #[test]
    fn a_token_cannot_name_a_user_who_is_not_there() {
        let (_dir, store) = store();
        let refused = store
            .put_token(&Token {
                id: "orphan".into(),
                verifier: "hashed".into(),
                kind: TokenKind::Api,
                user: Some("nobody".into()),
                created_at: 100,
                expires_at: None,
                spent_at: None,
            })
            .expect_err("there is no such user");
        assert!(refused.to_string().contains("FOREIGN KEY"), "{refused}");
    }

    /// Text that identifies somebody is refused rather than cut. Two long names
    /// with one prefix would otherwise share a row, and a verifier that was cut
    /// is a credential nobody can present. Found by review.
    #[test]
    fn text_that_is_too_long_is_refused_rather_than_cut() {
        let (_dir, store) = store();
        let long = "n".repeat(MAX_TEXT + 1);

        let refused = store
            .put_credential(&long, "verifier", None, 100)
            .expect_err("the name is too long");
        assert!(refused.to_string().contains("accepts"), "{refused}");
        assert_eq!(store.credential(&long).unwrap(), None, "it stored a prefix");

        store
            .put_credential("dfisenko", &long, None, 100)
            .expect_err("the verifier is too long");
    }

    /// Spending the token and writing the first credential are one act.
    ///
    /// Spending first and stopping leaves an installation nobody can log into.
    /// Writing the credential first and stopping leaves a token somebody else can
    /// present. Found by review.
    #[test]
    fn a_setup_token_is_redeemed_once_and_writes_the_first_credential() {
        let (_dir, store) = store();
        store
            .put_token(&Token {
                id: "setup".into(),
                verifier: "hashed".into(),
                kind: TokenKind::Setup,
                user: None,
                created_at: 100,
                expires_at: Some(1_000),
                spent_at: None,
            })
            .unwrap();

        assert!(
            store
                .redeem_setup_token("setup", "dfisenko", "verifier", 200)
                .unwrap()
        );
        assert!(store.credential("dfisenko").unwrap().is_some());

        assert!(
            !store
                .redeem_setup_token("setup", "somebody", "other", 300)
                .unwrap(),
            "it was redeemed twice"
        );
        assert_eq!(
            store.credential("somebody").unwrap(),
            None,
            "the second redemption wrote a credential anyway"
        );
    }

    /// An expired setup token, and an API token presented as one, are both
    /// refused. A caller cannot spend the wrong kind (ADR-008).
    #[test]
    fn only_an_unexpired_setup_token_is_redeemable() {
        let (_dir, store) = store();
        store
            .put_token(&Token {
                id: "stale".into(),
                verifier: "hashed".into(),
                kind: TokenKind::Setup,
                user: None,
                created_at: 100,
                expires_at: Some(200),
                spent_at: None,
            })
            .unwrap();
        store
            .put_credential("dfisenko", "verifier", None, 100)
            .unwrap();
        store
            .put_token(&Token {
                id: "api".into(),
                verifier: "hashed".into(),
                kind: TokenKind::Api,
                user: Some("dfisenko".into()),
                created_at: 100,
                expires_at: None,
                spent_at: None,
            })
            .unwrap();

        assert!(
            !store
                .redeem_setup_token("stale", "somebody", "verifier", 300)
                .unwrap(),
            "an expired token was redeemed"
        );
        assert!(
            !store
                .redeem_setup_token("api", "somebody", "verifier", 300)
                .unwrap(),
            "an API token was redeemed as a setup token"
        );
        assert_eq!(store.credential("somebody").unwrap(), None);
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
}
