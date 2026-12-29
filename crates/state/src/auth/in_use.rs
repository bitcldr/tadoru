//! Whether an account is in use, the mark that a slow check of it stands on, and the proof of a person.
//!
//! An account can be off. Then nobody logs in to it, its sessions are gone, and its tokens rest: they stay
//! in the table and work again when the account is on again. The reads of this file give a credential only
//! while its account is on, so a caller cannot forget to ask.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use tadoru_core::UnixSeconds;

use super::outside::live::{session_counts, tokens_rest};
use super::{
    Account, AuthStore, CodeChecked, Session, Token, groups, read_session, read_token,
    second_factor,
};
use crate::error::StoreError;

#[cfg(test)]
pub(super) mod tests;

/// Migration 7 of the accounts. A column that a build does not write yet is empty.
///
/// `mark` is never null, so a copy of the part from outside cannot bring an account without one. The
/// default is for the rows of before, and the update gives each of them a mark of its own. A row that still
/// has the default works as any other: a check compares the mark of one account with an older read of the
/// same account, and each change makes a random one.
pub(super) const MIGRATION_7: &str = "
    -- Since when the account is off, or null for one in use.
    ALTER TABLE accounts ADD COLUMN disabled_at INTEGER;
    -- 16 random bytes, new at each change of what proves the account or of what it can do.
    ALTER TABLE accounts ADD COLUMN mark BLOB NOT NULL
        DEFAULT x'00000000000000000000000000000000' CHECK (length(mark) = 16);
    UPDATE accounts SET mark = randomblob(16);
    -- Where the session began, with which program, through which login from outside, and when the person
    -- last confirmed it.
    ALTER TABLE sessions ADD COLUMN client TEXT CHECK (length(CAST(client AS BLOB)) <= 64);
    ALTER TABLE sessions ADD COLUMN agent TEXT CHECK (length(CAST(agent AS BLOB)) <= 800);
    ALTER TABLE sessions ADD COLUMN through BLOB CHECK (length(through) = 16);
    ALTER TABLE sessions ADD COLUMN identity TEXT CHECK (length(CAST(identity AS BLOB)) <= 64);
    ALTER TABLE sessions ADD COLUMN confirmed_at INTEGER;
    -- The account that made the token, where that is another one, and when the token last worked.
    ALTER TABLE tokens ADD COLUMN made_by TEXT CHECK (length(CAST(made_by AS BLOB)) <= 1024);
    ALTER TABLE tokens ADD COLUMN last_used_at INTEGER;
";

/// The mark of an account: a new one at each change of its password or its role, each time that it goes off or
/// on, and when its second factor comes on or is taken away.
///
/// A check that takes long, such as a hash of a password, reads the mark with what it checks, and its write
/// asks for the same mark. A comparison of the values misses a change that somebody took back in between.
/// The mark is no secret, and no answer has it.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountMark([u8; 16]);

impl AccountMark {
    pub(super) fn generate() -> Self {
        Self(rand::random())
    }

    pub(crate) const fn from_store(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub(super) const fn bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl std::fmt::Debug for AccountMark {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AccountMark(..)")
    }
}

/// The credential that a request stands on, by its public identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AccountCredential {
    Token(String),
    Session(String),
}

/// A token of an account that is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInUse {
    pub token: Token,
    /// Whether it rests: its account has no password, and no login of its person at the provider is live. It then
    /// proves nobody, and works again after the next login.
    pub rests: bool,
}

impl AuthStore {
    /// The token `id`, but only while the account that it acts as is on, and whether it rests at `now`. A setup token
    /// acts as nobody, so it is never one of these.
    ///
    /// `right` judges the row of the token: its secret, its kind and its end. It runs before anything of the account is
    /// read. So the holder of a wrong secret gets the answer of an unknown token, whatever the account holds.
    ///
    /// # Errors
    ///
    /// The errors of the store, and of a row that does not read.
    pub fn token_in_use(
        &self,
        id: &str,
        now: UnixSeconds,
        right: impl FnOnce(&Token) -> bool,
    ) -> Result<Option<TokenInUse>, StoreError> {
        let connection = self.locked();
        let snapshot = groups::snapshot(&connection)?;
        let token = snapshot
            .query_row(
                "SELECT id, verifier, kind, account, created_at, expires_at, spent_at, label
                 FROM tokens WHERE id = ?1",
                params![id],
                read_token,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a token", &error))?
            .transpose()?;
        let Some(token) = token.filter(right) else {
            return Ok(None);
        };
        let Some(account) = &token.account else {
            return Ok(None);
        };
        let on: bool = snapshot
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM accounts WHERE id = ?1 AND disabled_at IS NULL)",
                params![account],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading the account of a token", &error))?;
        if !on {
            return Ok(None);
        }
        let rests = tokens_rest(&snapshot, account, now)?;
        Ok(Some(TokenInUse { token, rests }))
    }

    /// The session `id`, but only while its account is on and the login behind it counts. The caller decides about
    /// the end.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn session_in_use(&self, id: &str) -> Result<Option<Session>, StoreError> {
        self.locked()
            .query_row(
                &format!(
                    "SELECT id, verifier, account, csrf, created_at, expires_at
                     FROM sessions WHERE id = ?1 AND {}
                       AND account IN (SELECT id FROM accounts WHERE disabled_at IS NULL)",
                    session_counts("sessions")
                ),
                params![id],
                read_session,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a session", &error))
    }
}

/// Whether `credential` is still a credential of `account`, and the account is on. The login behind a session must
/// count too, and a token must not rest at `now`.
pub(super) fn stands(
    connection: &Connection,
    account: &str,
    credential: &AccountCredential,
    now: UnixSeconds,
) -> Result<bool, StoreError> {
    let (table, id, counts) = match credential {
        AccountCredential::Token(id) => ("tokens", id, String::from("TRUE")),
        AccountCredential::Session(id) => ("sessions", id, session_counts("sessions")),
    };
    let there: bool = connection
        .query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM {table} JOIN accounts ON accounts.id = {table}.account
                 WHERE {table}.id = ?1 AND accounts.id = ?2 AND accounts.disabled_at IS NULL AND {counts})"
            ),
            params![id, account],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading a credential again", &error))?;
    Ok(there && !rests(connection, account, credential, now)?)
}

/// Whether `credential` is a token that rests at `now`. A session never rests: it has a rule of its own.
fn rests(
    connection: &Connection,
    account: &str,
    credential: &AccountCredential,
    now: UnixSeconds,
) -> Result<bool, StoreError> {
    match credential {
        AccountCredential::Token(_) => tokens_rest(connection, account, now),
        AccountCredential::Session(_) => Ok(false),
    }
}

/// What proved the caller of a request: the token, or the session together with the verifier that its cookie met.
///
/// An enrollment gives a session a new verifier and keeps its identifier, so the identifier alone does not say
/// that the cookie of the request still opens the session. Its `Debug` leaves the verifier out.
#[derive(Clone)]
pub struct ProvedBy {
    credential: AccountCredential,
    verifier: Option<String>,
}

impl std::fmt::Debug for ProvedBy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProvedBy")
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

impl ProvedBy {
    /// The API token `id`. A token keeps its secret for as long as it is there.
    pub fn token(id: &str) -> Self {
        Self {
            credential: AccountCredential::Token(id.to_owned()),
            verifier: None,
        }
    }

    /// The session, as the read that the cookie was compared with gave it.
    pub fn session(session: &Session) -> Self {
        Self {
            credential: AccountCredential::Session(session.id.clone()),
            verifier: Some(session.verifier.clone()),
        }
    }

    /// The credential, by its public identifier.
    pub(super) fn credential(&self) -> &AccountCredential {
        &self.credential
    }

    /// Whether it still proves `account` at `now`. `connection` holds the transaction of the read that stands on it.
    pub(super) fn stands(
        &self,
        connection: &Connection,
        account: &str,
        now: UnixSeconds,
    ) -> Result<bool, StoreError> {
        if !stands(connection, account, &self.credential, now)? {
            return Ok(false);
        }
        let (AccountCredential::Session(id), Some(verifier)) = (&self.credential, &self.verifier)
        else {
            return Ok(true);
        };
        connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sessions WHERE id = ?1 AND verifier = ?2)",
                params![id, verifier],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading a session again", &error))
    }

    /// Whether it is a session of a login at a provider. It is for a proof that [`ProvedBy::stands`] took in the same
    /// read, because this does not say whether the login counts.
    pub(super) fn is_outside(&self, connection: &Connection) -> Result<bool, StoreError> {
        let AccountCredential::Session(id) = &self.credential else {
            return Ok(false);
        };
        connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sessions WHERE id = ?1 AND through IS NOT NULL)",
                [id],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading the login of a session", &error))
    }
}

/// What became of a write that the password of an account proves.
///
/// The caller must not take the last three for one. It answers a write that found the factor on as a wrong
/// password, so the answer does not say that the password was right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum PasswordWrite {
    /// All that the check stood on holds, and the write is done.
    Done,
    /// Something that the check stood on changed, and nothing is written.
    Moved,
    /// The second factor of the account is on, so the password alone is no proof, and nothing is written.
    FactorOn,
    /// The code of the second factor was right, and another write used it first. Nothing is written.
    CodeUsed,
}

impl PasswordWrite {
    /// Whether the write is done.
    pub fn is_done(self) -> bool {
        self == Self::Done
    }
}

/// What a slow check of a password stood on: the credential that asked, its account, and the mark that the
/// account had. The write that follows asks for each of them again.
///
/// Only a check of the password makes one, so a write that takes one cannot be reached without it.
// Its `Debug` does not say whether a code is in it, because that tells whether the account has a second factor.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordChecked {
    credential: AccountCredential,
    account: String,
    mark: AccountMark,
    /// The code of the second factor, where the account has one that is on. The write uses it up.
    code: Option<CodeChecked>,
}

impl std::fmt::Debug for PasswordChecked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PasswordChecked")
            .field("credential", &self.credential)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl PasswordChecked {
    /// Compare `password` with the one of `account`, for the caller that `credential` proved. `None` where it
    /// is another password. It takes as long as a login does, so it belongs on a blocking thread.
    ///
    /// # Errors
    ///
    /// Where the account has no verifier that this build can read, which says nothing about the password.
    pub fn by_password(
        credential: AccountCredential,
        account: &Account,
        password: &tadoru_core::Secret,
    ) -> Result<Option<Self>, tadoru_core::VerifierError> {
        let verifier = account.verifier.as_deref().unwrap_or_default();
        Ok(
            tadoru_core::verify_password(password, verifier)?.then(|| Self {
                credential,
                account: account.id.clone(),
                mark: account.mark.clone(),
                code: None,
            }),
        )
    }

    /// The same check with the code of the second factor, which was right too. `None` where the code is the one of
    /// another account.
    #[must_use]
    pub fn with_code(self, code: CodeChecked) -> Option<Self> {
        match code.is_of(&self.account) {
            true => Some(Self {
                code: Some(code),
                ..self
            }),
            false => None,
        }
    }

    /// The account whose password was checked.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Whether all of it still holds at `now`, in the transaction of the write: the credential is there and did
    /// not end, the login behind a session counts, a token does not rest, and its account is on and has the same mark. A second factor that
    /// is on needs the code of this check, and the code is used up here as the last look, so a check that does not
    /// hold leaves it.
    pub(super) fn still(
        &self,
        transaction: &Transaction<'_>,
        now: UnixSeconds,
    ) -> Result<PasswordWrite, StoreError> {
        if self.code.is_none() && second_factor::refuses_password(transaction, &self.account) {
            return Ok(PasswordWrite::FactorOn);
        }
        let (from, id) = match &self.credential {
            AccountCredential::Token(id) => ("tokens AS held", id),
            AccountCredential::Session(id) => ("sessions AS held", id),
        };
        let usable = match &self.credential {
            AccountCredential::Token(_) => String::from("held.spent_at IS NULL"),
            AccountCredential::Session(_) => session_counts("held"),
        };
        let holds: bool = transaction
            .query_row(
                &format!(
                    "SELECT EXISTS (SELECT 1 FROM {from} JOIN accounts ON accounts.id = held.account
                     WHERE held.id = ?1 AND accounts.id = ?2 AND accounts.mark = ?3
                       AND accounts.disabled_at IS NULL
                       AND (held.expires_at IS NULL OR held.expires_at > ?4) AND {usable})"
                ),
                params![id, self.account, self.mark.bytes(), now.value()],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading what a check stood on", &error))?;
        if !holds || rests(transaction, &self.account, &self.credential, now)? {
            return Ok(PasswordWrite::Moved);
        }
        Ok(match &self.code {
            Some(code) if !code.use_up(transaction, now)? => PasswordWrite::CodeUsed,
            _ => PasswordWrite::Done,
        })
    }
}

/// The proof of the person behind a session, for a write that makes something that outlives the session.
///
/// A bearer token never gives one, so a token that somebody stole makes no other token.
#[derive(Debug, PartialEq, Eq)]
pub struct PersonProved(PasswordChecked);

impl PersonProved {
    /// The proof that `checked` is, where a session asked. `None` for a token.
    pub fn of(checked: PasswordChecked) -> Option<Self> {
        matches!(checked.credential, AccountCredential::Session(_)).then_some(Self(checked))
    }

    /// The account of the person.
    pub fn account(&self) -> &str {
        &self.0.account
    }

    /// The session that the proof came with.
    pub(super) fn session(&self) -> Option<&str> {
        match &self.0.credential {
            AccountCredential::Session(id) => Some(id),
            AccountCredential::Token(_) => None,
        }
    }

    /// Whether the proof has a code of the second factor.
    pub fn has_code(&self) -> bool {
        self.0.code.is_some()
    }

    /// Whether the code of the proof is a recovery code.
    pub(super) fn has_recovery_code(&self) -> bool {
        (self.0.code.as_ref()).is_some_and(CodeChecked::is_recovery)
    }

    /// Use the proof in the transaction of the write that it is for. Where the answer is not
    /// [`PasswordWrite::Done`], the write must do nothing. A password is not used up. A code ends here. A write that is
    /// refused after this must roll it back, which [`AuthStore::write_proved`] does.
    pub(super) fn spend(
        &self,
        transaction: &Transaction<'_>,
        now: UnixSeconds,
    ) -> Result<PasswordWrite, StoreError> {
        self.0.still(transaction, now)
    }
}

/// What a new password must still find.
#[derive(Clone, Copy)]
pub enum Stood<'a> {
    /// The account as the caller read it, for the command of the host.
    Mark(&'a AccountMark),
    /// All that the check of the current password stood on, at the time that the write itself reads.
    Checked(&'a PasswordChecked, &'a dyn Fn() -> UnixSeconds),
}

impl Stood<'_> {
    /// Whether it holds for `account`, in the transaction of the write.
    pub(super) fn holds(
        self,
        transaction: &Transaction<'_>,
        account: &Account,
    ) -> Result<PasswordWrite, StoreError> {
        match self {
            Self::Mark(mark) if account.mark == *mark => Ok(PasswordWrite::Done),
            Self::Checked(checked, clock) if checked.account == account.id => {
                checked.still(transaction, clock())
            }
            Self::Mark(_) | Self::Checked(..) => Ok(PasswordWrite::Moved),
        }
    }
}

/// Turn the account `id` off or on, with a new mark. The caller ends the sessions and writes the history.
pub(super) fn switch(
    transaction: &Transaction<'_>,
    id: &str,
    off: bool,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    transaction
        .execute(
            "UPDATE accounts SET disabled_at = ?2, mark = ?3, updated_at = ?4 WHERE id = ?1",
            params![
                id,
                off.then_some(now.value()),
                AccountMark::generate().bytes(),
                now.value()
            ],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("turning an account off or on", &error))
}

/// How many API tokens of the account did not end, and how many of them rest at `now` for a login at the provider:
/// all or none, because the rest is one of the account.
pub(super) fn tokens_again(
    transaction: &Transaction<'_>,
    id: &str,
    now: UnixSeconds,
) -> Result<(usize, usize), StoreError> {
    let tokens: i64 = transaction
        .query_row(
            "SELECT count(*) FROM tokens
             WHERE account = ?1 AND kind = 'api' AND spent_at IS NULL
               AND (expires_at IS NULL OR expires_at > ?2)",
            params![id, now.value()],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("counting an account's tokens", &error))?;
    let tokens = usize::try_from(tokens).unwrap_or_default();
    let resting = match tokens_rest(transaction, id, now)? {
        true => tokens,
        false => 0,
    };
    Ok((tokens, resting))
}

/// What the history says of an account that is on again: how many of its tokens work again, or nothing where it has
/// none. A command on the host cannot judge a login at the provider, so the words for tokens that rest are true for a
/// login that counts too.
pub(super) fn again_said(tokens: usize, resting: usize) -> Option<String> {
    let when = match resting {
        0 => "again",
        _ => "while a login at the provider counts",
    };
    match tokens {
        0 => None,
        1 => Some(format!("1 API token works {when}")),
        more => Some(format!("{more} API tokens work {when}")),
    }
}
