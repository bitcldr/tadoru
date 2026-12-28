//! The steps that turn a second factor on, and the codes for a lost phone.
//!
//! A new seed waits for its first code, and a login does not ask for it until then. The write that turns the
//! factor on names the seed whose code was right. If another seed took its place in between, nothing changes.
//!
//! That write also gives the session of the person a new verifier and a new forgery token. So a copy of the
//! cookie that somebody took before it opens nothing. The other sessions of the account end.

use rand::TryRngCore as _;
use rand::rngs::OsRng;
use rusqlite::{OptionalExtension as _, Transaction, params};
use tadoru_core::totp::{RecoveryCode, TotpCode, TotpSeed, TotpStep};
use tadoru_core::{Acting, Secret, UnixSeconds};
use zeroize::Zeroizing;

use super::code::{NoSeed, recovery_verifier};
use super::{
    FactorId, MAX_RECOVERY_CODES, NoRandom, NotSealed, SealKey, SealedSeed, SealingKey,
    SecondFactor, is_on,
};
use crate::auth::outside::live::session_counts;
use crate::auth::{
    AccountAction, AccountMark, AuthStore, PasswordWrite, PersonProved, Session, one_account,
    session_acts, short_enough, write_change,
};
use crate::error::StoreError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// How long a seed waits for its first code, in seconds.
const WAITS: i64 = 600;

impl FactorId {
    fn generate() -> Result<Self, NoRandom> {
        let mut octets = [0; 16];
        OsRng.try_fill_bytes(&mut octets).map_err(|_| NoRandom)?;
        Ok(Self(octets))
    }

    /// The identifier as 32 hexadecimal characters in lower case, for the person who confirms this seed. It is no
    /// secret.
    pub fn text(&self) -> String {
        self.0.iter().map(|octet| format!("{octet:02x}")).collect()
    }

    /// The identifier that [`FactorId::text`] wrote, or `None` for any other text.
    pub fn parse(text: &str) -> Option<Self> {
        let digit = |octet: u8| match octet {
            b'0'..=b'9' => Some(octet - b'0'),
            b'a'..=b'f' => Some(octet - b'a' + 10),
            _ => None,
        };
        let pairs: &[[u8; 2]; 16] = text.as_bytes().as_chunks::<2>().0.try_into().ok()?;
        let mut octets = [0; 16];
        for (place, [high, low]) in octets.iter_mut().zip(pairs) {
            *place = digit(*high)? << 4 | digit(*low)?;
        }
        (text.len() == 32).then_some(Self(octets))
    }
}

/// A sealed seed for one account that no row holds yet. Only [`SealingKey::new_factor`] makes one.
///
/// It has no copy, and the write takes it. So a seed that another one replaced cannot come back.
#[derive(Debug)]
pub struct NewFactor {
    account: String,
    id: FactorId,
    sealed: SealedSeed,
}

impl NewFactor {
    /// Which seed it is.
    pub fn id(&self) -> &FactorId {
        &self.id
    }
}

impl SealingKey {
    /// A new random seed for `account`, and the same seed under its seal.
    ///
    /// # Errors
    ///
    /// Where the system gives no random octets.
    pub fn new_factor(&self, account: &str) -> Result<(TotpSeed, NewFactor), NotSealed> {
        let mut octets = Zeroizing::new([0; TotpSeed::LEN]);
        OsRng
            .try_fill_bytes(&mut octets[..])
            .map_err(|_| NotSealed::NoRandom)?;
        let seed = TotpSeed::new(*octets);
        let id = FactorId::generate().map_err(|NoRandom| NotSealed::NoRandom)?;
        let sealed = self.seal(&seed, account, &id)?;
        let factor = NewFactor {
            account: account.to_owned(),
            id,
            sealed,
        };
        Ok((seed, factor))
    }
}

/// The ten new recovery codes of an account. The person sees them once, and the store keeps the hash of each.
///
/// They have no copy, and the write takes them, so a used code cannot come back. The caller makes the text of its
/// answer with [`RecoveryCodes::texts`] before that write.
#[derive(Debug)]
pub struct RecoveryCodes([RecoveryCode; MAX_RECOVERY_CODES]);

impl RecoveryCodes {
    /// Ten new random codes.
    ///
    /// # Errors
    ///
    /// Where the system gives no random octets.
    pub fn generate() -> Result<Self, NoRandom> {
        let mut octets = Zeroizing::new([[0; RecoveryCode::LEN]; MAX_RECOVERY_CODES]);
        OsRng
            .try_fill_bytes(octets.as_flattened_mut())
            .map_err(|_| NoRandom)?;
        Ok(Self(std::array::from_fn(|at| {
            RecoveryCode::new(octets[at])
        })))
    }

    /// The codes as a person writes them down.
    pub fn texts(&self) -> impl ExactSizeIterator<Item = Secret> {
        self.0.iter().map(RecoveryCode::text)
    }

    /// Put these codes in place of all that `account` has, used or not.
    fn replace(&self, transaction: &Transaction<'_>, account: &str) -> Result<(), StoreError> {
        let failed = |error| StoreError::failed("writing the recovery codes", &error);
        transaction
            .execute(
                "DELETE FROM recovery_codes WHERE account = ?1",
                params![account],
            )
            .map_err(failed)?;
        for code in &self.0 {
            transaction
                .execute(
                    "INSERT INTO recovery_codes (account, verifier) VALUES (?1, ?2)",
                    params![account, recovery_verifier(code)],
                )
                .map_err(failed)?;
        }
        Ok(())
    }
}

/// What became of a new seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum FactorBegun {
    /// It waits for its first code, which has to come at this time or before it.
    Waits { until: UnixSeconds },
    /// Nothing changed. [`PasswordWrite::FactorOn`] says that the account has a factor that is on.
    Refused(PasswordWrite),
}

/// The seed of an account that waits for its first code, as a confirmation finds it.
#[derive(Debug)]
#[must_use]
pub enum SeedWaiting {
    Waits(WaitingSeed),
    /// The factor of the account is on already.
    FactorOn,
    /// No seed waits, it waited too long, or it is not the one that the person confirms.
    Replaced,
}

/// A seed that waits, for the check of its first code.
#[derive(Debug)]
pub struct WaitingSeed {
    account: String,
    factor: SecondFactor,
}

/// The first code of a seed was right. Only [`WaitingSeed::check`] makes one, and [`AuthStore::confirm_factor`]
/// uses it. Its `Debug` says nothing of it.
pub struct SeedChecked {
    account: String,
    factor: FactorId,
    step: TotpStep,
}

impl std::fmt::Debug for SeedChecked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SeedChecked(..)")
    }
}

impl WaitingSeed {
    /// Compare `code` with the three codes that are good at `now`. `None` where it is none of them.
    ///
    /// # Errors
    ///
    /// Where the seed does not open under `key`, so no code can be judged.
    pub fn check(
        &self,
        code: &TotpCode,
        key: Option<&SealKey>,
        now: UnixSeconds,
    ) -> Result<Option<SeedChecked>, NoSeed> {
        let key = key.ok_or(NoSeed::NoKey)?;
        let seed = key.open(&self.factor.sealed, &self.account, &self.factor.id)?;
        Ok(seed.step_of(code, now).map(|step| SeedChecked {
            account: self.account.clone(),
            factor: self.factor.id,
            step,
        }))
    }
}

/// The oldest time of a seed that still waits at `now`.
fn oldest(now: UnixSeconds) -> i64 {
    now.value().saturating_sub(WAITS)
}

/// The session that confirms a seed, and what it gets in the same write.
pub struct Confirming<'a> {
    /// The session as the request proved it.
    pub session: &'a Session,
    /// The mark that the account had then.
    pub mark: &'a AccountMark,
    /// The hash of the new secret of the session. The old secret opens nothing after the write, so the hash of the
    /// old one is refused here.
    pub verifier: &'a str,
    /// The new forgery token of the session, which is not the old one.
    pub csrf: &'a str,
    pub codes: RecoveryCodes,
}

/// What a confirmation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum FactorConfirmed {
    /// The factor is on, the account has the ten codes, and so many other sessions ended.
    On { sessions: usize },
    /// The session or its account changed since the request began. Nothing changed.
    Moved,
    /// The factor of the account is on already. Nothing changed.
    FactorOn,
    /// The seed that was checked does not wait any more, or it waited too long. Nothing changed.
    Replaced,
}

/// What became of ten new recovery codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum CodesRenewed {
    /// They are the only codes of the account.
    Done,
    /// The account has no factor that is on, so it needs no codes. The old ones stay.
    FactorOff,
    /// The proof does not hold any more. The old codes stay.
    Refused(PasswordWrite),
}

impl AuthStore {
    /// Let the seed `new` wait for its first code, in place of one that waits already. The person behind `proved`
    /// is the one whose account gets it. No login asks for it, so no session ends and the history has no row.
    ///
    /// # Errors
    ///
    /// The errors of the store. Nothing changed then.
    pub fn begin_factor(
        &self,
        new: NewFactor,
        proved: &PersonProved,
        clock: impl Fn() -> UnixSeconds,
    ) -> Result<FactorBegun, StoreError> {
        if new.account != proved.account() {
            return Err(StoreError::refused(
                &"a person begins a second factor for the own account alone",
            ));
        }
        self.write_proved(
            |transaction| {
                let now = clock();
                let spent = proved.spend(transaction, now)?;
                if !spent.is_done() {
                    return Ok(FactorBegun::Refused(spent));
                }
                // A factor that is on stays, whatever the caller read before.
                let rows = transaction
                    .execute(
                        "INSERT INTO second_factors (account, id, sealed, created_at)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT (account) DO UPDATE
                         SET id = excluded.id, sealed = excluded.sealed, created_at = excluded.created_at
                         WHERE second_factors.confirmed_at IS NULL",
                        params![new.account, new.id.0, new.sealed.0, now.value()],
                    )
                    .map_err(|error| StoreError::failed("writing a new second factor", &error))?;
                Ok(match rows {
                    0 => FactorBegun::Refused(PasswordWrite::FactorOn),
                    _ => FactorBegun::Waits {
                        until: UnixSeconds::new(now.value().saturating_add(WAITS)),
                    },
                })
            },
            |begun| matches!(begun, FactorBegun::Waits { .. }),
            |_| false,
        )
    }

    /// The seed `id` of `account`, if it waits for its first code at `now`. A caller asks this before it takes a
    /// place in the count of the wrong codes.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn waiting_seed(
        &self,
        account: &str,
        id: &FactorId,
        now: UnixSeconds,
    ) -> Result<SeedWaiting, StoreError> {
        Ok(match self.second_factor(account)? {
            Some(factor) if factor.confirmed_at.is_some() => SeedWaiting::FactorOn,
            Some(factor)
                if factor.id == *id
                    && (oldest(now)..=now.value()).contains(&factor.created_at.value()) =>
            {
                SeedWaiting::Waits(WaitingSeed {
                    account: account.to_owned(),
                    factor,
                })
            }
            _ => SeedWaiting::Replaced,
        })
    }

    /// Turn the factor of `checked` on, with ten recovery codes, a new mark and a new secret for the session that
    /// asks. The code is used up. The other sessions of the account end, and its API tokens stay.
    ///
    /// `clock` is read inside the write, so a wait for the write counts for the age of the seed and for the end of
    /// the session.
    ///
    /// # Errors
    ///
    /// The errors of the store, and a verifier or a forgery token that the session has already. Nothing changed then.
    pub fn confirm_factor(
        &self,
        checked: &SeedChecked,
        confirming: Confirming<'_>,
        by: &Acting,
        clock: impl Fn() -> UnixSeconds,
    ) -> Result<FactorConfirmed, StoreError> {
        let Confirming {
            session,
            mark,
            verifier,
            csrf,
            codes,
        } = confirming;
        if session.account != checked.account {
            return Err(StoreError::refused(
                &"a session confirms the second factor of its own account alone",
            ));
        }
        short_enough("verifier", verifier)?;
        short_enough("csrf", csrf)?;
        let failed = |error| StoreError::failed("turning a second factor on", &error);
        self.write_proved(
            |transaction| {
                let now = clock();
                let kept: Option<bool> = transaction
                    .query_row(
                        "SELECT verifier = ?2 OR csrf = ?3 FROM sessions WHERE id = ?1",
                        params![session.id, verifier, csrf],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(failed)?;
                // The old verifier is the one that the request proved, so of two confirmations one goes on.
                let stands = transaction
                    .execute(
                        &format!(
                            "UPDATE sessions SET verifier = ?1, csrf = ?2
                             WHERE id = ?3 AND account = ?4 AND verifier = ?5 AND expires_at > ?6 AND {}
                               AND EXISTS (SELECT 1 FROM accounts
                                           WHERE id = ?4 AND mark = ?7 AND disabled_at IS NULL)",
                            session_counts("sessions")
                        ),
                        params![
                            verifier,
                            csrf,
                            session.id,
                            session.account,
                            session.verifier,
                            now.value(),
                            mark.bytes(),
                        ],
                    )
                    .map_err(failed)?;
                if stands == 0 {
                    return Ok(FactorConfirmed::Moved);
                }
                if kept == Some(true) {
                    return Err(StoreError::refused(
                        &"a confirmation gives the session a new verifier and a new forgery token",
                    ));
                }
                let confirmed = transaction
                    .execute(
                        "UPDATE second_factors SET confirmed_at = ?1, last_step = ?2
                         WHERE account = ?3 AND id = ?4 AND confirmed_at IS NULL
                           AND created_at BETWEEN ?5 AND ?1",
                        params![
                            now.value(),
                            checked.step.value(),
                            checked.account,
                            checked.factor.0,
                            oldest(now),
                        ],
                    )
                    .map_err(failed)?;
                if confirmed == 0 {
                    return Ok(match is_on(transaction, &checked.account)? {
                        true => FactorConfirmed::FactorOn,
                        false => FactorConfirmed::Replaced,
                    });
                }
                codes.replace(transaction, &checked.account)?;
                transaction
                    .execute(
                        "UPDATE accounts SET mark = ?2, updated_at = ?3 WHERE id = ?1",
                        params![
                            checked.account,
                            AccountMark::generate().bytes(),
                            now.value()
                        ],
                    )
                    .map_err(failed)?;
                write_row(
                    transaction,
                    &checked.account,
                    AccountAction::FactorOn,
                    by,
                    now,
                )?;
                // After the row of the factor, so the history says first why the sessions ended.
                let sessions = session_acts::end_other_sessions(
                    transaction,
                    &checked.account,
                    Some(&session.id),
                    by,
                    now,
                )?;
                Ok(FactorConfirmed::On { sessions })
            },
            |confirmed| matches!(confirmed, FactorConfirmed::On { .. }),
            |confirmed| matches!(confirmed, FactorConfirmed::On { .. }),
        )
    }

    /// Put `codes` in place of all recovery codes of the person behind `proved`. No session ends.
    ///
    /// The proof has a code of the phone. A recovery code is no proof here: if the answer with the new codes gets
    /// lost, the person then has no code that works.
    ///
    /// # Errors
    ///
    /// The errors of the store, and a proof with a recovery code. Nothing changed then.
    pub fn renew_recovery_codes(
        &self,
        codes: RecoveryCodes,
        proved: &PersonProved,
        by: &Acting,
        clock: impl Fn() -> UnixSeconds,
    ) -> Result<CodesRenewed, StoreError> {
        if proved.has_recovery_code() {
            return Err(StoreError::refused(
                &"new recovery codes need a code of the phone",
            ));
        }
        self.write_proved(
            |transaction| {
                let now = clock();
                let spent = proved.spend(transaction, now)?;
                if !spent.is_done() {
                    return Ok(CodesRenewed::Refused(spent));
                }
                if !is_on(transaction, proved.account())? {
                    return Ok(CodesRenewed::FactorOff);
                }
                codes.replace(transaction, proved.account())?;
                write_row(
                    transaction,
                    proved.account(),
                    AccountAction::RecoveryCodes,
                    by,
                    now,
                )?;
                Ok(CodesRenewed::Done)
            },
            |renewed| *renewed == CodesRenewed::Done,
            |renewed| *renewed == CodesRenewed::Done,
        )
    }
}

/// The row of the history for `action` on `account`, with the name that it has in this write.
fn write_row(
    transaction: &Transaction<'_>,
    account: &str,
    action: AccountAction,
    by: &Acting,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let Some(account) = one_account(transaction, account)? else {
        return Err(StoreError::refused(
            &"the account of a second factor is not there",
        ));
    };
    let subject = (account.id.as_str(), account.name.as_str());
    write_change(transaction, now, by, action, subject, None)
}
