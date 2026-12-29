//! The last write of a login at a provider: who the person is here, which groups the provider gives now, and the session.
//!
//! All of it is one transaction, and it asks again for what the login began with. So a login that began under other
//! settings leaves nothing, and a refusal of the provider ends at once what an earlier login gave.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::{OptionalExtension as _, Transaction, params};
use tadoru_core::account::{NAME_LIMIT, check_display, check_name};
use tadoru_core::login_provider::SignUp;
use tadoru_core::{Acting, Role, UnixSeconds};

use super::super::groups::{MAX_GROUPS_OF_ACCOUNT, groups_held, rights_in};
use super::super::session_acts::{end_sessions_through, own};
use super::super::{
    Account, AccountAction, AccountMark, AuthStore, LoginFrom, MAX_TEXT, Session, insert_account,
    logged_in, new_account_id, one_account, short_enough, write_change, write_row_with,
};
use super::{MAX_LINKS_OF_ACCOUNT, SOURCE, live};
use crate::error::StoreError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The name of a new account whose person has no name at the provider that this server can carry.
const NO_NAME: &str = "user";

/// Which answers of the provider this store had when a login asked for another one.
///
/// Two logins of one person at once have no known order. So a login takes this before it asks the token endpoint, and
/// its last write refuses where a newer answer about the person was written since.
#[derive(Debug, Clone, Copy)]
pub struct AnswersBefore(i64);

/// The number of the newest answer of a provider that this store wrote.
#[derive(Debug, Default)]
pub(in crate::auth) struct Answers(AtomicI64);

impl Answers {
    /// The number that the store holds as it opens.
    pub(in crate::auth) fn of(connection: &rusqlite::Connection) -> rusqlite::Result<Self> {
        highest(connection).map(|highest| Self(AtomicI64::new(highest)))
    }

    /// Take the next number. A restore can bring a higher one than this store gave, so the rows are asked too. A number
    /// of a write that fails is not given again.
    fn next(&self, transaction: &Transaction<'_>) -> Result<i64, StoreError> {
        let stored = highest(transaction).map_err(failed)?;
        let next = self.0.load(Ordering::SeqCst).max(stored).saturating_add(1);
        self.0.store(next, Ordering::SeqCst);
        Ok(next)
    }
}

fn highest(connection: &rusqlite::Connection) -> rusqlite::Result<i64> {
    connection.query_row(
        "SELECT coalesce(max(answer), 0) FROM outside_identities",
        [],
        |row| row.get(0),
    )
}

/// What a login at the provider brings to its last write.
#[derive(Debug, Clone, Copy)]
pub struct OutsideLogin<'a> {
    /// The mark of the settings that the login began with.
    pub mark: &'a [u8; 16],
    /// Taken before the login asked the token endpoint.
    pub before: AnswersBefore,
    /// Of the settings that hold with `mark`.
    pub sign_up: SignUp,
    pub issuer: &'a str,
    /// The unchanging id of the person at the provider.
    pub subject: &'a str,
    /// The name that a new account takes, as far as this server can carry it.
    pub name: Option<&'a str>,
    pub display: Option<&'a str>,
    /// The groups of the person at the provider. None where the provider named none that read.
    pub groups: &'a [String],
}

/// The session that a login starts, whose account only the last write knows.
#[derive(Debug, Clone, Copy)]
pub struct NewSession<'a> {
    pub id: &'a str,
    pub verifier: &'a str,
    pub csrf: &'a str,
    pub created_at: UnixSeconds,
    pub expires_at: UnixSeconds,
}

/// What the last write of a login did. Each answer but [`OutsideLoggedIn::Done`] started no session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum OutsideLoggedIn {
    /// The person is in, with this session. `made` says that the account is new.
    Done { session: Session, made: bool },
    /// The settings of the provider changed since the login began, or change now. Nothing is written.
    SettingsChanged,
    /// The person has no account here and gets none, or the account needs a mapped group and the person is in none any
    /// more. The second one lost what the provider gave.
    NoAccount,
    /// The account of the person is off.
    AccountOff,
    /// The groups would be more than an account can have. A known person lost what the provider gave.
    TooManyGroups,
    /// Another answer about this person was written since this login asked, and nobody knows which one is newer. The
    /// person lost what the provider gave, and logs in again.
    Crossed,
}

impl AuthStore {
    /// Which answers this store has now. A login takes it before it asks the token endpoint of the provider.
    pub fn answers_before(&self) -> AnswersBefore {
        AnswersBefore(self.answers.0.load(Ordering::SeqCst))
    }

    /// Finish the login `login` with the session `session`: find or make the account, set the groups that the provider
    /// gives, and start the session, in one write. `clock` is read inside it.
    ///
    /// An account is found by the issuer and the subject alone. No name of the provider joins a person to an account.
    /// The second factor of this server is not asked, because the provider asks for its own.
    ///
    /// Only a server can call this, because the store of a command counts no login from outside.
    ///
    /// # Errors
    ///
    /// The errors of the store, and [`StoreError::Unreadable`] where the rights of the account do not read after the
    /// login. Then nothing is written.
    pub fn finish_outside_login(
        &self,
        login: &OutsideLogin<'_>,
        session: &NewSession<'_>,
        from: impl Into<LoginFrom>,
        clock: &dyn Fn() -> UnixSeconds,
    ) -> Result<OutsideLoggedIn, StoreError> {
        for (field, text) in [
            ("session", session.id),
            ("verifier", session.verifier),
            ("csrf", session.csrf),
        ] {
            short_enough(field, text)?;
        }
        let from = from.into();
        // Whether a session ended, which the cut of the log then has to know.
        let ended = Cell::new(false);
        self.write(
            |transaction| {
                let last = LastWrite {
                    transaction,
                    answers: &self.answers,
                    login,
                    now: clock(),
                    ended: &ended,
                };
                last.run(session, &from)
            },
            |_| ended.get(),
        )
    }
}

/// The person as the store knows it.
struct Known {
    link: String,
    account: Account,
    answer: i64,
}

/// The last write of one login.
struct LastWrite<'a> {
    transaction: &'a Transaction<'a>,
    answers: &'a Answers,
    login: &'a OutsideLogin<'a>,
    now: UnixSeconds,
    ended: &'a Cell<bool>,
}

/// The lines of the map that the person comes by: the group of each line, with its name.
type Lines = BTreeMap<i64, (String, String)>;

impl LastWrite<'_> {
    fn run(&self, new: &NewSession<'_>, from: &LoginFrom) -> Result<OutsideLoggedIn, StoreError> {
        let login = self.login;
        if !live::settings_hold(self.transaction, login.mark, login.issuer)? {
            return Ok(OutsideLoggedIn::SettingsChanged);
        }
        let known = self.known()?;
        let lines = self.lines()?;
        if let Some(known) = &known {
            if known.answer > login.before.0 {
                self.refuse(known)?;
                return Ok(OutsideLoggedIn::Crossed);
            }
            if known.account.disabled_at.is_some() {
                // The answer counts as one, so an older login that is still on its way is not taken for a newer one.
                self.answered(&known.link)?;
                return Ok(OutsideLoggedIn::AccountOff);
            }
            let needs_group = login.sign_up == SignUp::Mapped && !known.account.has_password();
            if needs_group && lines.is_empty() {
                self.refuse(known)?;
                return Ok(OutsideLoggedIn::NoAccount);
            }
        } else {
            let allowed = match login.sign_up {
                SignUp::Off => false,
                SignUp::Mapped => !lines.is_empty(),
                SignUp::All => true,
            };
            if !allowed {
                return Ok(OutsideLoggedIn::NoAccount);
            }
            let groups: BTreeSet<&str> = lines.values().map(|(group, _)| group.as_str()).collect();
            if groups.len() > MAX_GROUPS_OF_ACCOUNT {
                return Ok(OutsideLoggedIn::TooManyGroups);
            }
        }
        let made = known.is_none();
        let known = match known {
            Some(known) => known,
            None => self.sign_up(new, from)?,
        };
        let by = own(
            &known.account.id,
            &known.account.name,
            new.id,
            from.address(),
        );
        let before = self.take_groups(&known.link)?;
        self.give(&known.link, &lines)?;
        if groups_held(self.transaction, &known.account.id, None)? > MAX_GROUPS_OF_ACCOUNT {
            self.take_groups(&known.link)?;
            self.refuse_with(&known, before)?;
            return Ok(OutsideLoggedIn::TooManyGroups);
        }
        self.record_groups(&known.account, &by, &before, &lines.into_values().collect())?;
        self.answered(&known.link)?;
        self.let_in(&known.link, Some(self.now))?;
        if !made {
            self.show(&known.account, &by)?;
        }
        // An account whose rights do not read is refused at each request, so it gets no session either.
        rights_in(self.transaction, &known.account.id, self.now, || {})?;
        let session = Session {
            id: new.id.to_owned(),
            verifier: new.verifier.to_owned(),
            account: known.account.id.clone(),
            csrf: new.csrf.to_owned(),
            created_at: new.created_at,
            expires_at: new.expires_at,
        };
        self.start(&session, &known.link)?;
        if logged_in(self.transaction, &session, from)? {
            self.ended.set(true);
        }
        Ok(OutsideLoggedIn::Done { session, made })
    }

    /// The person, by the issuer and the subject alone.
    fn known(&self) -> Result<Option<Known>, StoreError> {
        let row: Option<(String, String, i64)> = self
            .transaction
            .query_row(
                "SELECT id, account, answer FROM outside_identities
                 WHERE source = ?1 AND issuer = ?2 AND subject = ?3",
                params![SOURCE, self.login.issuer, self.login.subject],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(failed)?;
        let Some((link, account, answer)) = row else {
            return Ok(None);
        };
        let account = one_account(self.transaction, &account)?.ok_or_else(|| {
            StoreError::unreadable("outside_identities", &link, "its account is not there")
        })?;
        Ok(Some(Known {
            link,
            account,
            answer,
        }))
    }

    /// The lines of the map whose name at the provider is one of the person's, octet for octet.
    fn lines(&self) -> Result<Lines, StoreError> {
        let names: BTreeSet<&str> = self.login.groups.iter().map(String::as_str).collect();
        let mut lines = Lines::new();
        let mut statement = self
            .transaction
            .prepare(
                "SELECT line.id, line.remote, line.account_group, account_groups.name FROM group_map AS line
                 JOIN account_groups ON account_groups.id = line.account_group
                 WHERE line.source = ?1 AND line.issuer = ?2",
            )
            .map_err(failed)?;
        let mut rows = statement
            .query([SOURCE, self.login.issuer])
            .map_err(failed)?;
        while let Some(row) = rows.next().map_err(failed)? {
            let remote: String = row.get(1).map_err(failed)?;
            if names.contains(remote.as_str()) {
                let group = (row.get(2).map_err(failed)?, row.get(3).map_err(failed)?);
                lines.insert(row.get(0).map_err(failed)?, group);
            }
        }
        Ok(lines)
    }

    /// Make an account of the role `limited` with no password, and its link.
    fn sign_up(&self, new: &NewSession<'_>, from: &LoginFrom) -> Result<Known, StoreError> {
        let account = Account {
            id: new_account_id(),
            name: self.free_name()?,
            role: Role::Limited,
            display: self.display().map(str::to_owned),
            verifier: None,
            created_at: self.now,
            updated_at: self.now,
            disabled_at: None,
            mark: AccountMark::generate(),
        };
        insert_account(self.transaction, &account)
            .map_err(|error| StoreError::failed("making an account", &error))?;
        let by = own(&account.id, &account.name, new.id, from.address());
        self.record(
            &account,
            &by,
            AccountAction::Create,
            Some(account.role.label()),
        )?;
        let person = (self.login.issuer, self.login.subject);
        let link = link(self.transaction, &account.id, person)?.ok_or_else(|| {
            StoreError::failed("making a link", &"a new account has too many links")
        })?;
        let issuer = self.login.issuer;
        self.record(
            &account,
            &by,
            AccountAction::LinkAdd,
            Some(&issuer[..issuer.floor_char_boundary(MAX_TEXT)]),
        )?;
        Ok(Known {
            link,
            account,
            answer: 0,
        })
    }

    /// The name for a new account: the one at the provider, or with the first free number behind it. A name that is
    /// taken never leads to the account that has it.
    fn free_name(&self) -> Result<String, StoreError> {
        let asked: String = self
            .login
            .name
            .unwrap_or_default()
            .chars()
            .flat_map(char::to_lowercase)
            .filter(|letter| check_name(letter.encode_utf8(&mut [0; 4])).is_ok())
            .take(NAME_LIMIT)
            .collect();
        let base = if asked.is_empty() { NO_NAME } else { &asked };
        let mut free = self
            .transaction
            .prepare("SELECT NOT EXISTS (SELECT 1 FROM accounts WHERE name = ?1)")
            .map_err(failed)?;
        let mut name = base.to_owned();
        let mut number = 1_u64;
        while !free
            .query_row([&name], |row| row.get::<_, bool>(0))
            .map_err(failed)?
        {
            number += 1;
            let end = format!("-{number}");
            name = format!("{}{end}", &base[..base.len().min(NAME_LIMIT - end.len())]);
        }
        Ok(name)
    }

    /// The name to show, where this server can carry it.
    fn display(&self) -> Option<&str> {
        self.login
            .display
            .filter(|display| !display.is_empty() && check_display(display).is_ok())
    }

    /// Follow the name to show that the provider has now. Where it has none that this server can carry, the old one
    /// stays.
    fn show(&self, account: &Account, by: &Acting) -> Result<(), StoreError> {
        let Some(display) = self.display() else {
            return Ok(());
        };
        let was = account.display.as_deref().unwrap_or_default();
        if display == was {
            return Ok(());
        }
        self.transaction
            .execute(
                "UPDATE accounts SET display = ?2, updated_at = ?3 WHERE id = ?1",
                params![account.id, display, self.now.value()],
            )
            .map_err(failed)?;
        write_row_with(
            self.transaction,
            self.now,
            by,
            AccountAction::Display.label(),
            (&account.id, &account.name),
            (Some(display), Some(was)),
        )
    }

    /// End what the provider gave the person, also where an earlier login gave it.
    fn refuse(&self, known: &Known) -> Result<(), StoreError> {
        let before = self.take_groups(&known.link)?;
        self.refuse_with(known, before)
    }

    /// [`LastWrite::refuse`] for groups that went already. The server ends them, so the person is not the actor.
    fn refuse_with(
        &self,
        known: &Known,
        before: BTreeSet<(String, String)>,
    ) -> Result<(), StoreError> {
        let by = Acting::server();
        self.answered(&known.link)?;
        self.let_in(&known.link, None)?;
        self.record_groups(&known.account, &by, &before, &BTreeSet::new())?;
        end_sessions_through(
            self.transaction,
            &known.account.id,
            &known.link,
            &by,
            self.now,
        )?;
        self.ended.set(true);
        Ok(())
    }

    /// Give the link the next number: the provider said something about the person.
    fn answered(&self, link: &str) -> Result<(), StoreError> {
        let answer = self.answers.next(self.transaction)?;
        self.transaction
            .execute(
                "UPDATE outside_identities SET answer = ?2 WHERE id = ?1",
                params![link, answer],
            )
            .map(drop)
            .map_err(failed)
    }

    /// Set the last good login of the link. With none, nothing from the provider counts.
    fn let_in(&self, link: &str, at: Option<UnixSeconds>) -> Result<(), StoreError> {
        self.transaction
            .execute(
                "UPDATE outside_identities SET login_at = ?2 WHERE id = ?1",
                params![link, at.map(UnixSeconds::value)],
            )
            .map(drop)
            .map_err(failed)
    }

    /// Take each group of the link away, and give what they were.
    fn take_groups(&self, link: &str) -> Result<BTreeSet<(String, String)>, StoreError> {
        let before = self
            .transaction
            .prepare(
                "SELECT account_groups.id, account_groups.name FROM outside_members AS held
                 JOIN group_map AS line ON line.id = held.map_line
                 JOIN account_groups ON account_groups.id = line.account_group
                 WHERE held.identity = ?1",
            )
            .map_err(failed)?
            .query_map([link], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(failed)?
            .collect::<Result<_, _>>()
            .map_err(failed)?;
        self.transaction
            .execute("DELETE FROM outside_members WHERE identity = ?1", [link])
            .map_err(failed)?;
        Ok(before)
    }

    fn give(&self, link: &str, lines: &Lines) -> Result<(), StoreError> {
        for line in lines.keys() {
            self.transaction
                .execute(
                    "INSERT INTO outside_members (identity, map_line) VALUES (?1, ?2)",
                    params![link, line],
                )
                .map_err(failed)?;
        }
        Ok(())
    }

    /// One row for the groups that came and those that went, by name. None where the groups are the same.
    fn record_groups(
        &self,
        account: &Account,
        by: &Acting,
        before: &BTreeSet<(String, String)>,
        after: &BTreeSet<(String, String)>,
    ) -> Result<(), StoreError> {
        let came = after.difference(before).map(|(_, name)| format!("+{name}"));
        let went = before.difference(after).map(|(_, name)| format!("-{name}"));
        let changes: Vec<String> = came.chain(went).collect();
        if changes.is_empty() {
            return Ok(());
        }
        self.record(
            account,
            by,
            AccountAction::ProviderGroups,
            Some(&within(&changes)),
        )
    }

    fn record(
        &self,
        account: &Account,
        by: &Acting,
        action: AccountAction,
        detail: Option<&str>,
    ) -> Result<(), StoreError> {
        let subject = (account.id.as_str(), account.name.as_str());
        write_change(self.transaction, self.now, by, action, subject, detail)
    }

    /// The row of the session, which holds the mark of its login and its link. A second factor of the account is not
    /// asked, as a login with a password asks for it.
    fn start(&self, session: &Session, link: &str) -> Result<(), StoreError> {
        self.transaction
            .execute(
                "INSERT INTO sessions
                     (id, verifier, account, csrf, created_at, expires_at, through, identity)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    session.id,
                    session.verifier,
                    session.account,
                    session.csrf,
                    session.created_at.value(),
                    session.expires_at.value(),
                    self.login.mark,
                    link,
                ],
            )
            .map(drop)
            .map_err(|error| StoreError::failed("starting a session", &error))
    }
}

/// Write a link of the account `account` to the person `issuer` and `subject`, and give its id. `None` where the account
/// has [`MAX_LINKS_OF_ACCOUNT`] links. The person did not log in through it yet.
fn link(
    transaction: &Transaction<'_>,
    account: &str,
    (issuer, subject): (&str, &str),
) -> Result<Option<String>, StoreError> {
    let id = format!("{:032x}", rand::random::<u128>());
    let written = transaction
        .execute(
            "INSERT INTO outside_identities (id, source, issuer, subject, account, login_at, answer)
             SELECT ?1, ?2, ?3, ?4, ?5, NULL, 0
             WHERE (SELECT count(*) FROM outside_identities WHERE account = ?5) < ?6",
            params![id, SOURCE, issuer, subject, account, MAX_LINKS_OF_ACCOUNT],
        )
        .map_err(|error| StoreError::failed("making a link", &error))?;
    Ok((written == 1).then_some(id))
}

/// `changes` in one text that a row holds. Where they do not fit, the text says how many are left out.
fn within(changes: &[String]) -> String {
    let whole = changes.join(" ");
    if whole.len() <= MAX_TEXT {
        return whole;
    }
    let mut text = String::new();
    for (at, change) in changes.iter().enumerate() {
        let rest = format!(" and {} more", changes.len() - at);
        if text.len() + 1 + change.len() + rest.len() > MAX_TEXT {
            return text + &rest;
        }
        if at > 0 {
            text.push(' ');
        }
        text.push_str(change);
    }
    text
}

fn failed(error: rusqlite::Error) -> StoreError {
    StoreError::failed("finishing a login at a provider", &error)
}
