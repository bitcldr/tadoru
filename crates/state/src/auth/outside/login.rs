//! The last write of a login at a provider: who the person is here, which groups the provider gives now, and the session.
//!
//! All of it is one transaction, and it asks again for what the login began with. So a login that began under other
//! settings leaves nothing, and a refusal of the provider ends at once what an earlier login gave.
//!
//! No answer of the provider is lost. The login is judged first, in a part of the transaction of its own. If it does not
//! let the person in, all that this part wrote is taken back, and the refusal is written alone. So a row that does not read
//! refuses the login, and it never keeps the rights of an earlier one.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};

use ring::digest;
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
use crate::control::truncated;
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

/// How many answers [`Answers`] keeps with their person.
const KEPT: usize = 1024;

/// The person of an answer: a digest of the issuer and the subject, so that each one takes the same room.
type Who = [u8; 32];

/// The answers of the provider that this process heard.
///
/// A row holds the number of the newest answer about its person. A person who was refused at the first login has no row,
/// and a link that goes takes its number with it. So the newest answers are kept here too, each with its person. Else an
/// older answer that comes in later makes an account with groups that the provider took away since.
///
/// The memory of the process is enough. An answer matters to a login that asked before it, and no login on its way outlives
/// the process.
#[derive(Debug, Default)]
pub(in crate::auth) struct Answers(Mutex<Heard>);

#[derive(Debug, Default)]
struct Heard {
    /// The newest number.
    number: i64,
    /// The newest answers, the oldest first.
    kept: VecDeque<(i64, Who)>,
    /// The number of the newest answer that is not in `kept` any more. It can be about anybody.
    forgotten: i64,
}

impl Answers {
    /// The number that the store holds as it opens.
    pub(in crate::auth) fn of(connection: &rusqlite::Connection) -> rusqlite::Result<Self> {
        let heard = Heard {
            number: highest(connection)?,
            ..Heard::default()
        };
        Ok(Self(Mutex::new(heard)))
    }

    fn heard(&self) -> MutexGuard<'_, Heard> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take the next number for an answer about `who`. The rows are asked too, in case one has a higher number than this
    /// process gave. A write that fails leaves its answer here, which costs at most one more login.
    fn next(&self, transaction: &Transaction<'_>, who: Who) -> Result<i64, StoreError> {
        let stored = highest(transaction).map_err(failed)?;
        let mut heard = self.heard();
        heard.number = heard.number.max(stored).saturating_add(1);
        let number = heard.number;
        heard.kept.push_back((number, who));
        if heard.kept.len() > KEPT
            && let Some((oldest, _)) = heard.kept.pop_front()
        {
            heard.forgotten = oldest;
        }
        Ok(number)
    }

    /// Whether an answer about `who` came after `before`.
    fn came(&self, who: &Who, before: AnswersBefore) -> bool {
        let heard = self.heard();
        let mut newer = heard.kept.iter().rev();
        newer
            .by_ref()
            .take_while(|(number, _)| *number > before.0)
            .any(|(_, other)| other == who)
    }

    /// Whether an answer came after `before` whose person is not kept any more.
    fn forgot(&self, before: AnswersBefore) -> bool {
        self.heard().forgotten > before.0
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
    /// Another answer about this person came since this login asked, and nobody knows which one is newer. The person lost
    /// what the provider gave, and logs in again. Where very many answers came since then, a person with no account here
    /// gets this too.
    Crossed,
    /// A row that the login needs does not read, such as a group with a role of a later build. The text is for the log. A
    /// known person lost what the provider gave.
    Unread(String),
}

impl AuthStore {
    /// Which answers this store has now. A login takes it before it asks the token endpoint of the provider.
    pub fn answers_before(&self) -> AnswersBefore {
        AnswersBefore(self.answers.heard().number)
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
    /// The errors of the store. Nothing is written then. For a known person that is so only where the store does not take
    /// the refusal either, not even in a write of its own.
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
        let known = Cell::new(false);
        let seen = (&ended, &known);
        let written = self.write(
            |transaction| {
                LastWrite::new(transaction, &self.answers, login, clock(), seen).run(session, &from)
            },
            |_| ended.get(),
        );
        match written {
            // A full disk takes the whole transaction back, and the refusal with it. The refusal alone is smaller, so it
            // can still fit.
            Err(error) if known.get() => {
                let refused = self.write(
                    |transaction| {
                        LastWrite::new(transaction, &self.answers, login, clock(), seen)
                            .refuse_after(&error)
                    },
                    |_| ended.get(),
                );
                match refused {
                    Ok(Some(answer)) => Ok(answer),
                    Ok(None) | Err(_) => Err(error),
                }
            }
            written => written,
        }
    }
}

/// A person who has a link here. Only the ids have to read, so a refusal can always name whom it is about.
struct Person {
    link: String,
    account: String,
    /// The name of the account as a row of the history shows it.
    name: String,
    answer: i64,
}

/// What a login is before a refusal is written.
enum Verdict {
    /// The person is in, and all of it is written.
    In(OutsideLoggedIn),
    /// The account is off. What an earlier login gave stays.
    Off,
    /// The person does not come in, with this answer.
    Refused(OutsideLoggedIn),
}

/// The part of the transaction that a refusal takes back.
const JUDGED: &str = "outside_login";

/// The last write of one login.
struct LastWrite<'a> {
    transaction: &'a Transaction<'a>,
    answers: &'a Answers,
    login: &'a OutsideLogin<'a>,
    who: Who,
    now: UnixSeconds,
    ended: &'a Cell<bool>,
    /// Whether the login is about a person who has a link here.
    known: &'a Cell<bool>,
}

/// The lines of the map that the person comes by: the group of each line, with its name.
type Lines = BTreeMap<i64, (String, String)>;

impl<'a> LastWrite<'a> {
    fn new(
        transaction: &'a Transaction<'a>,
        answers: &'a Answers,
        login: &'a OutsideLogin<'a>,
        now: UnixSeconds,
        (ended, known): (&'a Cell<bool>, &'a Cell<bool>),
    ) -> Self {
        Self {
            transaction,
            answers,
            login,
            who: who(login.issuer, login.subject),
            now,
            ended,
            known,
        }
    }

    fn run(&self, new: &NewSession<'_>, from: &LoginFrom) -> Result<OutsideLoggedIn, StoreError> {
        if !live::settings_hold(self.transaction, self.login.mark, self.login.issuer)? {
            return Ok(OutsideLoggedIn::SettingsChanged);
        }
        let person = self.person()?;
        self.known.set(person.is_some());
        self.step("SAVEPOINT")?;
        let (answer, cause) = match self.judge(person.as_ref(), new, from) {
            Ok(Verdict::In(answer)) => {
                self.step("RELEASE")?;
                return Ok(answer);
            }
            Ok(Verdict::Off) => (OutsideLoggedIn::AccountOff, None),
            Ok(Verdict::Refused(answer)) => (answer, None),
            Err(error) => (OutsideLoggedIn::Unread(error.to_string()), Some(error)),
        };
        let unread = matches!(cause, Some(StoreError::Unreadable { .. }));
        let refused = self
            .step("ROLLBACK TO")
            .and_then(|()| self.step("RELEASE"))
            .and_then(|()| match &person {
                // The answer counts as one, so an older login that is still on its way is not taken for a newer one.
                Some(person) if answer == OutsideLoggedIn::AccountOff => {
                    self.answered(&person.link)
                }
                Some(person) => self.refuse(person),
                None => self.answers.next(self.transaction, self.who).map(drop),
            });
        match (cause, refused) {
            // Nobody lost anything, and a store that fails is no answer to a new person.
            (Some(error), Ok(())) if person.is_none() && !unread => Err(error),
            (_, Ok(())) => Ok(answer),
            (Some(error), Err(_)) | (None, Err(error)) => Err(error),
        }
    }

    /// Refuse a known person in a write of its own, after `error` took the whole write of the login back. It reads the
    /// settings and the link again, because another write can come between the two. None where the link is gone.
    fn refuse_after(&self, error: &StoreError) -> Result<Option<OutsideLoggedIn>, StoreError> {
        if !live::settings_hold(self.transaction, self.login.mark, self.login.issuer)? {
            return Ok(Some(OutsideLoggedIn::SettingsChanged));
        }
        let Some(person) = self.person()? else {
            return Ok(None);
        };
        let off =
            "SELECT EXISTS (SELECT 1 FROM accounts WHERE id = ?1 AND disabled_at IS NOT NULL)";
        if self
            .transaction
            .query_row(off, [&person.account], |row| row.get(0))
            .map_err(failed)?
        {
            self.answered(&person.link)?;
            return Ok(Some(OutsideLoggedIn::AccountOff));
        }
        self.refuse(&person)?;
        Ok(Some(OutsideLoggedIn::Unread(error.to_string())))
    }

    fn step(&self, step: &str) -> Result<(), StoreError> {
        self.transaction
            .execute_batch(&format!("{step} {JUDGED}"))
            .map_err(failed)
    }

    /// Whether the person comes in, with all the writes of it. The caller takes the writes back in each other case.
    fn judge(
        &self,
        person: Option<&Person>,
        new: &NewSession<'_>,
        from: &LoginFrom,
    ) -> Result<Verdict, StoreError> {
        let login = self.login;
        let crossed = match person {
            // A link that somebody made again has no number yet, so what the memory lost can be about its person.
            Some(person) if person.answer == 0 => self.answers.forgot(login.before),
            Some(person) => person.answer > login.before.0,
            None => self.answers.forgot(login.before),
        };
        if crossed || self.answers.came(&self.who, login.before) {
            return Ok(Verdict::Refused(OutsideLoggedIn::Crossed));
        }
        let account = match person {
            None => None,
            Some(person) => Some(one_account(self.transaction, &person.account)?.ok_or_else(
                || {
                    let what = "its account is not there";
                    StoreError::unreadable("outside_identities", &person.link, what)
                },
            )?),
        };
        if account
            .as_ref()
            .is_some_and(|account| account.disabled_at.is_some())
        {
            return Ok(Verdict::Off);
        }
        let lines = self.lines()?;
        let allowed = match login.sign_up {
            SignUp::Mapped => {
                !lines.is_empty() || account.as_ref().is_some_and(Account::has_password)
            }
            SignUp::Off => account.is_some(),
            SignUp::All => true,
        };
        if !allowed {
            return Ok(Verdict::Refused(OutsideLoggedIn::NoAccount));
        }
        let made = account.is_none();
        let (link, account) = match (person, account) {
            (Some(person), Some(account)) => (person.link.clone(), account),
            _ => self.sign_up(new, from)?,
        };
        let by = own(&account.id, &account.name, new.id, from.address());
        let before = self.take_groups(&link)?;
        self.give(&link, &lines)?;
        if groups_held(self.transaction, &account.id, None)? > MAX_GROUPS_OF_ACCOUNT {
            return Ok(Verdict::Refused(OutsideLoggedIn::TooManyGroups));
        }
        let subject = (account.id.as_str(), account.name.as_str());
        self.record_groups(subject, &by, &before, &lines.into_values().collect())?;
        self.answered(&link)?;
        self.let_in(&link, Some(self.now))?;
        if !made {
            self.show(&account, &by)?;
        }
        // An account whose rights do not read is refused at each request, so it gets no session either.
        rights_in(self.transaction, &account.id, self.now, || {})?;
        let session = Session {
            id: new.id.to_owned(),
            verifier: new.verifier.to_owned(),
            account: account.id,
            csrf: new.csrf.to_owned(),
            created_at: new.created_at,
            expires_at: new.expires_at,
        };
        self.start(&session, &link)?;
        if logged_in(self.transaction, &session, from)? {
            self.ended.set(true);
        }
        Ok(Verdict::In(OutsideLoggedIn::Done { session, made }))
    }

    /// The person, by the issuer and the subject alone.
    fn person(&self) -> Result<Option<Person>, StoreError> {
        self.transaction
            .query_row(
                "SELECT person.id, person.account, person.answer, coalesce(accounts.name, '')
                 FROM outside_identities AS person LEFT JOIN accounts ON accounts.id = person.account
                 WHERE person.source = ?1 AND person.issuer = ?2 AND person.subject = ?3",
                params![SOURCE, self.login.issuer, self.login.subject],
                |row| {
                    Ok(Person {
                        link: row.get(0)?,
                        account: row.get(1)?,
                        answer: row.get(2)?,
                        name: shown(row, 3)?,
                    })
                },
            )
            .optional()
            .map_err(failed)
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
            let line: i64 = row.get(0).map_err(failed)?;
            let unread = |error: rusqlite::Error| {
                StoreError::unreadable("group_map", line.to_string(), error.to_string())
            };
            let remote: String = row.get(1).map_err(unread)?;
            if names.contains(remote.as_str()) {
                let group = (row.get(2).map_err(unread)?, row.get(3).map_err(unread)?);
                lines.insert(line, group);
            }
        }
        Ok(lines)
    }

    /// Make an account of the role `limited` with no password, and its link.
    fn sign_up(
        &self,
        new: &NewSession<'_>,
        from: &LoginFrom,
    ) -> Result<(String, Account), StoreError> {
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
        let subject = (account.id.as_str(), account.name.as_str());
        self.record(
            subject,
            &by,
            AccountAction::Create,
            Some(account.role.label()),
        )?;
        let person = (self.login.issuer, self.login.subject);
        let link = link(self.transaction, &account.id, person)?.ok_or_else(|| {
            StoreError::failed("making a link", &"a new account has too many links")
        })?;
        self.record(
            subject,
            &by,
            AccountAction::LinkAdd,
            Some(&truncated(self.login.issuer, MAX_TEXT)),
        )?;
        Ok((link, account))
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
            (&account.id, &truncated(&account.name, MAX_TEXT)),
            (Some(display), Some(&truncated(was, MAX_TEXT))),
        )
    }

    /// End what the provider gave the person, also where an earlier login gave it. The server ends it, so the person is not
    /// the actor.
    ///
    /// Nothing here depends on what a row says: no text is too long, and a name that does not read is shown as far as it
    /// does. So it fails only where the store fails.
    fn refuse(&self, person: &Person) -> Result<(), StoreError> {
        let by = Acting::server();
        let before = self.take_groups(&person.link)?;
        self.answered(&person.link)?;
        self.let_in(&person.link, None)?;
        let subject = (person.account.as_str(), person.name.as_str());
        self.record_groups(subject, &by, &before, &BTreeSet::new())?;
        end_sessions_through(
            self.transaction,
            &person.account,
            &person.link,
            &by,
            self.now,
        )?;
        self.ended.set(true);
        Ok(())
    }

    /// Give the link the next number: the provider said something about the person.
    fn answered(&self, link: &str) -> Result<(), StoreError> {
        let answer = self.answers.next(self.transaction, self.who)?;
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
            .query_map([link], |row| Ok((shown(row, 0)?, shown(row, 1)?)))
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
        account: (&str, &str),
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
        (id, name): (&str, &str),
        by: &Acting,
        action: AccountAction,
        detail: Option<&str>,
    ) -> Result<(), StoreError> {
        // The id says who it is, so a name that is too long for the row can be cut.
        let name = truncated(name, MAX_TEXT);
        let subject = (id, name.as_str());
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

/// Who the person `subject` of `issuer` is, for [`Answers`].
fn who(issuer: &str, subject: &str) -> Who {
    let mut context = digest::Context::new(&digest::SHA256);
    context.update(&(issuer.len() as u64).to_be_bytes());
    context.update(issuer.as_bytes());
    context.update(subject.as_bytes());
    let mut who = Who::default();
    who.copy_from_slice(context.finish().as_ref());
    who
}

/// The text in the column `at`, with a mark in place of each octet that is no text.
fn shown(row: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<String> {
    let octets = row.get_ref(at)?.as_bytes()?;
    Ok(String::from_utf8_lossy(octets).into_owned())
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
