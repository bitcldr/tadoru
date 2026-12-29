//! A row of the audit, as one caller sees it.
//!
//! Each function gives the finished row, or `None` where the caller cannot know that it is there. The
//! filters of a request read the finished row alone, so none of them can ask about something hidden.

use serde::Serialize;
use settings::changes::Changes;
use state::{
    AccountChange, Act, ActAction, ActOutcome, AuditState, CommandRow, OverrideListed, OverrideWay,
    SessionAct,
};
use tadoru_core::rights::{Level, Section, Touched};
use tadoru_core::{ChangeOrigin, CommandState, Revision, UnixSeconds, WayIn};

use crate::auth::{Caller, How};
use crate::routes::revisions::{REFUSED, Shown};

#[cfg(test)]
mod tests;

/// A ledger of the audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AuditLedger {
    /// The changes of the configuration, of the records of a zone and of its keys.
    Configuration,
    Accounts,
    Sessions,
    /// What changed no file and no account, such as a flush of the cache.
    Acts,
    /// What a person decided about the signing of a zone with no proof of the parent zone, such as the
    /// end of a hold.
    Overrides,
}

impl AuditLedger {
    /// Each ledger, in the order in which two rows of one time stand.
    pub(super) const ALL: [Self; super::merge::LEDGERS] = [
        Self::Configuration,
        Self::Accounts,
        Self::Sessions,
        Self::Acts,
        Self::Overrides,
    ];

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Accounts => "accounts",
            Self::Sessions => "sessions",
            Self::Acts => "acts",
            Self::Overrides => "overrides",
        }
    }

    /// Whether an admin alone reads it.
    pub(super) const fn of_admins(self) -> bool {
        matches!(self, Self::Accounts | Self::Sessions)
    }
}

/// How something ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AuditOutcome {
    /// It began, and it has no end yet.
    Started,
    Done,
    Failed,
    /// It has an end, and nothing says which one. That is final.
    Unknown,
}

impl AuditOutcome {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }
}

/// One row of the audit: who did what, when, from where, and how it ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct AuditRow {
    pub ledger: AuditLedger,
    /// The name of the row in its ledger, for `GET /api/audit/{ledger}/{row}`.
    pub row: String,
    /// When it was written, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// What was done. In the ledger `configuration`: `change` for a revision, `records` for a change
    /// of the records of a zone, and `keys` for a change of the keys of a signed zone. In the ledger
    /// `overrides`: `serve` for the end of a hold, `leave` for the end of the signing of a name,
    /// `delete` for the same with its zone, and `resume` for a zone that is signed again. For the change of a
    /// key: `finish` and `cancel-rollover` for the choice of the key that stays, and `state-server` and
    /// `state-parent` for what a person stated. A later server can add a value.
    pub action: String,
    /// What it was done to: an account, a group, a list, a zone, the name of a secret or of a key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// The name that an account or a group had at the time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// More about it, in a few words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// What `detail` was before, for a new role and for a new display name, where an empty text is no
    /// display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub was: Option<String>,
    /// Who did it, by identifier. An admin alone gets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// The name of who did it, at that time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_name: Option<String>,
    /// How they came to the server: `session`, `token`, `socket`, `cli` or `server`. Absent in a row of
    /// an older version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub how: Option<String>,
    /// The public identifier of their session or token, which is no secret. An admin alone gets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    /// The address that they came from. An admin alone gets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// How it ended. `started` has no end yet. `unknown` is final: a restore ended the row, and nothing
    /// says if the act was carried out.
    pub outcome: AuditOutcome,
    /// Why it failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// The revision that the change became.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    /// The id of the command, in the ledgers `configuration` and `overrides`. Absent where the history
    /// says `hidden` in its place.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// `true` where the revision changed something that the account cannot view.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(value_type = Option<bool>, nullable = false)]
    pub hidden: bool,
}

/// The words of a statement about a server, for a caller who cannot see its address.
const SERVER_STATED: &str = "a person stated that a server of the zone serves the version of the step. An account \
                             that can view the resolver sees its address";

/// What a caller can read of the audit.
#[derive(Debug, Clone)]
pub(super) struct Viewer {
    caller: Caller,
}

impl Viewer {
    pub(super) fn of(caller: Caller) -> Self {
        Self { caller }
    }

    /// The server itself, which reads each row.
    pub(super) fn of_the_server() -> Self {
        Self::of(Caller::local(crate::Local { uid: 0, pid: None }))
    }

    /// Whether the caller reads each row and each field: an admin, or the word of the kernel on the
    /// socket, whose two users can open the state file by themselves.
    pub(super) fn reads_all(&self) -> bool {
        self.caller.how == How::Local || self.caller.administers()
    }

    /// Whether no part of a revision is hidden.
    pub(super) fn views_every_file(&self) -> bool {
        self.reads_all() || self.caller.views_every_file()
    }

    pub(super) fn caller(&self) -> &Caller {
        &self.caller
    }

    fn has(&self, section: Section, level: Level) -> bool {
        self.caller.rights.allows(&Touched::Section(section, level))
    }

    /// Whether the caller can know of the act `action`: with the right that a read of the same thing
    /// needs. A word that this build does not know is for an admin.
    fn sees_act(&self, action: &str) -> bool {
        use ActAction as A;
        if self.reads_all() {
            return true;
        }
        let known = A::ALL.into_iter().find(|known| known.label() == action);
        let Some(known) = known else { return false };
        match known {
            A::BlockingOff | A::BlockingOn | A::ListRefresh | A::ListAccept => {
                self.has(Section::Blocking, Level::View)
            }
            A::CacheFlush => self.has(Section::Cache, Level::View),
            A::LogRedact => self.has(Section::Queries, Level::View),
            // The zone of an old row can be another zone now, so a right on one zone is not enough.
            A::ZoneRefresh | A::ClockResume => self.has(Section::Zones, Level::View),
            A::SecretSet | A::SecretClear | A::TsigAdd | A::TsigRemove | A::TransferIdentity => {
                self.has(Section::Node, Level::Modify)
            }
            A::AuditPruned => false,
        }
    }

    /// The acts that the caller can know of, or `None` for each act, also of a word that this build does
    /// not know. The store leaves the others out, so they are no work and no end of a page.
    pub(super) fn acts(&self) -> Option<Vec<ActAction>> {
        let seen = |action: &ActAction| self.sees_act(action.label());
        (!self.reads_all()).then(|| ActAction::ALL.into_iter().filter(seen).collect())
    }

    /// Whether the caller can view each change of records and of keys. The text of one can name a second
    /// zone, so a right on one zone is not enough.
    pub(super) fn sees_records(&self) -> bool {
        self.reads_all() || self.has(Section::Zones, Level::View)
    }

    /// Take out what an admin alone reads.
    fn narrowed(&self, mut row: AuditRow) -> AuditRow {
        if !self.reads_all() {
            row.actor = None;
            row.credential = None;
            row.client = None;
        }
        row
    }

    /// An act. The caller learns nothing of one that they cannot see.
    pub(super) fn act(&self, act: Act) -> Option<AuditRow> {
        if !self.sees_act(&act.action) {
            return None;
        }
        let (outcome, problem) = match act.outcome {
            ActOutcome::Started => (AuditOutcome::Started, None),
            ActOutcome::Done { .. } => (AuditOutcome::Done, None),
            ActOutcome::Failed { problem, .. } => (AuditOutcome::Failed, Some(problem)),
        };
        Some(self.narrowed(AuditRow {
            object: act.object,
            detail: act.detail,
            actor: Some(act.actor),
            actor_name: Some(act.actor_name),
            how: word(act.how),
            credential: act.credential,
            client: act.client.map(|client| client.to_string()),
            problem: problem.filter(|problem| !problem.is_empty()),
            outcome,
            ..blank(AuditLedger::Acts, act.seq.to_string(), act.at, act.action)
        }))
    }

    /// An override of the signing. It names a zone, and the zone of an old row can be another one now, so
    /// a right on one zone is not enough.
    pub(super) fn overridden(&self, row: OverrideListed) -> Option<AuditRow> {
        if !self.sees_records() {
            return None;
        }
        let hides = self.hides_server(&row.asked);
        let (outcome, detail, problem) = match row.state {
            Some(AuditState::Applied) => (AuditOutcome::Done, row.result, None),
            Some(AuditState::Failed) => (AuditOutcome::Failed, None, row.result),
            Some(AuditState::Received) => (AuditOutcome::Started, None, None),
            // Nothing says that one with a state of a later build still runs.
            Some(AuditState::Unknown) | None => (AuditOutcome::Unknown, None, None),
        };
        let without = |text: Option<String>, words: &str| match hides {
            true => text.map(|_| String::from(words)),
            false => text,
        };
        let detail = without(detail, SERVER_STATED);
        let problem = without(
            problem,
            "the statement about a server of the zone was not kept",
        );
        Some(self.narrowed(AuditRow {
            object: row.apex,
            detail,
            actor: row.given.id,
            actor_name: row.given.name,
            how: word(row.given.how),
            credential: row.given.credential,
            client: row.given.client.map(|client| client.to_string()),
            problem,
            outcome,
            command: Some(row.command.clone()),
            ..blank(AuditLedger::Overrides, row.command, row.at, row.asked)
        }))
    }

    /// Whether the texts of an override with the action `action` can have the address of a server that the caller
    /// cannot see. A setting of the resolver can name it, and no list of now says what named it then.
    fn hides_server(&self, action: &str) -> bool {
        action == OverrideWay::StateServer.word()
            && !(self.reads_all() || self.has(Section::Resolver, Level::View))
    }

    /// `said`, what the person of an override with the action `action` said, as the caller can read it.
    pub(super) fn said(&self, action: &str, said: String) -> String {
        match self.hides_server(action) {
            true => String::from("a server of the zone serves the version of the step"),
            false => said,
        }
    }

    pub(super) fn session(&self, act: SessionAct) -> Option<AuditRow> {
        self.reads_all().then(|| AuditRow {
            object: Some(act.account),
            detail: act.detail,
            actor: Some(act.actor),
            actor_name: Some(act.actor_name),
            how: word(act.how),
            credential: act.credential,
            client: act.client.map(|client| client.to_string()),
            ..blank(
                AuditLedger::Sessions,
                act.seq.to_string(),
                act.at,
                act.action,
            )
        })
    }

    pub(super) fn account(&self, seq: u64, change: AccountChange) -> Option<AuditRow> {
        let action = change.action.map_or("unknown", |action| action.label());
        self.reads_all().then(|| AuditRow {
            object: Some(change.account),
            name: Some(change.name),
            detail: change.detail,
            was: change.was,
            actor: Some(change.actor),
            actor_name: Some(change.actor_name),
            how: word(change.how),
            credential: change.credential,
            client: change.client.map(|client| client.to_string()),
            ..blank(
                AuditLedger::Accounts,
                seq.to_string(),
                change.at,
                action.to_owned(),
            )
        })
    }

    /// A command. `machines` asks for the changes that the server makes for a machine or for itself.
    /// `changed` gives what the revision changed, and it is asked only where something can be hidden. What
    /// is left of it for the caller comes back beside the row. `zones` gives the zones of a change of
    /// records or of keys.
    pub(super) fn command(
        &self,
        row: CommandRow,
        machines: bool,
        changed: impl FnOnce() -> Option<Changes>,
        zones: impl FnOnce() -> Vec<String>,
        parts: &mut config::command::parts::Parts<'_>,
    ) -> Option<(AuditRow, Option<Changes>)> {
        let CommandRow {
            id,
            revision,
            origin,
            actor,
            mut summary,
            state,
            problem,
            at,
            keys,
            given,
            place: _,
        } = row;
        let known = ChangeOrigin::from_parts(&origin, actor.as_deref());
        // An origin that this build does not know is shown, because nobody can say that it is a machine.
        let of_a_machine = match &known {
            None
            | Some(
                ChangeOrigin::Api { .. } | ChangeOrigin::Filesystem | ChangeOrigin::Cluster { .. },
            ) => None,
            Some(
                origin @ (ChangeOrigin::DynamicUpdate { .. }
                | ChangeOrigin::Acme { .. }
                | ChangeOrigin::Witness { .. }
                | ChangeOrigin::Expiry { .. }
                | ChangeOrigin::Catalog { .. }
                | ChangeOrigin::Signing { .. }),
            ) => origin.actor(),
        };
        // A revision is a change of the configuration, whoever made it.
        if revision.is_none() && of_a_machine.is_some() && !machines {
            return None;
        }
        if revision.is_none() && !self.sees_records() {
            return None;
        }
        let outcome = match state.as_str() {
            word if word == CommandState::Activated.label() => AuditOutcome::Done,
            word if word == CommandState::Failed.label() => AuditOutcome::Failed,
            _ => AuditOutcome::Started,
        };
        let action = match (revision, keys) {
            (Some(_), _) => "change",
            (None, true) => "keys",
            (None, false) => "records",
        };
        let zone = of_a_machine.map(ToOwned::to_owned);
        // A row of before the column holds the name of a person in `actor`.
        let of_before = match &known {
            Some(ChangeOrigin::Api { user }) => Some(user.clone()),
            _ => None,
        };
        let mut actor_name = given.name.or(of_before);
        // A change of two zones says both in its words, and is the change of no single one.
        let zone = zone.or_else(|| match zones_of(revision, zones).as_slice() {
            [one] => Some(one.clone()),
            _ => None,
        });
        let (mut object, mut how, mut hidden) = (zone, word(given.how), false);
        let mut command = Some(id.to_string());
        let mut left = None;
        let mut problem = problem;
        if !self.views_every_file() {
            problem = problem.map(|_| String::from(REFUSED));
            if let Some(revision) = revision {
                let refused = outcome == AuditOutcome::Failed;
                let mut changed = changed();
                let shown = Shown::of(
                    &mut changed,
                    Revision::new(revision),
                    refused,
                    &self.caller,
                    parts,
                );
                (summary, hidden) = (shown.summary, shown.hidden);
                left = changed;
                if hidden || !matches!(known, Some(ChangeOrigin::Api { .. })) {
                    (actor_name, object, how) = (None, None, None);
                    command = None;
                }
            }
        }
        // The history hides the id of the command of some revisions, so a revision goes by its number.
        let name = revision.map_or_else(|| id.to_string(), |revision| format!("r{revision}"));
        let row = self.narrowed(AuditRow {
            object,
            command,
            detail: Some(summary),
            actor: given.id,
            actor_name,
            how,
            credential: given.credential,
            client: given.client.map(|client| client.to_string()),
            outcome,
            problem,
            revision,
            hidden,
            ..blank(AuditLedger::Configuration, name, at, action.to_owned())
        });
        Some((row, left))
    }
}

/// The zones of a command that made no revision. A revision names its files.
fn zones_of(revision: Option<u64>, zones: impl FnOnce() -> Vec<String>) -> Vec<String> {
    match revision {
        Some(_) => Vec::new(),
        None => zones(),
    }
}

fn word(how: Option<WayIn>) -> Option<String> {
    how.map(|how| how.label().to_owned())
}

/// A row that says only what was done and when.
fn blank(ledger: AuditLedger, row: String, at: UnixSeconds, action: String) -> AuditRow {
    AuditRow {
        ledger,
        row,
        at,
        action,
        object: None,
        name: None,
        detail: None,
        was: None,
        actor: None,
        actor_name: None,
        how: None,
        credential: None,
        client: None,
        outcome: AuditOutcome::Done,
        problem: None,
        revision: None,
        command: None,
        hidden: false,
    }
}
