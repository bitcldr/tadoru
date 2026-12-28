//! The rollover of a key of a zone, as one account can see it.
//!
//! Two sources say it. The key file and the store have the step and its goal of now. The task that looks at
//! the servers has the waits, who does not confirm, and the edits at the parent, and its report can be an
//! hour old. A choice of a person makes another step at once. So the report counts only for the step of now,
//! or else a person takes away the DS record of the key that stays.
//!
//! The edits and the facts to state have a stricter rule, because a person acts on them: [`is_of_now`].

use std::net::SocketAddr;

use config::{ParentKind, PublicKey, ShownState, SigningShown, StageShown};
use dns_proto::Ds;
use serde::Serialize;
use state::SaidFact;
use tadoru_core::{
    LookSources, ParentEdit, ParentEdits, SigningTask, StepDoubt, StepLook, StepMissing,
    StepServer, StepWait, StepWaitKind, UnixSeconds, ZoneLook,
};

use super::ZoneSigning;
use super::last_look::{SeenTargets, ServerOriginCode};
use crate::ApiState;
use crate::auth::Caller;
use crate::problem::Problem;

/// How old a look can be for a person to act on it, in seconds. The task looks once an hour while a step
/// runs.
const OF_NOW: i64 = 2 * 60 * 60;

/// The change of a key of a zone that runs now.
///
/// `waits`, `missing` and `looked_at` come from the last look at this step, and they are absent before the
/// first one. `facts` and `parent_edits` are there with `look` `now` alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RolloverRow {
    /// The mark of the step, 32 hex digits. A change of the rollover sends it back. Absent where the server
    /// cannot read how far the step is, and then nobody can change it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub seen: Option<String>,
    /// The role of the key that changes: `csk`, `ksk` or `zsk`. A client accepts a value that it does not
    /// know.
    #[schema(example = "csk")]
    pub role: &'static str,
    pub stage: RolloverStageCode,
    /// Which key stays. Absent where nobody chose, as after a restore: a person has to choose then. Also
    /// absent where `seen` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub goal: Option<RolloverGoalCode>,
    /// When a person chose the goal, in seconds since 1970. Absent where nobody did.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, nullable = false)]
    pub goal_since: Option<UnixSeconds>,
    /// What comes now. `version` and `goal` are there with each `look`, and the others with `look` `now`
    /// alone. Absent where nothing says it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub next: Option<RolloverNextCode>,
    /// What a person can do at this step now. A change asks for a right of its own.
    pub can: Vec<RolloverActionCode>,
    pub look: RolloverLookCode,
    /// The step is due, and its last tries failed, two in a row or more. The log of the server says why.
    pub failing: bool,
    /// The waits of the step. Absent where none is known.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waits: Vec<RolloverWaitRow>,
    /// Who does not confirm the step, at most 16. What is about no single server comes first, then the servers
    /// of the zone and those of the parent. Absent where it is empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<RolloverMissingRow>,
    /// How many more there are than the server keeps. Absent for 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub more: Option<usize>,
    /// How many are left out of `missing`, because a setting that the account cannot view names the server, or
    /// because no setting names it any more. Absent for 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub hidden: Option<usize>,
    /// What a person can state now, because no look can see it. Absent where there is nothing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<RolloverFactRow>,
    /// What to change at the parent zone. Absent where nothing is to do, where it is too early, and where
    /// `look` is `none`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub parent_edits: Option<ParentEditsRow>,
    /// When the look behind the rest ended, in seconds since 1970.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, nullable = false)]
    pub looked_at: Option<UnixSeconds>,
}

/// How far a rollover is. A later server can add a value, so a client accepts one that it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RolloverStageCode {
    /// The new ZSK is in the DNSKEY set and signs nothing.
    Published,
    /// The new ZSK signs, and the old one is still in the set.
    Replaced,
    /// Both keys that the parent can name sign.
    Doubled,
}

/// Which key of a rollover stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RolloverGoalCode {
    /// The new key stays.
    Finish,
    /// The old key stays.
    Cancel,
}

/// What comes now in a rollover. A later server can add a value, so a client accepts one that it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RolloverNextCode {
    /// The first version of the zone with the keys of this step. No wait begins before it.
    Version,
    /// A person chooses which key stays.
    Goal,
    /// The waits. Where a wait `dnskey` or `old_key` is not over, it is too early to change the parent zone.
    Waits,
    /// A person changes the parent zone, as `parent_edits` says.
    Parent,
    /// Each wait is over, and the server does the step at one of its next looks.
    LastStep,
}

/// What a person can do at a step. A later server can add a value, so a client accepts one that it does not
/// know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RolloverActionCode {
    /// Choose that the new key stays.
    Finish,
    /// Choose that the old key stays.
    Cancel,
    /// State that a server of the zone is current. `facts` names each one.
    ConfirmServer,
    /// State what the parent has. `facts` has the words.
    ConfirmParent,
}

/// Whether a look is there that a person can act on. A later server can add a value, and a client treats one
/// that it does not know as `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RolloverLookCode {
    /// The last look is of this step and of the servers of now, and it is 2 hours old at most.
    Now,
    /// No such look is there, so nothing says what to change at the parent. The server looks once an hour.
    None,
    /// The task that looks ended, so no look comes before the next start of the server. The log says why.
    Stopped,
}

/// A wait of a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RolloverWaitRow {
    pub kind: RolloverWaitCode,
    /// How much of the wait is proved, in seconds.
    pub proved_seconds: u64,
    /// How long the whole wait is, in seconds. It can get longer.
    pub needed_seconds: u64,
    /// The time of the wait counts now. It stands still where a server did not confirm, where the wait is over,
    /// and where `look` is not `now`. In a freeze, `old_key` alone counts. While the clock of the host is in
    /// doubt, a wait can count, but none ends.
    pub running: bool,
    pub over: bool,
}

/// What a wait waits for. A later server can add a value, so a client accepts one that it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RolloverWaitCode {
    /// No cache has the DNSKEY set of before.
    Dnskey,
    /// No cache has a record with the signatures of before.
    Signature,
    /// No cache has a DS record of the key that goes.
    Ds,
    /// In a cancel: each server had the old key long enough, so its DS record can go to the parent. The step
    /// does not wait for it, but the person does.
    OldKey,
}

/// What keeps a step from its end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RolloverMissingRow {
    pub of: RolloverSideCode,
    pub reason: RolloverMissingCode,
    /// What names the server. Present for a server of the zone alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub origin: Option<ServerOriginCode>,
    /// The address and the port, such as `192.0.2.53:53` or `[2001:db8::53]:53`. Absent where the reason is
    /// about no single server.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub server: Option<String>,
}

/// Whose servers a reason is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RolloverSideCode {
    Zone,
    Parent,
}

/// Why something does not confirm a step. A later server can add a value, so a client accepts one that it
/// does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RolloverMissingCode {
    /// This server does not know each name server.
    ServerList,
    /// The look did not end.
    NotEnded,
    /// The server said nothing.
    Silent,
    /// An answer that the look needs is not there, or the look could not judge it.
    Unjudged,
    /// It gave two serials in one look.
    Changing,
    /// It has an older version of the zone.
    Behind,
    /// Other keys signed the zone than those that must sign it.
    OtherSigner,
    /// It has other keys than the zone.
    OtherKeys,
    /// It has no DS record of the key that stays that a resolver can use.
    NamesNeither,
    /// It has a DS record with a digest type that this server cannot compute.
    UnreadDigest,
    /// It has more DS records than any zone has.
    TooMany,
    /// It has a DS record of the key that goes.
    NamesLeaving,
}

/// A fact that a person can state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RolloverFactRow {
    pub fact: RolloverFactCode,
    /// The server that the fact is about, as in `missing`. Present with `server_is_current` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub server: Option<String>,
    /// Whether `words` also speak of the name servers that the parent names. Present with
    /// `parent_names_staying_key` alone. The statement sends it back.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub names_servers: Option<bool>,
    /// When a person stated this for the step of now, in seconds since 1970. The next look counts it. Absent
    /// where nobody did. A statement with `names_servers` false does not count for one with true.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, nullable = false)]
    pub stated_at: Option<UnixSeconds>,
    /// What the person states and what to look at first. Show it as it is, before the person agrees.
    pub words: String,
}

/// What a fact says. A later server can add a value, and a client leaves out one that it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RolloverFactCode {
    /// A server of the zone has the version of the step, although it gives this server no answer.
    ServerIsCurrent,
    /// The parent names the key that stays, and no other one.
    ParentNamesStayingKey,
}

/// What a person changes at the parent zone. Read it again right before each change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ParentEditsRow {
    /// `false` where no server of the parent answered. The parent can be right already, so look at its DS
    /// records first.
    pub parent_seen: bool,
    /// The edits, in the order in which a person does them. A client never sorts, joins or splits them: in
    /// another order, resolvers can refuse the zone.
    pub steps: Vec<ParentStepRow>,
    /// The last look did not judge the DS records of each server of the parent, and a step takes one away. A
    /// record of neither key can be there that no step names, and a resolver can be left with that one alone.
    /// After the step `add` and before the first `withdraw`, a person looks at the DS records at each server of
    /// the parent. First take out each record that is of neither key. Only then take out those of the key that
    /// goes. For a record of a type that this server cannot compute, `look_at_types` says what to do.
    pub look_at_set: bool,
    /// The data of the DS record that each server of the parent has to show first, as in `records` of a step.
    /// The name is not in it: it is the apex of the zone. Present where a DS record of a digest
    /// type that this server cannot compute has to go and the server does not know each record of that type.
    /// Then a person looks at the DS records at each server of the parent. If one of such a type has to go,
    /// all records of that type go in one change, after the edit `add`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub look_at_types: Option<String>,
}

/// One edit at the parent zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ParentStepRow {
    pub action: ParentActionCode,
    /// The data of each DS record in its text form, as `record` of `ds`. The name is not in it: it is the
    /// apex of the zone. All of them go in one change.
    #[schema(example = json!(["60485 13 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"]))]
    pub records: Vec<String>,
    /// Do this edit only after each server of the parent shows the DS record with this data. The name is not in
    /// it: it is the apex of the zone. Present with `withdraw` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub only_after: Option<String>,
}

/// What an edit does. A client that does not know a value shows no edit from there on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParentActionCode {
    Add,
    Withdraw,
}

/// Whether the account of `sight` can see what `missing` names.
fn shows(sight: &SeenTargets, missing: &StepMissing) -> bool {
    match &missing.server {
        None => true,
        Some(StepServer::OfZone(of)) => sight.shows(of),
        Some(StepServer::OfParent { from_settings, .. }) => !from_settings || sight.has_settings,
    }
}

/// Whether a person can act on `look` at `now`. `mark` is the one of the servers that a look asks now.
///
/// The task has to run. The zone answers signed, with no hold. The look is 2 hours old at most and not from
/// later than now, and it asked the servers of now. What it saw at a parent that nobody asks any more is not
/// of now either.
fn is_of_now(
    task: SigningTask,
    look: &ZoneLook,
    shown: &SigningShown,
    mark: Option<[u8; 32]>,
    now: UnixSeconds,
) -> bool {
    let age = now.value().saturating_sub(look.at.value());
    let edits = look.step.as_ref().and_then(|step| step.edits.as_ref());
    let saw_parent = edits.is_some_and(|edits| edits.parent_seen);
    task == SigningTask::Running
        && shown.state == ShownState::Signed
        && (0..=OF_NOW).contains(&age)
        && mark == Some(look.sources.mark)
        && (!saw_parent || shown.parent_kind == Some(ParentKind::Public))
}

/// The last look at the rollover of a zone, as one account can use it for a statement.
pub(super) struct LookedAt {
    pub(super) step: StepLook,
    pub(super) sources: LookSources,
    /// Whether a person can act on it ([`is_of_now`]).
    pub(super) is_of_now: bool,
    sight: SeenTargets,
}

/// The last look at a step of the zone `id`, for `caller` at `now`. `None` where none has one.
///
/// # Errors
///
/// The refusal of the zone, where the caller cannot view it any more.
pub(super) fn looked_at(
    state: &ApiState,
    caller: &Caller,
    (id, shown): (&zone::ZoneId, &SigningShown),
    now: UnixSeconds,
) -> Result<Option<LookedAt>, Problem> {
    let looks = state.signing_looks.as_ref().map(|looks| looks.load());
    let found = looks.as_ref().and_then(|looks| {
        let look = looks.zones.get(id.as_str())?;
        Some((looks.task, look, look.step.as_ref()?))
    });
    let Some((task, look, step)) = found else {
        return Ok(None);
    };
    let zones = state.config.zones();
    let mark = zones.signing().sources_mark(id, &look.sources.named);
    Ok(Some(LookedAt {
        step: step.clone(),
        sources: look.sources.clone(),
        is_of_now: is_of_now(task, look, shown, mark, now),
        sight: SeenTargets::of(state, caller, id)?,
    }))
}

impl LookedAt {
    /// Whether a statement about `server` counts: a look of this step can take one about it, and the account can
    /// see it. Nobody hears the answer.
    pub(super) fn can_state(&self, server: SocketAddr) -> bool {
        let server = SocketAddr::new(server.ip().to_canonical(), server.port());
        let mut can = self.step.can_be_stated.iter();
        can.any(|one| one.server == server && self.sight.shows(one))
    }

    /// Whether the statement about the parent that the read asks for is also about its name servers. `None`
    /// where it asks for none.
    pub(super) fn asks_for_parent(&self) -> Option<bool> {
        can_state_parent(&self.step).then_some(self.step.lacks_servers_by_parent)
    }
}

/// The two keys of a rollover that the parent can name.
struct ParentKeys<'a> {
    staying: &'a Ds<'static>,
    leaving: &'a Ds<'static>,
}

impl<'a> ParentKeys<'a> {
    /// `None` for the rollover of a ZSK.
    fn of(shown: &'a SigningShown, goal: RolloverGoalCode) -> Option<Self> {
        // `ds` has one record for each key that the parent can name, in the order of the keys.
        let can_have_a_ds =
            |key: &&PublicKey| key.role_word() != "zsk" && key.state_word() != "outgoing";
        let named = shown.keys.iter().filter(can_have_a_ds).zip(&shown.ds);
        let of = |state| {
            let found = named.clone().find(|(key, _)| key.state_word() == state);
            found.map(|(_, (ds, _))| ds)
        };
        let (new, old) = (of("incoming")?, of("active")?);
        let (staying, leaving) = match goal {
            RolloverGoalCode::Finish => (new, old),
            RolloverGoalCode::Cancel => (old, new),
        };
        Some(Self { staying, leaving })
    }

    /// The statement about the parent, with the part about its name servers where `names_servers`.
    fn words(&self, goal: RolloverGoalCode, names_servers: bool) -> String {
        let choice = match goal {
            RolloverGoalCode::Finish => "finish",
            RolloverGoalCode::Cancel => "cancel",
        };
        let on_servers = match names_servers {
            true => {
                " The server does not know which name servers the parent names. Look at the NS records \
                 at each server of the parent too. Make sure that each server that they name gives the \
                 zone with both keys. If you looked at the DS records alone, do not state this."
            }
            false => "",
        };
        format!(
            "You chose to {choice}. Look at the DS records at each server of the parent first. You say \
             that the set which you looked at has the DS record `{ds}` of the key {stays} that stays, and \
             none of the key {goes}. Your word holds for this whole step. If a person later adds a DS \
             record of the other key in a digest that this server cannot compute, the server does not \
             wait again for it. Then choose the goal again before you change the parent \
             again.{on_servers}",
            ds = self.staying,
            stays = self.staying.key_tag(),
            goes = self.leaving.key_tag(),
        )
    }
}

/// The statement about the server at `server`. Each stage of a rollover has both keys in the DNSKEY set.
fn server_words(shown: &SigningShown, role: &str, server: SocketAddr) -> String {
    let keys = shown.keys.iter().filter(|key| key.role_word() == role);
    let tags: Vec<String> = keys.map(|key| key.dnskey.key_tag().to_string()).collect();
    let serial = shown.serials.map_or_else(String::new, |(served, _)| {
        format!(", at the serial {} or a later one", served.value())
    });
    format!(
        "Ask the server {server} for the SOA and the DNSKEY records of {apex} first, from a place where \
         it answers. You say that it has the zone with both keys, {tags}{serial}. Your word holds for \
         this whole step. If the server later gives an answer that shows something else, that answer \
         counts and your word does not.",
        apex = shown.apex,
        tags = tags.join(" and "),
    )
}

/// Whether a statement about the parent can end what `step` waits for.
fn can_state_parent(step: &StepLook) -> bool {
    let has = |doubts: &[StepDoubt]| step.missing.iter().any(|one| doubts.contains(&one.doubt));
    // What a server of the parent showed wins against a statement.
    let is_against = has(&[
        StepDoubt::ParentNotEnded,
        StepDoubt::ParentUnjudged,
        StepDoubt::ParentNamesNeither,
        StepDoubt::ParentTooMany,
        StepDoubt::ParentNamesLeaving,
    ]);
    let is_open = has(&[
        StepDoubt::ParentServers,
        StepDoubt::ParentSilent,
        StepDoubt::ParentUnreadDigest,
    ]);
    // Before these waits are over, the parent must not have the record that the statement speaks of.
    let is_early = step.waits.iter().any(|wait| {
        matches!(wait.kind, StepWaitKind::Dnskey | StepWaitKind::OldKey) && !wait.is_over
    });
    // Without the list of the parent, the wait for the servers of the zone has no other end.
    !is_against && (step.lacks_servers_by_parent || is_open && !is_early)
}

/// What a person can state about `step` of the rollover `row`.
fn facts_of(
    shown: &SigningShown,
    step: &StepLook,
    stated: &[(SaidFact, UnixSeconds)],
    row: &RolloverRow,
    sight: &SeenTargets,
) -> Vec<RolloverFactRow> {
    let stated_at = |counts: &dyn Fn(SaidFact) -> bool| {
        let mut stated = stated.iter().filter(|(fact, _)| counts(*fact));
        stated.next().map(|(_, at)| *at)
    };
    let of_server = |one: &StepMissing| match one.server {
        // A word fills silence alone, and never stands against an answer.
        Some(StepServer::OfZone(of))
            if one.doubt == StepDoubt::Silent
                && step.can_be_stated.contains(&of)
                && shows(sight, one) =>
        {
            Some(RolloverFactRow {
                fact: RolloverFactCode::ServerIsCurrent,
                server: Some(of.server.to_string()),
                names_servers: None,
                stated_at: stated_at(&|fact| fact == SaidFact::Server(of.server)),
                words: server_words(shown, row.role, of.server),
            })
        }
        _ => None,
    };
    let goal = row.goal.filter(|_| can_state_parent(step));
    let of_parent = goal.and_then(|goal| {
        let names_servers = step.lacks_servers_by_parent;
        Some(RolloverFactRow {
            fact: RolloverFactCode::ParentNamesStayingKey,
            server: None,
            names_servers: Some(names_servers),
            stated_at: stated_at(&|fact| match fact {
                SaidFact::Parent { names_servers: has } => has || !names_servers,
                SaidFact::Server(_) => false,
            }),
            words: ParentKeys::of(shown, goal)?.words(goal, names_servers),
        })
    });
    let of_servers = step.missing.iter().filter_map(of_server);
    of_servers.chain(of_parent).collect()
}

/// The side and the word of `doubt`.
fn codes_of(doubt: StepDoubt) -> (RolloverSideCode, RolloverMissingCode) {
    use RolloverMissingCode as Reason;
    use RolloverSideCode::{Parent, Zone};
    match doubt {
        StepDoubt::Servers => (Zone, Reason::ServerList),
        StepDoubt::NotEnded => (Zone, Reason::NotEnded),
        StepDoubt::Silent => (Zone, Reason::Silent),
        StepDoubt::Unjudged => (Zone, Reason::Unjudged),
        StepDoubt::Changing => (Zone, Reason::Changing),
        StepDoubt::Behind => (Zone, Reason::Behind),
        StepDoubt::OtherSigner => (Zone, Reason::OtherSigner),
        StepDoubt::OtherKeys => (Zone, Reason::OtherKeys),
        StepDoubt::ParentServers => (Parent, Reason::ServerList),
        StepDoubt::ParentNotEnded => (Parent, Reason::NotEnded),
        StepDoubt::ParentSilent => (Parent, Reason::Silent),
        StepDoubt::ParentUnjudged => (Parent, Reason::Unjudged),
        StepDoubt::ParentNamesNeither => (Parent, Reason::NamesNeither),
        StepDoubt::ParentUnreadDigest => (Parent, Reason::UnreadDigest),
        StepDoubt::ParentTooMany => (Parent, Reason::TooMany),
        StepDoubt::ParentNamesLeaving => (Parent, Reason::NamesLeaving),
    }
}

/// Whose servers `doubt` is about.
pub(crate) fn side_of(doubt: StepDoubt) -> RolloverSideCode {
    codes_of(doubt).0
}

fn missing_row(missing: &StepMissing) -> RolloverMissingRow {
    let (of, reason) = codes_of(missing.doubt);
    let (server, origin) = match missing.server {
        None => (None, None),
        Some(StepServer::OfZone(of)) => (Some(of.server), Some(of.origin.into())),
        Some(StepServer::OfParent { server, .. }) => (Some(server), None),
    };
    RolloverMissingRow {
        of,
        reason,
        origin,
        server: server.map(|server| server.to_string()),
    }
}

/// `wait` of a look, which is one of now where `is_of_now`. Nobody can say of another one that its time counts.
fn wait_row(wait: &StepWait, is_of_now: bool) -> RolloverWaitRow {
    RolloverWaitRow {
        kind: match wait.kind {
            StepWaitKind::Dnskey => RolloverWaitCode::Dnskey,
            StepWaitKind::Signature => RolloverWaitCode::Signature,
            StepWaitKind::Ds => RolloverWaitCode::Ds,
            StepWaitKind::OldKey => RolloverWaitCode::OldKey,
        },
        proved_seconds: wait.proved.as_secs(),
        needed_seconds: wait.needed.as_secs(),
        running: wait.is_running && is_of_now,
        over: wait.is_over,
    }
}

/// Whether a person has to look at the whole DS set before the first record goes: the look did not judge the set of
/// each server of the parent, so a record of neither key can be there that `edits` does not name.
fn can_miss_a_record(edits: &ParentEdits) -> bool {
    let takes = |edit: &ParentEdit| matches!(edit, ParentEdit::Withdraw(_));
    !edits.parent_judged && edits.edits.iter().any(takes)
}

/// The edits `edits` in their order.
fn edits_row(edits: &ParentEdits) -> ParentEditsRow {
    let only_after = edits.only_after.as_ref().map(Ds::to_string);
    let steps = edits.edits.iter().map(|edit| match edit {
        ParentEdit::Add(ds) => ParentStepRow {
            action: ParentActionCode::Add,
            records: vec![ds.to_string()],
            only_after: None,
        },
        ParentEdit::Withdraw(records) => ParentStepRow {
            action: ParentActionCode::Withdraw,
            records: records.iter().map(Ds::to_string).collect(),
            only_after: only_after.clone(),
        },
    });
    ParentEditsRow {
        parent_seen: edits.parent_seen,
        steps: steps.collect(),
        look_at_set: can_miss_a_record(edits),
        look_at_types: only_after.clone().filter(|_| edits.look_at_types),
    }
}

impl RolloverRow {
    /// The rollover `rolls` as the key file and the store say it, with no look.
    fn of(rolls: &config::RolloverShown) -> Self {
        let can = [
            (rolls.can_finish, RolloverActionCode::Finish),
            (rolls.can_cancel, RolloverActionCode::Cancel),
        ];
        let can = can
            .into_iter()
            .filter_map(|(can, action)| can.then_some(action));
        Self {
            seen: rolls.seen.clone(),
            role: rolls.role_word(),
            stage: match rolls.stage {
                StageShown::Published => RolloverStageCode::Published,
                StageShown::Replaced => RolloverStageCode::Replaced,
                StageShown::Doubled => RolloverStageCode::Doubled,
            },
            goal: rolls.goal.map(|goal| match goal {
                state::GoalChoice::Finish => RolloverGoalCode::Finish,
                state::GoalChoice::Cancel => RolloverGoalCode::Cancel,
            }),
            goal_since: rolls.goal_since,
            // Where the store does not read, nothing says either.
            next: match (&rolls.seen, rolls.has_version, rolls.goal) {
                (None, ..) => None,
                (_, false, _) => Some(RolloverNextCode::Version),
                (_, _, None) => Some(RolloverNextCode::Goal),
                _ => None,
            },
            can: can.collect(),
            look: RolloverLookCode::None,
            failing: false,
            waits: Vec::new(),
            missing: Vec::new(),
            more: None,
            hidden: None,
            facts: Vec::new(),
            parent_edits: None,
            looked_at: None,
        }
    }

    /// Take what a look saw of this step, as `sight` permits it. `is_of_now` says that a person can act on it.
    fn take(&mut self, step: &StepLook, is_of_now: bool, sight: &SeenTargets) {
        let counted = |count: usize| (count > 0).then_some(count);
        let seen = step.missing.iter().filter(|one| shows(sight, one));
        self.missing = seen.map(missing_row).collect();
        self.hidden = counted(step.missing.len() - self.missing.len());
        self.more = counted(step.more_missing);
        self.failing = step.failing;
        let waits = step.waits.iter();
        self.waits = waits.map(|wait| wait_row(wait, is_of_now)).collect();
    }

    /// Take what a person can act on, from a look of now. `stated` is what a person stated for this step.
    fn act(
        &mut self,
        shown: &SigningShown,
        step: &StepLook,
        stated: &[(SaidFact, UnixSeconds)],
        sight: &SeenTargets,
    ) {
        self.look = RolloverLookCode::Now;
        self.facts = facts_of(shown, step, stated, self, sight);
        self.parent_edits = step.edits.as_ref().map(edits_row);
        // The step does not wait for the old key, but the person does.
        let mut waits = step.waits.iter();
        let is_open = waits.any(|wait| wait.kind != StepWaitKind::OldKey && !wait.is_over);
        self.next = self.next.or(Some(match (is_open, &self.parent_edits) {
            (false, _) => RolloverNextCode::LastStep,
            (true, Some(_)) => RolloverNextCode::Parent,
            (true, None) => RolloverNextCode::Waits,
        }));
        let has = |fact| self.facts.iter().any(|row| row.fact == fact);
        let (server, parent) = (
            has(RolloverFactCode::ServerIsCurrent),
            has(RolloverFactCode::ParentNamesStayingKey),
        );
        let confirms = [
            (server, RolloverActionCode::ConfirmServer),
            (parent, RolloverActionCode::ConfirmParent),
        ];
        let confirms = confirms.into_iter();
        self.can
            .extend(confirms.filter_map(|(can, action)| can.then_some(action)));
    }
}

impl ZoneSigning {
    /// This answer with the rollover that runs in the zone `id`, as `caller` can see it at `now`. With none,
    /// it has the mark of the key file, which the start of one sends back.
    ///
    /// # Errors
    ///
    /// The refusal of the zone, where the caller cannot view it any more.
    pub(super) fn with_rollover(
        mut self,
        state: &ApiState,
        caller: &Caller,
        (id, shown): (&zone::ZoneId, &SigningShown),
        now: UnixSeconds,
    ) -> Result<Self, Problem> {
        let Some(rolls) = &shown.rollover else {
            self.key_file = shown.key_file_mark();
            return Ok(self);
        };
        let mut row = RolloverRow::of(rolls);
        let looks = state.signing_looks.as_ref().map(|looks| looks.load());
        let task = looks.as_ref().map(|looks| looks.task);
        if matches!(task, Some(SigningTask::Stopped | SigningTask::Failed)) {
            row.look = RolloverLookCode::Stopped;
        }
        // The mark of the step has the apex and the key file in it.
        let of_step = looks.as_ref().and_then(|looks| {
            let look = looks.zones.get(id.as_str())?;
            let step = look.step.as_ref()?;
            (rolls.seen.as_ref() == Some(&step.seen)).then_some((looks.task, look, step))
        });
        if let Some((task, look, step)) = of_step {
            let sight = SeenTargets::of(state, caller, id)?;
            let zones = state.config.zones();
            let mark = zones.signing().sources_mark(id, &look.sources.named);
            let is_of_now = is_of_now(task, look, shown, mark, now);
            row.take(step, is_of_now, &sight);
            row.looked_at = Some(look.at);
            if is_of_now {
                row.act(shown, step, &rolls.stated, &sight);
            }
        }
        self.rollover = Some(row);
        Ok(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(super) mod tests;
