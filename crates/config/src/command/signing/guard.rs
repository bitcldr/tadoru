//! The guard of the names that this server signs or signed.
//!
//! A validating resolver that holds the DS record of a parent takes no unsigned answer of the
//! zone. So a name that was served signed never answers from an unsigned zone, whatever a
//! generation, an old command or a repair does. This build has no step that ends or changes the
//! signing of a zone, so the guard refuses or stops each path that would. It has three parts:
//!
//! 1. The stop. The store of the serial witness says which names it protects ([`Protected`]). A
//!    zone there with no signing policy is stopped, and so is a name with no zone.
//! 2. A generation changes or thaws a signed zone only by a decision, and no generation ends its
//!    signing ([`Locked::guard_signing`]).
//! 3. No other writer of a journal and no end of an old command runs for a signed zone
//!    ([`ConfigManager::signing_bar`]). A start asks once for each zone ([`StartBars`]), and each
//!    of its steps that writes for a zone takes that answer.
//!
//! On a server that signs nothing the store protects no name, and each part ends at its first look.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dns_proto::Name;
use settings::Snapshot;
use settings::error::ConfigError;
pub(super) use settings::zones::SigningKind as Kind;
use signer::KeyFileId;
use state::{DecisionHead, WitnessRow};
use tadoru_core::{Revision, UnixSeconds};
use zone::{Origin, Zone, ZoneId, Zones};

use super::transition::{self, Side};
use crate::command::witness::{Held, apex_key, each_meta};
use crate::command::{CommandError, ConfigManager, Locked};
use crate::generation::{ConfigGeneration, FileSet, ThawRecord};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(in crate::command) mod tests;

#[cfg(test)]
pub(in crate::command) mod hooks;
/// The body of each hook in a build that is no test.
#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn parent_read() {}

    #[inline(always)]
    pub(super) fn witness_looked() -> Result<(), String> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn passes() -> bool {
        false
    }
}

/// The first word of the reason of a name with a hold.
pub const STOP_HELD: &str = "signing-held";
/// The first word of the reason of a name that was served signed and has no signed zone now.
pub const STOP_UNSIGNED: &str = "signed-before";
/// The first word of the reason of a primary while nothing says which names were served signed.
pub const STOP_LOST: &str = "signing-lost";
/// The first word of the reason of a name with a step of its signing that did not end, and with no
/// signed zone now.
pub const STOP_OWED: &str = "signing-owed";

/// Why the store protects a name. Of two that hold, the later one here counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Cause {
    /// A decision of its signing, or the cleanup of an old key file, did not end.
    Owed,
    /// It was served signed.
    Served,
    /// Nothing says which key its parent names.
    Held,
}

impl Cause {
    /// What a refusal says of the name after "which".
    fn says(self) -> &'static str {
        match self {
            Self::Owed => "has a step of its signing that did not end",
            Self::Served => "was served signed",
            Self::Held => "is held, because nothing says which key its parent names",
        }
    }
}

/// What a refusal says after "which" of a zone that has a policy where `signed` says so, at a name
/// that the store protects for `cause`, or `None` for a zone that the guard leaves alone.
fn says_of(signed: bool, cause: Option<Cause>) -> Option<&'static str> {
    match signed {
        true => Some("is signed"),
        false => cause.map(Cause::says),
    }
}

/// What a refusal says after "which" of a zone whose name nothing gives, where some name is protected.
const UNKNOWN: &str = "can be one that was served signed, because nothing that this server reads \
                       says which name it has";

/// What a refusal says after "which" of a primary while nothing says which names were served signed.
const LOST: &str = "can be one that was served signed, because the facts of the signing are lost";

/// Why a start leaves the journal and the commands of a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct Bar {
    pub(in crate::command) reason: String,
    /// Whether the start can take back what follows the last whole transaction of the journal, to
    /// prove what the disk holds. Where only the lost facts of the signing bar the zone, nothing
    /// says that it is a signed one, so the start writes nothing to its journal.
    pub(in crate::command) proves: bool,
}

/// The name of a zone, its signing policy, or `None` for a zone that is not signed, whether it is
/// turned on, and its kind.
pub(super) type Named = settings::zones::Declared;

/// The kind of `zone`, for its signing. No set holds a stub zone or a local root as a zone.
pub(super) fn kind_of(zone: &Zone) -> Kind {
    match Candidate::Zone(zone).is_primary() {
        true => Kind::Primary,
        false => Kind::NeverSigned,
    }
}

/// Why a `zone.toml` says no name.
pub(super) struct Unread {
    problem: String,
    /// The file was not read, and not one that was read and is damaged. The next read can work.
    failed: bool,
}

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.problem)
    }
}

/// What the generations say of a zone ([`ConfigManager::last_said`]).
struct Said {
    /// The name and the policy, or why nothing says them.
    named: Result<Named, String>,
    /// Whether each read of it worked, so that the same question gets the same answer.
    stays: bool,
}

impl Said {
    /// Nothing says the name, after a read that failed for `problem`.
    fn failed(problem: impl ToString) -> Self {
        Self {
            named: Err(problem.to_string()),
            stays: false,
        }
    }
}

/// The names that the store of the serial witness protects: each that is served signed, is held,
/// is owed by a decision, or whose old key file still waits for its cleanup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::command) struct Protected {
    /// Each name by its apex in lowercased wire form.
    names: BTreeMap<Vec<u8>, Cause>,
    /// Why this process cannot know each name, after the store lost them: then each primary can be
    /// the zone of one. It is in no store, so each start works it out again.
    open: Option<Arc<str>>,
    /// Each decision, open or ended.
    decisions: Vec<DecisionHead>,
    /// The last restore, and when the facts of the signing were lost, for the next write.
    stands: (Option<state::RestoreId>, Option<UnixSeconds>),
    /// Those whose row in the witness belongs to an open change, whatever their cause.
    changing: BTreeSet<Vec<u8>>,
    /// Each name that was served signed, also a held one, and its last key file where the store knows
    /// it. After a restore it can know the name alone.
    keys: BTreeMap<Vec<u8>, Option<KeyFileId>>,
    /// Each hold, by the name.
    holds: BTreeMap<Vec<u8>, state::SigningHold>,
}

/// What stands at a name that the guard judges.
#[derive(Debug, Clone, Copy)]
pub(in crate::command) enum Candidate<'z> {
    /// This zone of a set.
    Zone(&'z Zone),
    /// The copy of a secondary or of a local root, which this server never signs.
    Copy,
    /// No zone, or one that is turned off.
    Nothing,
}

impl Candidate<'_> {
    /// Whether the candidate is a primary, the one kind that this server signs.
    pub(in crate::command) fn is_primary(self) -> bool {
        match self {
            Self::Zone(zone) => {
                zone.origin() == Origin::Operator
                    && zone.overrides().notifiers().is_none()
                    && !zone.overrides().is_catalog()
            }
            Self::Copy | Self::Nothing => false,
        }
    }

    /// Whether the candidate is a primary with a signing policy. Its type stops it until its signed
    /// form is there. The kind counts too, so a policy on any other kind protects nothing.
    pub(in crate::command) fn is_signed(self) -> bool {
        matches!(self, Self::Zone(zone) if zone.overrides().signing().is_some())
            && self.is_primary()
    }
}

impl Protected {
    /// The names that `rows` protect.
    pub(in crate::command) fn of(rows: &state::SigningRows) -> Self {
        let owed = rows.open.iter().map(|apex| (apex, Cause::Owed));
        let served = rows
            .served_signed
            .iter()
            .map(|row| (&row.apex, Cause::Served));
        let held = rows.holds.iter().map(|hold| (&hold.apex, Cause::Held));
        // A later one takes the place of the one before, so the order of the causes stands here.
        let names = owed.chain(served).chain(held);
        Self {
            names: names.map(|(apex, cause)| (apex.clone(), cause)).collect(),
            open: None,
            decisions: rows.decisions.clone(),
            stands: (rows.last_restore, rows.lost),
            changing: rows.open.iter().cloned().collect(),
            keys: rows
                .served_signed
                .iter()
                .map(|row| (row.apex.clone(), row.key.map(KeyFileId::from_octets)))
                .collect(),
            holds: rows
                .holds
                .iter()
                .map(|hold| (hold.apex.clone(), hold.clone()))
                .collect(),
        }
    }

    /// These names, while `open` says why other names can be missing.
    pub(in crate::command) fn with_open(self, open: Option<Arc<str>>) -> Self {
        Self { open, ..self }
    }

    /// These names, and each of `apexes` as one that is held.
    pub(super) fn with_held(mut self, apexes: impl IntoIterator<Item = Vec<u8>>) -> Self {
        self.names
            .extend(apexes.into_iter().map(|apex| (apex, Cause::Held)));
        self
    }

    /// Why names can be missing here, or `None`.
    pub(in crate::command) fn open(&self) -> Option<Arc<str>> {
        self.open.clone()
    }

    /// Each decision that the store holds, open or ended, in the order of its command.
    pub(super) fn decisions(&self) -> &[DecisionHead] {
        &self.decisions
    }

    /// The last restore and the loss of the facts, as the store gave them.
    pub(in crate::command) fn stands(&self) -> (Option<state::RestoreId>, Option<UnixSeconds>) {
        self.stands
    }

    /// Whether a change of the signing of `name` did not end.
    pub(in crate::command) fn is_changing(&self, name: &Name<'_>) -> bool {
        !self.changing.is_empty() && self.changing.contains(&apex_key(name))
    }

    /// Whether the store names each apex that was served signed or is held, so that no other one is.
    pub(super) fn knows_each_name(&self) -> bool {
        self.open.is_none() && self.stands.1.is_none()
    }

    /// Whether nothing says which key the parent of `name` names.
    pub(super) fn is_held(&self, name: &Name<'_>) -> bool {
        self.cause(name) == Some(Cause::Held)
    }

    /// Whether some name is served signed, and nothing says that its parent can name another key.
    pub(super) fn serves_signed(&self) -> bool {
        self.names.values().any(|cause| *cause == Cause::Served)
    }

    /// Whether `name` is served signed, is held, or has a change of its signing that did not end.
    pub(super) fn protects(&self, name: &Name<'_>) -> bool {
        self.cause(name).is_some()
    }

    /// Whether `name` is not held and has no change of its signing that did not end.
    pub(super) fn is_settled(&self, name: &Name<'_>) -> bool {
        !self.is_changing(name) && !matches!(self.cause(name), Some(Cause::Held | Cause::Owed))
    }

    /// The key file with which `name` was last served signed.
    pub(super) fn served_key(&self, name: &Name<'_>) -> Option<KeyFileId> {
        self.keys.get(&apex_key(name)).copied().flatten()
    }

    /// Whether `name` was served signed, also where it is held now or the store lost its key.
    pub(super) fn was_served_signed(&self, name: &Name<'_>) -> bool {
        self.keys.contains_key(&apex_key(name))
    }

    /// Whether `name` was served signed, and with which key file, also where it is held now.
    pub(super) fn served(&self, name: &Name<'_>) -> state::ServedKey {
        match self.keys.get(&apex_key(name)) {
            None => state::ServedKey::NotServed,
            Some(None) => state::ServedKey::NoKey,
            Some(Some(key)) => state::ServedKey::Is(*key.octets()),
        }
    }

    /// The hold of `name`.
    pub(super) fn hold(&self, name: &Name<'_>) -> Option<state::SigningHold> {
        self.holds.get(&apex_key(name)).cloned()
    }

    /// Whether `name` is the apex of a signed zone where `candidate` stands: the candidate has a
    /// policy, or the store protects the name.
    pub(in crate::command) fn signs(&self, name: &Name<'_>, candidate: Candidate<'_>) -> bool {
        candidate.is_signed() || self.cause(name).is_some()
    }

    pub(in crate::command) fn is_empty(&self) -> bool {
        self.names.is_empty() && self.open.is_none()
    }

    /// What a refusal says after "which" of the primary `name`, whose policy `signed` says is there,
    /// or `None` for a zone whose journal and commands this build can write.
    fn bars(&self, name: &Name<'_>, signed: bool) -> Option<&'static str> {
        says_of(signed, self.cause(name)).or(self.open.as_ref().map(|_| LOST))
    }

    /// Whether a fact of its own bars the zone at `name`, whose policy `signed` says is there, and
    /// not only the loss of the facts.
    fn knows(&self, name: &Name<'_>, signed: bool) -> bool {
        says_of(signed, self.cause(name)).is_some()
    }

    /// Whether the guard can hold any zone. Where it cannot, no name is protected and no
    /// `zone.toml` gives a policy, so no file has to be read, and a file that does not read bars
    /// nothing.
    fn can_bar(&self) -> bool {
        !self.is_empty() || settings::zones::signing_is_open()
    }

    /// Whether the zone `id` can be the one of a protected name: a row of `rows` at such a name gives
    /// it this id, or such a name has its row past the bound, which says no id.
    fn ties(&self, id: &ZoneId, (rows, past_bound): &(Vec<&WitnessRow>, Vec<&[u8]>)) -> bool {
        let own = |row: &&WitnessRow| {
            row.zone_id.as_deref() == Some(id.as_str()) && self.names.contains_key(&row.apex)
        };
        rows.iter().any(own) || past_bound.iter().any(|apex| self.names.contains_key(*apex))
    }

    fn cause(&self, name: &Name<'_>) -> Option<Cause> {
        match self.is_empty() {
            true => None,
            false => self.names.get(&apex_key(name)).copied(),
        }
    }

    /// The reason that stops the name `name` where `candidate` stands, or `None`.
    pub(in crate::command) fn stop(
        &self,
        name: &Name<'_>,
        candidate: Candidate<'_>,
    ) -> Option<String> {
        self.stop_of_name(name, candidate).or_else(|| {
            let open = self.open.as_ref().filter(|_| candidate.is_primary())?;
            Some(format!(
                "{STOP_LOST}: the facts of the signing are lost, so nothing says whether {name} was \
                 served signed, and no primary zone gives an answer. {open}"
            ))
        })
    }

    /// [`Protected::stop`] for a name that the store protects.
    fn stop_of_name(&self, name: &Name<'_>, candidate: Candidate<'_>) -> Option<String> {
        let cause = self.cause(name)?;
        let what = match cause {
            Cause::Held => {
                format!("{STOP_HELD}: nothing says which key the parent of {name} names now")
            }
            Cause::Served | Cause::Owed if candidate.is_signed() => return None,
            Cause::Served => format!(
                "{STOP_UNSIGNED}: {name} was served signed, and no signed zone is there \
                 now. A resolver that validates refuses an unsigned answer while the parent holds \
                 the DS record"
            ),
            Cause::Owed => format!(
                "{STOP_OWED}: a step of the signing of {name} did not end, and no signed zone is \
                 there now. The parent can hold a DS record of the name, and a resolver that \
                 validates then refuses an unsigned answer"
            ),
        };
        Some(format!(
            "{what}. So the name serves nothing, and no step of this build ends that. The build \
             that signed the zone is the way out"
        ))
    }

    /// Each name with the reason that it has where no zone is there.
    fn withheld(&self) -> Vec<(Name<'static>, Arc<str>)> {
        self.names
            .keys()
            .filter_map(|apex| match Name::parse(apex, 0) {
                Ok((name, end)) if end == apex.len() => {
                    let reason = self.stop(&name, Candidate::Nothing)?;
                    Some((name.into_owned(), Arc::from(reason)))
                }
                // The store reads no such row.
                _ => None,
            })
            .collect()
    }
}

/// Whether this server has a signed zone: the witness with `rows` protects a name, or a zone of the
/// generation in the directory `running` has a signing policy. A generation that does not read has
/// none.
pub(in crate::command) fn has_signed(rows: &state::SigningRows, running: Option<&Path>) -> bool {
    if !Protected::of(rows).is_empty() {
        return true;
    }
    let Some(running) = running.filter(|_| settings::zones::signing_is_open()) else {
        return false;
    };
    let mut signed = false;
    each_meta(running, &mut |_, meta| {
        let policy = std::str::from_utf8(meta).map(|text| {
            let read = settings::zones::signing_in(text, Path::new(settings::zones::META));
            read.is_ok_and(|read| read.policy.is_some())
        });
        signed |= policy.unwrap_or(false);
    });
    signed
}

/// The generation that a new one is judged against.
#[derive(Debug, Clone, Copy)]
pub(in crate::command) enum Parent<'g> {
    /// None: the new one is the first of this server.
    First,
    /// One whose record does not read, so nothing says what it held.
    Unread,
    Known(&'g ConfigGeneration),
}

impl<'g> Parent<'g> {
    /// The parent whose record is `record`, where `named` says that there is one.
    pub(in crate::command) fn of(named: bool, record: Option<&'g ConfigGeneration>) -> Self {
        match (record, named) {
            (Some(record), _) => Self::Known(record),
            (None, true) => Self::Unread,
            (None, false) => Self::First,
        }
    }
}

/// Why the guard refuses a generation.
#[derive(Debug)]
pub(in crate::command) enum GuardRefused {
    /// It changes a zone that has a policy, or whose name was served signed. Only a decision takes
    /// such a change.
    ServedSigned(CommandError),
    /// Any other reason: a generation before that did not read, or a held name. It does not say
    /// that the generation needed a decision.
    Other(CommandError),
}

impl From<GuardRefused> for CommandError {
    fn from(refused: GuardRefused) -> Self {
        match refused {
            GuardRefused::ServedSigned(error) | GuardRefused::Other(error) => error,
        }
    }
}

/// What the guard says of a zone after "which", and whether it is known to be one that is served
/// signed.
#[derive(Debug, Clone, Copy)]
struct Says {
    words: &'static str,
    served_signed: bool,
}

impl Says {
    /// Of a zone of which nothing says the name.
    const UNKNOWN: Self = Self {
        words: UNKNOWN,
        served_signed: false,
    };

    /// The same, where `read` says whether the file of the generation itself gave the name.
    fn read(self, read: bool) -> Self {
        Self {
            served_signed: self.served_signed && read,
            ..self
        }
    }

    /// Of a zone that has a policy where `signed` says so, at a name that the store protects for
    /// `cause` ([`says_of`]).
    fn of(signed: bool, cause: Option<Cause>) -> Option<Self> {
        Some(Self {
            words: says_of(signed, cause)?,
            served_signed: signed || cause == Some(Cause::Served),
        })
    }

    fn refuses(self, error: CommandError) -> GuardRefused {
        match self.served_signed {
            true => GuardRefused::ServedSigned(error),
            false => GuardRefused::Other(error),
        }
    }
}

/// The path of the `zone.toml` of the zone `id` in a set of files.
pub(super) fn meta_of(id: &ZoneId) -> PathBuf {
    Path::new(crate::ZONES_DIR)
        .join(id.as_str())
        .join(settings::zones::META)
}

/// The refusal of a generation that ends the signing of the zone `id`, which `says` ([`says_of`]). `is_new`
/// says that the generation before does not hold the zone, so there is nothing to leave as it is.
fn refused(
    root: &Path,
    id: &ZoneId,
    name: Option<&Name<'_>>,
    says: &str,
    is_new: bool,
) -> CommandError {
    let at = name.map_or_else(String::new, |name| format!(" at {name}"));
    let way_out = match is_new {
        true => "The name cannot be added, so leave the zone out",
        false => "Leave the files of the zone as they are",
    };
    CommandError::Invalid(ConfigError::invalid(
        &root.join(meta_of(id)),
        "signing",
        format!(
            "belongs to zone {id}{at}, which {says}, and this build cannot end the signing of a \
             zone yet. {way_out}"
        ),
    ))
}

/// The words of the bar of the zone `id` at `name`, which `says` ([`says_of`]).
fn barred(id: &ZoneId, name: Option<&Name<'_>>, says: &str) -> String {
    let at = name.map_or_else(String::new, |name| format!(" at {name}"));
    format!("zone {id}{at} {says}, and this build cannot change a signed zone yet")
}

impl ConfigManager {
    /// The names that the store protects now: those that the open witness holds, and else those of
    /// its file, for a command that runs with the server stopped. A file that does not read
    /// protects none here, because the stop at the next start is the one that holds.
    pub(in crate::command) fn protected(&self) -> Arc<Protected> {
        self.protected_if_known().unwrap_or_default()
    }

    /// [`ConfigManager::protected`], or `None` where no row of the store was read, so nothing says
    /// which names it protects.
    pub(super) fn protected_if_known(&self) -> Option<Arc<Protected>> {
        self.protected_or_why().unwrap_or_else(|error| {
            tracing::warn!(
                error,
                "the serial witness does not say which zones this server signed"
            );
            None
        })
    }

    /// [`ConfigManager::protected`], or `None` where there is no serial witness yet, so this server
    /// signed nothing.
    ///
    /// # Errors
    ///
    /// Why the rows of the store do not read now.
    fn protected_or_why(&self) -> Result<Option<Arc<Protected>>, String> {
        if let Some(held) = self.witness_lock().as_ref() {
            return Ok(Some(held.protected()));
        }
        hooks::witness_looked()?;
        match state::SerialWitness::look(&self.roots.state.path) {
            Ok(state::WitnessLook::Store { rows, .. }) => {
                Ok(Some(Arc::new(Protected::of(&rows.signing))))
            }
            Ok(state::WitnessLook::Absent) => Ok(None),
            Ok(state::WitnessLook::Orphans) => Err(String::from("its file is gone")),
            Ok(state::WitnessLook::Older { version }) => {
                Err(format!("an older build wrote it, at version {version}"))
            }
            Ok(state::WitnessLook::Damaged { problem }) => Err(problem),
            Err(error) => Err(error.to_string()),
        }
    }

    /// Withhold in `snapshot` each name that the store protects and at which no zone answers. Each
    /// set of a generation or of a start goes through it right before its publication, and the sets
    /// that derive from that one keep the names. Each such name with no zone of its own gets a line
    /// of the log with its reason, where the set served now does not give it the same reason.
    pub(in crate::command) fn withhold_signed(&self, snapshot: &mut Snapshot) {
        let Some(protected) = self.witness_lock().as_ref().map(Held::protected) else {
            return;
        };
        if protected.is_empty() {
            return;
        }
        snapshot.zones = Arc::new(snapshot.zones.with_withheld(&protected.withheld()));
        let served = self.live.as_ref().map(|live| live.snapshot());
        for (name, reason) in snapshot.zones.withheld_alone() {
            let is_known = served.as_ref().is_some_and(|served| {
                served
                    .zones
                    .withheld_alone()
                    .any(|known| known == (name, reason))
            });
            if !is_known {
                let name = name.to_string();
                tracing::warn!(name, reason, "a name with no zone gives no answer");
            }
        }
    }

    /// Why no writer of a journal, no freeze, no checkpoint and no end of an old command
    /// runs for the zone `id`, or `None`: the zone has a signing policy, or the store protects its
    /// name. Each such step would change what the zone serves, or say that it is served, with no
    /// signature of it.
    ///
    /// A running server reads the set that it serves. For a zone that this set does not hold, before
    /// the first publication of a start, and with the server stopped, the generations say it
    /// ([`ConfigManager::last_said`]).
    pub(in crate::command) fn signing_bar(&self, id: &ZoneId) -> Option<String> {
        match self.served_zone(id) {
            Some(named) => self.bar_at(id, &named.apex, named.policy.is_some()),
            None => self.bar_in_files(id).0.map(|bar| bar.reason),
        }
    }

    /// The bar of the zone `id` by what the generations say of it, and whether that answer stays: a
    /// read that failed can work for the next step. Where nothing says which name the zone has, it
    /// is barred, because it can be a zone that was served signed. A server that protects no name
    /// and signs nothing reads no file, and bars nothing.
    fn bar_in_files(&self, id: &ZoneId) -> (Option<Bar>, bool) {
        let protected = self.protected();
        if !protected.can_bar() {
            return (None, true);
        }
        let said = self.last_said(id);
        let bar = match said.named {
            Ok(Named {
                apex: name, policy, ..
            }) => protected.bars(&name, policy.is_some()).map(|says| Bar {
                reason: barred(id, Some(&name), says),
                proves: protected.knows(&name, policy.is_some()),
            }),
            Err(problem) => Some(Bar {
                reason: format!("{} ({problem})", barred(id, None, UNKNOWN)),
                proves: protected.open.is_none(),
            }),
        };
        (bar, said.stays)
    }

    /// Whether the zone `id` can come back or was served signed: a generation on the disk holds it,
    /// or a row of the serial witness gives its id to a protected name. A deleted zone keeps its
    /// journals in the ledger, and a restore on another machine brings the ledger and no journal.
    /// No start replays the journal of a zone that is neither.
    ///
    /// # Errors
    ///
    /// Why nothing says it: the pointer, the record of the running generation, an entry of the
    /// store of the generations or the facts of the signing do not read.
    pub(in crate::command) fn can_come_back(&self, id: &ZoneId) -> Result<bool, String> {
        Ok(self.any_generation_holds(id)? || self.is_tied(id)?)
    }

    /// Whether the running generation holds the zone `id`, by its record, or any generation on the
    /// disk does, by its files. A rollback can bring back each of them.
    fn any_generation_holds(&self, id: &ZoneId) -> Result<bool, String> {
        let zone = Path::new(crate::ZONES_DIR).join(id.as_str());
        let running = self.generations.current();
        if let Some(running) = running.map_err(|error| error.to_string())? {
            let record = self.recorded_generation(running);
            let record = record
                .map_err(|error| error.to_string())?
                .ok_or_else(|| format!("revision {running} has no record that reads"))?;
            let mut paths = record.manifest.iter().map(|entry| &entry.path);
            if paths.any(|path| path.starts_with(&zone)) {
                return Ok(true);
            }
        }
        let revisions = self.generations.try_revisions();
        for revision in revisions.map_err(|error| error.to_string())? {
            let path = self.generations.directory(revision).join(&zone);
            match std::fs::symlink_metadata(&path) {
                Ok(_) => return Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("{}: {error}", path.display())),
            }
        }
        Ok(false)
    }

    /// Whether a fact ties the zone `id` to a protected name.
    fn is_tied(&self, id: &ZoneId) -> Result<bool, String> {
        const LOST: &str = "the facts of the signing do not read";
        if let Some(held) = self.witness_lock().as_ref() {
            let protected = held.protected();
            return match protected.open.is_some() || held.is_behind() {
                true => Err(String::from(LOST)),
                false => Ok(protected.ties(id, &held.all_rows())),
            };
        }
        match state::SerialWitness::look(&self.roots.state.path) {
            Ok(state::WitnessLook::Store { rows, .. }) if rows.signing.lost.is_none() => {
                let past = rows.past_bound.iter().map(|row| row.apex.as_slice());
                let all = (rows.rows.iter().collect(), past.collect());
                Ok(Protected::of(&rows.signing).ties(id, &all))
            }
            Ok(state::WitnessLook::Absent) => Ok(false),
            Ok(_) => Err(String::from(LOST)),
            Err(error) => Err(format!("{LOST}: {error}")),
        }
    }

    /// The zones that this start leaves as they are, for its steps under the lock of the applier.
    /// It is made after the commands with a revision moved the pointer, and before the first step
    /// that writes a journal or the ledger for a zone.
    pub(in crate::command) fn start_bars(&self) -> StartBars<'_> {
        StartBars {
            manager: self,
            known: RefCell::default(),
        }
    }

    /// The refusal of a freeze, a thaw or a checkpoint of the zone `zone`, where the bar stands.
    ///
    /// # Errors
    ///
    /// [`CommandError::Invalid`] with the reason of [`ConfigManager::signing_bar`]. No key keeps
    /// it, because a later build takes the same change. A zone that the running server does not hold
    /// passes, because the command itself then says that there is no such zone.
    pub(in crate::command) fn signing_refusal(&self, zone: &ZoneId) -> Result<(), CommandError> {
        if hooks::passes() || (self.serves_a_set() && self.served_zone(zone).is_none()) {
            return Ok(());
        }
        match self.signing_bar(zone) {
            None => Ok(()),
            Some(reason) => {
                let meta = self.roots.config.path.join(meta_of(zone));
                Err(CommandError::Invalid(ConfigError::invalid(
                    &meta, "signing", reason,
                )))
            }
        }
    }

    /// [`ConfigManager::signing_bar`] for the zone `id` at `name`, where `signed` says whether it
    /// has a policy. Rows of the signing that do not read bar the zone, because nothing says then
    /// that it is not signed.
    pub(in crate::command) fn bar_at(
        &self,
        id: &ZoneId,
        name: &Name<'_>,
        signed: bool,
    ) -> Option<String> {
        self.known_bar(id, name, signed).unwrap_or_else(Some)
    }

    /// [`ConfigManager::bar_at`] for a cut or a remake, with the server stopped: a start is the way
    /// out where the rows do not read.
    pub(in crate::command) fn journal_command_bar(
        &self,
        id: &ZoneId,
        name: &Name<'_>,
        signed: bool,
    ) -> Option<String> {
        self.known_bar(id, name, signed).unwrap_or_else(|unread| {
            Some(format!(
                "{unread}. Start the server once, stop it, and run this again"
            ))
        })
    }

    /// The bar of the zone `id` at `name`.
    ///
    /// # Errors
    ///
    /// The reason of the bar where the rows of the signing do not read.
    fn known_bar(
        &self,
        id: &ZoneId,
        name: &Name<'_>,
        signed: bool,
    ) -> Result<Option<String>, String> {
        // A zone with a policy asks nothing of the store.
        let says = match signed {
            true => says_of(true, None),
            false => self
                .protected_or_why()
                .map_err(|error| {
                    format!(
                        "the serial witness does not say whether zone {id} at {name} is signed \
                         ({error})"
                    )
                })?
                .unwrap_or_default()
                .bars(name, false),
        };
        Ok(says.map(|says| barred(id, Some(name), says)))
    }

    /// Why a statement of the freeze state of the zone `id` at `name` is refused for its signing, or
    /// `None`. A freeze frame changes no record, so the zone can be a signed one or a held one. A
    /// step of the signing that did not end reads the journal again, so no frame comes before its
    /// end. Where the rows of the signing do not read, nothing says that there is no such step.
    pub(in crate::command) fn statement_bar(&self, id: &ZoneId, name: &Name<'_>) -> Option<String> {
        let problem = match self.protected_or_why() {
            Ok(Some(protected)) if protected.is_changing(name) => {
                format!("a step of the signing of zone {id} at {name} did not end")
            }
            Ok(_) => return None,
            Err(error) => format!(
                "the serial witness does not say whether a step of the signing of zone {id} at \
                 {name} is open ({error})"
            ),
        };
        Some(format!(
            "{problem}. Start the server once, stop it, and run this again"
        ))
    }

    /// Whether a step of the signing of the zone `id` did not end, or nothing says that each one
    /// did.
    pub(in crate::command) fn signing_can_be_open(&self, id: &ZoneId) -> bool {
        let Ok(protected) = self.protected_or_why() else {
            return true;
        };
        protected.is_some_and(|protected| {
            !protected.changing.is_empty()
                && self
                    .last_said(id)
                    .named
                    .map_or(true, |named| protected.is_changing(&named.apex))
        })
    }

    /// Each zone of `zones` whose journal the replay of a start at most proves, with why: the bar of
    /// [`ConfigManager::signing_bar`], from the zones that the start is about to serve. The start
    /// works it out before the first write of the replay, and each step takes it.
    pub(in crate::command) fn barred_of(
        &self,
        zones: &zone::UncheckedZones,
    ) -> BTreeMap<ZoneId, Bar> {
        let protected = self.protected();
        zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .filter_map(|zone| {
                let signed = zone.overrides().signing().is_some();
                let says = match Candidate::Zone(zone).is_primary() {
                    true => protected.bars(zone.apex(), signed),
                    false => says_of(signed, protected.cause(zone.apex())),
                }?;
                let bar = Bar {
                    reason: barred(zone.id(), Some(zone.apex()), says),
                    proves: protected.knows(zone.apex(), signed),
                };
                Some((zone.id().clone(), bar))
            })
            .collect()
    }

    /// The name and the policy of the zone `id`, by the newest generation that ran and whose record
    /// holds the zone: the running one, or the last one that had the zone. An older name says
    /// nothing, because the zone can have another one since. Every step that asks for a zone by its
    /// id alone asks here.
    fn last_said(&self, id: &ZoneId) -> Said {
        let mut next = match self.generations.current() {
            Ok(running) => running,
            Err(error) => return Said::failed(error),
        };
        // Each generation names the one that ran before it, and a revision is never used again.
        while let Some(revision) = next {
            let record = match self.recorded_generation(revision) {
                Ok(Some(record)) => record,
                Ok(None) => {
                    return Said::failed(format!("revision {revision} has no record that reads"));
                }
                Err(error) => return Said::failed(error),
            };
            if let Some(own) = self.signing_before(&record, id) {
                return match own {
                    Ok(named) => Said {
                        named: Ok(named),
                        stays: true,
                    },
                    Err(unread) => self.said_by_copy(&record, id, unread),
                };
            }
            next = record.parent_revision.filter(|parent| *parent < revision);
        }
        Said {
            named: Err(String::from("no generation that ran holds the zone")),
            stays: true,
        }
    }

    /// The name and the policy of the zone `id` by the generations, or why nothing says them.
    pub(super) fn said_name(&self, id: &ZoneId) -> Result<Named, String> {
        self.last_said(id).named
    }

    /// [`ConfigManager::said_name`] by the running generation alone. A zone that only an older one
    /// holds is not there now.
    pub(super) fn said_now(&self, id: &ZoneId) -> Result<Named, String> {
        let running = self
            .generations
            .current()
            .map_err(|error| error.to_string())?;
        let record = match running {
            Some(revision) => self
                .recorded_generation(revision)
                .map_err(|error| error.to_string())?,
            None => None,
        };
        let record = record.ok_or("the running generation has no record that reads")?;
        match self.signing_before(&record, id) {
            None => Err(String::from(
                "the running generation does not hold the zone",
            )),
            Some(Ok(named)) => Ok(named),
            Some(Err(unread)) => self.said_by_copy(&record, id, unread).named,
        }
    }

    /// The name and the policy of the zone `id` of `holder`, whose own `zone.toml` says none for
    /// `unread`, by the file of any other generation on the disk that has the octets which the record
    /// of `holder` names.
    fn said_by_copy(&self, holder: &ConfigGeneration, id: &ZoneId, unread: Unread) -> Said {
        let meta = meta_of(id);
        let Some(recorded) = holder.manifest.iter().find(|entry| entry.path == meta) else {
            return Said::failed(unread.problem);
        };
        let revisions = match self.generations.revisions_strict() {
            Ok(revisions) => revisions,
            Err(error) => return Said::failed(error),
        };
        let mut stays = !unread.failed;
        for revision in revisions.into_iter().rev() {
            // A generation that does not hold the zone has no such file.
            let there = std::fs::symlink_metadata(self.generations.directory(revision).join(&meta));
            let is_absent = there.is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
            if revision == holder.revision || is_absent {
                continue;
            }
            match self.meta_in(revision, &meta, recorded.digest) {
                Ok(named) => {
                    return Said {
                        named: Ok(named),
                        stays,
                    };
                }
                Err(unread) => stays &= !unread.failed,
            }
        }
        Said {
            named: Err(unread.problem),
            stays,
        }
    }

    /// Whether this process published a set of zones.
    pub(in crate::command) fn serves_a_set(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.revision().value() != settings::live::Live::NOTHING_PUBLISHED)
    }

    /// What the `zone.toml` of the zone `id` in the generation `parent` says of signing, from the
    /// octets that its manifest proves. `None` where the generation holds no such zone.
    fn signing_before(
        &self,
        parent: &ConfigGeneration,
        id: &ZoneId,
    ) -> Option<Result<Named, Unread>> {
        let meta = meta_of(id);
        let recorded = parent.manifest.iter().find(|entry| entry.path == meta)?;
        Some(self.meta_in(parent.revision, &meta, recorded.digest))
    }

    /// What the file `meta` in the directory of `revision` says of signing, where its octets have
    /// `digest`.
    pub(super) fn meta_in(
        &self,
        revision: Revision,
        meta: &Path,
        digest: [u8; 32],
    ) -> Result<Named, Unread> {
        hooks::parent_read();
        let text = self.meta_text(revision, meta, digest)?;
        settings::zones::signing_in(&text, &self.generations.directory(revision).join(meta))
            .map_err(|error| Unread {
                problem: error.to_string(),
                failed: false,
            })
    }

    /// The text of the file `meta` in the directory of `revision`, where its octets have `digest`.
    pub(super) fn meta_text(
        &self,
        revision: Revision,
        meta: &Path,
        digest: [u8; 32],
    ) -> Result<String, Unread> {
        let directory = self.generations.directory(revision);
        let bytes = crate::walk::read_below(&directory, meta, settings::max_bytes_of(meta))
            .map_err(|refused| Unread {
                problem: refused.into_config("generation").to_string(),
                failed: true,
            })?;
        let damaged = |problem: String| Unread {
            problem,
            failed: false,
        };
        if crate::generation::digest_of(&bytes) != digest {
            return Err(damaged(format!(
                "the octets of {} are not those of the record",
                directory.join(meta).display()
            )));
        }
        String::from_utf8(bytes).map_err(|error| damaged(error.to_string()))
    }

    /// The name and the policy of the zone `id` that this process serves, or `None` where it serves
    /// no such zone.
    pub(super) fn served_zone(&self, id: &ZoneId) -> Option<Named> {
        let snapshot = self.live.as_ref()?.snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.origin() == Origin::Operator && zone.id() == id)?;
        Some(Named {
            apex: zone.apex().clone(),
            policy: zone.overrides().signing().cloned(),
            enabled: zone.enabled(),
            kind: kind_of(zone),
        })
    }
}

/// The zones that a start leaves as they are, with why: each that [`ConfigManager::signing_bar`]
/// bars by what the generations say. Each zone is judged when the first step asks for it, and that
/// answer stays for each later step. Only an answer after a read that failed is asked for again. A
/// server with nothing to recover, or with nothing protected, reads no file.
pub(in crate::command) struct StartBars<'m> {
    manager: &'m ConfigManager,
    known: RefCell<BTreeMap<ZoneId, Option<Bar>>>,
}

impl StartBars<'_> {
    /// Why the start writes no journal and ends no command of the zone `id`, or `None`.
    pub(in crate::command) fn of(&self, id: &ZoneId) -> Option<String> {
        self.bar(id).map(|bar| bar.reason)
    }

    /// [`StartBars::of`], with what the start can prove of the journal.
    pub(in crate::command) fn bar(&self, id: &ZoneId) -> Option<Bar> {
        if let Some(known) = self.known.borrow().get(id) {
            return known.clone();
        }
        let (bar, stays) = self.manager.bar_in_files(id);
        if let Some(bar) = &bar {
            tracing::warn!(
                zone = id.as_str(),
                reason = bar.reason,
                "the start adds nothing to the journal of a zone, and it ends no change of it that a \
                 journal can hold"
            );
        }
        if stays {
            self.known.borrow_mut().insert(id.clone(), bar.clone());
        }
        bar
    }
}

/// The zones with a signing policy in a new generation.
#[derive(Debug, Default)]
pub(in crate::command) struct Policied {
    /// Those with the same id, name, files and policy as before. The new set takes each over from
    /// the set served now ([`Locked::carry_signed`]).
    pub(in crate::command) carried: Vec<ZoneId>,
    /// Those that are new or changed. Only a decision takes them.
    pub(in crate::command) changed: Vec<Changed>,
}

/// A zone with a policy that the generation brings or changes.
#[derive(Debug)]
pub(in crate::command) struct Changed {
    pub(super) id: ZoneId,
    /// The policy of the zone of this id at the same name in the generation before, and whether it
    /// was turned on, or `None` for no such zone.
    pub(super) before: Option<(Option<zone::SigningPolicy>, bool)>,
    pub(super) cause: Option<Cause>,
    /// Whether the generation thaws the zone.
    pub(super) thaws: bool,
}

/// What the generation before says of a zone.
enum Before {
    /// It holds no such zone.
    None,
    /// Its name and its policy, and whether the file of that generation gave them.
    Named(Named, bool),
    /// Nothing says its name.
    Unknown,
}

impl Locked<'_> {
    /// Judge the zones of a generation of `zones` from `files` which this server signs or signed,
    /// against its parent, before the replay of the journals. It gives the zones with a policy: those
    /// that stay as they are and those that change. The first generation of a server changes nothing,
    /// and a zone with a policy then waits for its signature.
    ///
    /// A generation that ends the signing of a name is refused, and so is a change of a name that has a
    /// step of its signing that did not end. A held name takes only the thaw of its zone. A zone of
    /// `thaws` is one that changes, also with the same files, because the frame of a thaw needs a
    /// decision.
    ///
    /// # Errors
    ///
    /// [`GuardRefused`] with a [`CommandError::Invalid`], which names the `zone.toml` of the first
    /// such zone.
    pub(in crate::command) fn guard_signing(
        &self,
        parent: Parent<'_>,
        zones: &zone::UncheckedZones,
        files: &FileSet,
        thaws: &[ThawRecord],
    ) -> Result<Policied, GuardRefused> {
        let mut found = Policied::default();
        if hooks::passes() {
            return Ok(found);
        }
        let parent = match parent {
            Parent::First => return Ok(found),
            Parent::Unread => None,
            Parent::Known(parent) => Some(parent),
        };
        let root = &self.roots.config.path;
        let protected = self.protected();
        // Nothing says which zones the parent held, so nothing says which of them are gone.
        if parent.is_none() && protected.can_bar() {
            return Err(GuardRefused::Other(CommandError::Invalid(
                ConfigError::invalid(
                    &root.join(crate::ZONES_DIR),
                    "signing",
                    "belongs to a zone that this server can have served signed, and the record of the \
                 generation before does not read, so nothing says whether this change removes it. \
                 This build cannot change a signed zone yet",
                ),
            )));
        }
        for (meta, id) in metas(files.keys()) {
            let same_file = parent.is_some_and(|parent| same_meta(parent, files, meta));
            let zone = zones
                .iter()
                .find(|zone| zone.origin() == Origin::Operator && *zone.id() == id);
            let policy = zone.and_then(|zone| zone.overrides().signing());
            // A stub and a local root are in no set of zones, so their file gives the name.
            let name = match zone {
                Some(zone) => Some(zone.apex().clone()),
                None if same_file => None,
                None => self.name_in(files, meta),
            };
            let cause = name.as_ref().and_then(|name| protected.cause(name));
            let refused = |says: Says| {
                let is_new = parent
                    .is_some_and(|parent| parent.manifest.iter().all(|entry| entry.path != *meta));
                let error = refused(root, &id, name.as_ref(), says.words, is_new);
                Err(says.refuses(error))
            };
            let Some(says) = Says::of(policy.is_some(), cause) else {
                // A file that did not change says no policy, and the same name, for the zone before.
                let before = parent.filter(|_| !same_file);
                if let Some(says) =
                    before.and_then(|parent| self.said_before(&id, parent, &protected))
                {
                    return refused(says);
                }
                continue;
            };
            let unchanged = same_file
                && self.zone_unchanged(parent, files, &id).unwrap_or(false)
                // Another build can fill in another default for the same file.
                && self
                    .served_zone(&id)
                    .is_none_or(|served| served.policy.as_ref() == policy);
            let (Some(policy), Some(name)) = (policy, &name) else {
                match unchanged {
                    true => continue,
                    false => return refused(says),
                }
            };
            let thaws = thaws.iter().any(|thaw| thaw.zone == id.as_str());
            if unchanged && !thaws {
                found.carried.push(id);
                continue;
            }
            let before = parent.map_or(Before::None, |parent| {
                self.named_before(&id, parent, &protected)
            });
            let before = match before {
                Before::None => None,
                Before::Named(old, _) if old.apex == *name => Some((old.policy, old.enabled)),
                Before::Named(old, read) => {
                    // The old name has no zone after this.
                    match Says::of(old.policy.is_some(), protected.cause(&old.apex)) {
                        Some(says) => return refused(says.read(read)),
                        None => None,
                    }
                }
                Before::Unknown => return refused(Says::UNKNOWN),
            };
            let side = |policy, enabled| Side {
                id: &id,
                policy,
                enabled,
                source: None,
            };
            let was = before
                .as_ref()
                .map(|(policy, is_on)| side(policy.as_ref(), *is_on));
            let now = side(Some(policy), zone.is_none_or(Zone::enabled));
            if let Some(Err(refusal)) = transition::judge(was, Some(now), cause, thaws) {
                let error = refusal.error(root, &id, name);
                return Err(says.refuses(error));
            }
            found.changed.push(Changed {
                id,
                before,
                cause,
                thaws,
            });
        }
        // Each zone that the parent holds and the new set does not.
        if let Some(parent) = parent {
            let held = parent.manifest.iter().map(|entry| &entry.path);
            for (_, id) in metas(held).filter(|(meta, _)| !files.contains_key(*meta)) {
                if let Some(says) = self.said_before(&id, parent, &protected) {
                    return Err(says.refuses(refused(root, &id, None, says.words, false)));
                }
            }
        }
        Ok(found)
    }

    /// Whether `files` bring, change or thaw a zone with a signing policy, as
    /// [`Locked::guard_signing`] finds them in the generation of `files` after `current`, where
    /// `thawed` is the zone that thaws. It reads no records, so a change beside the signed zones is
    /// judged once. A file that does not read is no such zone, and the judgment refuses it.
    pub(in crate::command) fn touches_a_signed_zone(
        &self,
        files: &FileSet,
        current: Option<Revision>,
        thawed: Option<&ZoneId>,
    ) -> bool {
        // The first generation signs nothing.
        let Some(current) = current else {
            return false;
        };
        let parent = self.recorded_generation(current).ok().flatten();
        let parent = parent.as_ref();
        metas(files.keys()).any(|(meta, id)| {
            let text = files
                .get(meta)
                .and_then(|(text, _)| std::str::from_utf8(text).ok());
            let read = text
                .map(|text| settings::zones::signing_in(text, &self.roots.config.path.join(meta)));
            let Some(Ok(settings::zones::Declared {
                policy: Some(policy),
                ..
            })) = read
            else {
                return false;
            };
            // The frame of a thaw needs a decision with the same files too.
            let stays = thawed != Some(&id)
                && parent.is_some_and(|parent| same_meta(parent, files, meta))
                && self.zone_unchanged(parent, files, &id).unwrap_or(false)
                && self
                    .served_zone(&id)
                    .is_none_or(|served| served.policy.as_ref() == Some(&policy));
            !stays
        })
    }

    /// The name of the zone whose `zone.toml` is `meta` of `files`, or `None` where it does not
    /// read, which the check of the set refuses.
    fn name_in(&self, files: &FileSet, meta: &Path) -> Option<Name<'static>> {
        let text = std::str::from_utf8(&files.get(meta)?.0).ok()?;
        let read = settings::zones::signing_in(text, &self.roots.config.path.join(meta));
        Some(read.ok()?.apex)
    }

    /// What a refusal says of the zone `id` of `parent`, or `None` where `parent` holds no such zone,
    /// or where the zone was not signed and its name is not protected. Where the file of `parent`
    /// does not read, the set served now gives the name and the policy, and with no such set the
    /// same file of another generation does. A zone of which nothing says the name is refused where some name is
    /// protected.
    fn said_before(
        &self,
        id: &ZoneId,
        parent: &ConfigGeneration,
        protected: &Protected,
    ) -> Option<Says> {
        match self.named_before(id, parent, protected) {
            Before::None => None,
            Before::Unknown => Some(Says::UNKNOWN),
            // Another set or generation gave the name, so this one proves nothing.
            Before::Named(old, read) => {
                Some(Says::of(old.policy.is_some(), protected.cause(&old.apex))?.read(read))
            }
        }
    }

    /// The name and the policy of the zone `id` of `parent`, as [`Locked::said_before`] reads them.
    /// A zone whose file does not read is no zone where no name is protected and nothing is signed.
    fn named_before(
        &self,
        id: &ZoneId,
        parent: &ConfigGeneration,
        protected: &Protected,
    ) -> Before {
        match self.signing_before(parent, id) {
            None => Before::None,
            Some(Ok(before)) => Before::Named(before, true),
            Some(Err(unread)) => {
                tracing::warn!(
                    zone = id.as_str(),
                    problem = unread.problem,
                    "the zone.toml of the zone before does not read, so the set served now or the same file of another generation says whether the zone is signed"
                );
                match self.served_zone(id) {
                    Some(served) => Before::Named(served, false),
                    None if !protected.can_bar() => Before::None,
                    None => match self.said_by_copy(parent, id, unread).named {
                        Ok(named) => Before::Named(named, false),
                        Err(_) => Before::Unknown,
                    },
                }
            }
        }
    }

    /// `zones` with each zone of `carried` as the set served now holds it, the very `Arc`, so a
    /// generation beside a signed zone makes no new version of it. A zone that this process has
    /// stopped, or that the new set stops, is not taken over. Nothing is where no set is served.
    ///
    /// # Errors
    ///
    /// Each refusal of a set, of the set with the zones taken over.
    pub(in crate::command) fn carry_signed(
        &self,
        zones: &Zones,
        carried: &[ZoneId],
    ) -> Result<Option<Zones>, CommandError> {
        if carried.is_empty() {
            return Ok(None);
        }
        let Some(live) = self.live.as_ref() else {
            return Ok(None);
        };
        let served = live.snapshot();
        let runs = |zones: &Zones, id: &ZoneId| {
            zones.iter().any(|zone| {
                zone.origin() == Origin::Operator
                    && zone.id() == id
                    && zone.explicit_stop().is_none()
            })
        };
        let taken: Vec<ZoneId> = carried
            .iter()
            .filter(|id| runs(&served.zones, id) && runs(zones, id))
            .cloned()
            .collect();
        zones
            .with_zones_from(&served.zones, &taken)
            .map(Some)
            .map_err(|error| {
                CommandError::Invalid(ConfigError::invalid(
                    &self.roots.config.path.join(crate::ZONES_DIR),
                    "zones",
                    error.to_string(),
                ))
            })
    }
}

/// Whether `meta` in `files` holds the octets that `parent` records for it.
fn same_meta(parent: &ConfigGeneration, files: &FileSet, meta: &Path) -> bool {
    let recorded = parent.manifest.iter().find(|entry| entry.path == meta);
    match (recorded, files.get(meta)) {
        (Some(entry), Some((bytes, _))) => crate::generation::digest_of(bytes) == entry.digest,
        _ => false,
    }
}

/// Each `zone.toml` of `paths` with the id of its zone.
pub(super) fn metas<'p>(
    paths: impl Iterator<Item = &'p PathBuf>,
) -> impl Iterator<Item = (&'p PathBuf, ZoneId)> {
    paths.filter_map(|path| {
        let mut parts = path.components().map(|part| part.as_os_str());
        let (dir, id, file) = (parts.next()?, parts.next()?, parts.next()?);
        let is_meta = dir == crate::ZONES_DIR && file == settings::zones::META;
        (is_meta && parts.next().is_none())
            .then(|| ZoneId::new(id.to_str()?).ok())
            .flatten()
            .map(|id| (path, id))
    })
}
