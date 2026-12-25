//! The gate of a weaker channel: a change of the API that weakens how a secondary asks its
//! primaries takes effect only where its request names a strong entity tag of the running
//! revision.
//!
//! A channel has three strengths. Plain DNS is the weakest. TLS or QUIC that the chain of the
//! certificate of a primary checks is stronger. TLS or QUIC that pins check is the strongest. Two
//! sets of pins are of one strength. A change that moves a zone down, from TLS or QUIC to plain
//! DNS, or from pins to the chain, is a weaker change, whatever setting of the change caused it.
//!
//! A secondary catalog zone has routes too: the channel that a member gets from the tables of the
//! catalog, by the groups that it carries. A route is the first profile of the file whose name is
//! a group of the member, else `[member]`, which takes the catalog's own list where it writes none.
//! A change that weakens a route is weaker too, a catalog with no member and one that is off
//! included, so a later member never takes a weaker channel that no tag allowed. The gate compares
//! the route of each set of groups that can tell two revisions apart: no group, each name of a
//! profile of either revision, and each pair of such names. A set of more names has the first
//! profile of one of its pairs in each revision, so the pairs cover it.
//!
//! The gate runs under the write lock of the applier, before the change is recorded and before the
//! check of a stale tag, so a weaker change with no strong tag records nothing, and the same change
//! with the same key and a current tag is judged again. It reads the `zone.toml` files of both
//! sides, and runs no judge. It builds the candidate once, and the save or the dry run takes that
//! result, a refusal of the build included, so no second build can differ from the one it checked.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tadoru_core::Revision;

use zone::ZoneId;

use super::{Command, CommandError, ConfigManager, Locked, NextSet, Payload, hooks};
use crate::generation::FileSet;
use settings::error::ConfigError;
use settings::zones::{
    EncryptedSecondaries, MemberSettings, Part, Placement, PrimaryChannel, SecondaryCatalog,
};
use zone::catalog::GroupValue;

/// What the gate built for the save or the dry run: the result of its one build of the candidate,
/// a refusal of the build included, or `None` where it built none. The caller takes it in place of
/// a build of its own.
pub(super) type Built = Option<Result<NextSet, CommandError>>;

/// How strongly a secondary zone checks its primaries, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Strength {
    /// Plain DNS, or no secondary at all.
    Plain,
    /// TLS or QUIC, with the primary checked by the chain of its certificate.
    Chain,
    /// TLS or QUIC, with the primary checked by a pin of its key.
    Pinned,
}

impl Strength {
    /// The words of the strength in a refusal.
    fn words(self) -> &'static str {
        match self {
            Self::Plain => "plain DNS",
            Self::Chain => "TLS or QUIC checked by the chain of a certificate",
            Self::Pinned => "TLS or QUIC checked by pins",
        }
    }
}

impl Strength {
    /// The strength of `channel`.
    fn of(channel: &PrimaryChannel) -> Self {
        match channel.encrypted() {
            None => Self::Plain,
            Some(encrypted) if encrypted.pins().is_empty() => Self::Chain,
            Some(_) => Self::Pinned,
        }
    }
}

/// The strengths of one revision: each secondary zone whose channel in force is TLS or QUIC, and
/// the routes of each secondary catalog zone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Strengths {
    zones: BTreeMap<ZoneId, Strength>,
    routes: BTreeMap<ZoneId, Routes>,
}

impl Strengths {
    /// Whether nothing of the revision is stronger than plain DNS, so no change can be weaker.
    fn plain(&self) -> bool {
        self.zones.is_empty() && self.routes.values().all(Routes::plain)
    }
}

/// The routes of one secondary catalog zone: the strength of `[member]`, and each profile in the
/// order of the file, with its `take` and the strength of its own list where it writes one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Routes {
    member: Strength,
    profiles: Vec<(GroupValue, bool, Option<Strength>)>,
}

impl Routes {
    fn of(catalog: &SecondaryCatalog) -> Self {
        let own = |settings: &MemberSettings| {
            settings
                .primaries()
                .map(|_| Strength::of(settings.channel()))
        };
        Self {
            // `[member]` with no list gives the catalog's own primaries.
            member: own(catalog.member()).unwrap_or_else(|| Strength::of(catalog.channel())),
            profiles: catalog
                .groups()
                .iter()
                .map(|profile| {
                    (
                        profile.name().clone(),
                        profile.take(),
                        own(profile.settings()),
                    )
                })
                .collect(),
        }
    }

    fn plain(&self) -> bool {
        self.member == Strength::Plain
            && self
                .profiles
                .iter()
                .all(|(_, _, strength)| strength.is_none_or(|strength| strength == Strength::Plain))
    }

    /// The strength of a member that carries the groups `selector`, or `None` where its first
    /// profile makes no member.
    fn route(&self, selector: &[&GroupValue]) -> Option<Strength> {
        match self
            .profiles
            .iter()
            .find(|(name, _, _)| selector.contains(&name))
        {
            Some((_, false, _)) => None,
            Some((_, true, Some(strength))) => Some(*strength),
            Some((_, true, None)) | None => Some(self.member),
        }
    }
}

/// The strengths of `files`, read through the set: each secondary zone whose channel in force is
/// TLS or QUIC, a member by the place of its primaries, and the routes of each secondary catalog
/// zone. A file that does not read is an error, a `zone.toml` that is not TOML included: the
/// reader of the kind takes such a text for no secondary, which would make it plain.
pub(super) fn strengths_of(root: &Path, files: &FileSet) -> Result<Strengths, ConfigError> {
    let mut parts = BTreeMap::new();
    for (path, (contents, _)) in files {
        let placed = settings::zones::placement_of(path)?;
        if !matches!(placed, Placement::Part(_, Part::Meta)) {
            continue;
        }
        let text = std::str::from_utf8(contents).map_err(|_| {
            ConfigError::invalid(
                &root.join(path),
                "content",
                "is not text, so it cannot be a configuration file",
            )
        })?;
        toml::from_str::<toml::Table>(text)
            .map_err(|error| ConfigError::unparsable(&root.join(path), &error, text))?;
        settings::zones::put(&placed, text, &mut parts);
    }
    Ok(strengths_in(
        &settings::zones::encrypted_secondaries_in(root, &parts)?,
        &settings::zones::secondary_catalogs_in(root, &parts)?,
    ))
}

/// The strengths of `encrypted`, the encrypted secondaries of a revision, and of the routes of
/// `catalogs`, its secondary catalog zones.
fn strengths_in(
    encrypted: &EncryptedSecondaries,
    catalogs: &BTreeMap<ZoneId, SecondaryCatalog>,
) -> Strengths {
    Strengths {
        zones: encrypted
            .iter()
            .map(|(id, primaries)| {
                let strength = match primaries.pins().is_empty() {
                    true => Strength::Chain,
                    false => Strength::Pinned,
                };
                (id.clone(), strength)
            })
            .collect(),
        routes: catalogs
            .iter()
            .map(|(id, catalog)| (id.clone(), Routes::of(catalog)))
            .collect(),
    }
}

/// The words of the first zone, then the first route of a catalog, that `candidate` weakens
/// against `running`, in the order of the ids, or `None` where nothing goes down. `running` is
/// `None` where the running side did not read, which counts as weaker: the gate cannot tell, so
/// it fails closed.
pub(super) fn weakened(running: Option<&Strengths>, candidate: &Strengths) -> Option<String> {
    let Some(running) = running else {
        return Some(String::from(
            "the zone files of the running revision do not read, so this change can weaken how a \
             secondary asks its primaries",
        ));
    };
    let zone = running.zones.iter().find_map(|(id, before)| {
        let after = candidate.zones.get(id).copied().unwrap_or(Strength::Plain);
        (after < *before).then(|| {
            format!(
                "this change takes zone {id} from {} to {}",
                before.words(),
                after.words()
            )
        })
    });
    zone.or_else(|| {
        running.routes.iter().find_map(|(id, before)| {
            let after = candidate.routes.get(id)?;
            weaker_route(id, before, after)
        })
    })
}

/// The words of the first set of groups whose route `after` weakens against `before`, for the
/// catalog `id`: no group, then each name of a profile of either side, then each pair of names. A
/// route that `before` skips makes no member there, so it is not compared.
fn weaker_route(id: &ZoneId, before: &Routes, after: &Routes) -> Option<String> {
    let mut names: Vec<&GroupValue> = Vec::new();
    for (name, _, _) in before.profiles.iter().chain(&after.profiles) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let selectors = std::iter::once(Vec::new())
        .chain(names.iter().map(|name| vec![*name]))
        .chain(names.iter().enumerate().flat_map(|(at, first)| {
            names[at + 1..]
                .iter()
                .map(move |second| vec![*first, *second])
        }));
    for selector in selectors {
        let (Some(was), Some(is)) = (before.route(&selector), after.route(&selector)) else {
            continue;
        };
        if is < was {
            let members = match selector.as_slice() {
                [] => String::from("the members of no profile"),
                [one] => format!("the members of the group {:?}", one.as_str()),
                [one, two, ..] => format!(
                    "the members of the groups {:?} and {:?}",
                    one.as_str(),
                    two.as_str()
                ),
            };
            return Some(format!(
                "this change takes {members} of the secondary catalog zone {id} from {} to {}",
                was.words(),
                is.words()
            ));
        }
    }
    None
}

/// Whether `command` is a change of the settings of the `zone.toml` of a zone through the API: a
/// `Set` or an `Unset` of such a file, alone or in a batch, as `PATCH /api/zones/{id}` sends it.
/// The other entries of the API that change a zone, a rollback, a release, a delete and a convert,
/// and the command line, take no gate.
pub(super) fn is_zone_change(command: &Command) -> bool {
    fn of_zone(payload: &Payload) -> bool {
        match payload {
            Payload::Set { path, .. } | Payload::Unset { path, .. } => matches!(
                settings::zones::placement_of(path),
                Ok(Placement::Part(_, Part::Meta))
            ),
            Payload::Batch(payloads) => !payloads.is_empty() && payloads.iter().all(of_zone),
            _ => false,
        }
    }
    matches!(command.origin, tadoru_core::ChangeOrigin::Api { .. }) && of_zone(&command.payload)
}

/// Whether the request of `command` named a strong entity tag. Whether that tag is the tag of the
/// running revision is the check of a stale tag, which comes after the gate.
fn confirmed(command: &Command) -> bool {
    command
        .revision
        .as_ref()
        .is_some_and(|against| against.named_strong)
}

impl ConfigManager {
    /// The gate of a weaker channel, under the write lock that `locked` holds, for a save and for
    /// a dry run of `command`. It runs before the change is recorded and before the check of a
    /// stale tag. It gives the result of the one build of the candidate, which the caller stages or
    /// refuses with, or `None` where there is none. `asked` is the build of the check of the rights,
    /// where that made one, and this builds no second one.
    ///
    /// - A command that is no change of the settings of a zone, or a repeat of a recorded id,
    ///   passes with no build. The repeat gets its first answer from the ledger.
    /// - Where the running revision holds no secondary over TLS or QUIC, no change can be weaker,
    ///   and it reads no file.
    /// - A candidate that does not build, or whose zone files do not read, passes with that
    ///   refusal, and the save refuses with it after the record and the check of a stale tag, as
    ///   before. So a read that fails for the gate and works a moment later stages nothing that the
    ///   gate did not check.
    /// - A weaker candidate with no strong tag is [`CommandError::Downgrade`]. With a strong tag it
    ///   goes on, and a stale tag is refused after it as before.
    pub(super) fn downgrade_gate(
        &self,
        locked: &Locked<'_>,
        command: &Command,
        again: tadoru_core::Again,
        now: i64,
        asked: Built,
    ) -> Result<Built, CommandError> {
        if !is_zone_change(command) || self.control.answer_of(&command.id, again)?.is_some() {
            return Ok(asked);
        }
        let Some(current) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(asked);
        };
        let running = self.running_strengths(current.value());
        if running.as_ref().is_some_and(Strengths::plain) {
            return Ok(asked);
        }
        let built = match asked {
            Some(built) => built,
            None => locked.build_set(command, Some(current), now),
        };
        let Ok(next) = &built else {
            return Ok(Some(built));
        };
        let candidate = match strengths_of(&self.roots.config.path, &next.files) {
            Ok(candidate) => candidate,
            Err(error) => return Ok(Some(Err(CommandError::Invalid(error)))),
        };
        match weakened(running.as_ref(), &candidate) {
            Some(what) if !confirmed(command) => Err(CommandError::Downgrade { what }),
            _ => Ok(Some(built)),
        }
    }

    /// The strength of each encrypted secondary of the running revision `current`, or `None` where
    /// that side does not read. The live snapshot answers where it is of that revision, and no
    /// file is read. Else each `zone.toml` that the record of the revision names is read alone and
    /// held to its recorded digest, as the test of a change that is already running reads a file,
    /// and no other file of the set is read.
    fn running_strengths(&self, current: u64) -> Option<Strengths> {
        if let Some(snapshot) = self
            .live
            .as_ref()
            .map(|live| live.snapshot())
            .filter(|snapshot| snapshot.revision == current)
        {
            return Some(strengths_in(
                &snapshot.encrypted_secondaries,
                &snapshot.secondary_catalogs,
            ));
        }
        let generation = self
            .recorded_generation(Revision::new(current))
            .ok()
            .flatten()?;
        let source = self.generations.directory(Revision::new(current));
        let mut metas = FileSet::new();
        for entry in &generation.manifest {
            let path: PathBuf = entry.path.components().collect();
            let meta = matches!(
                settings::zones::placement_of(&path),
                Ok(Placement::Part(_, Part::Meta))
            );
            if !meta || crate::watcher::skipped(&path).is_some() {
                continue;
            }
            let read = super::read_recorded(&source, entry);
            hooks::gate_read(&path);
            let contents = read.ok()?;
            let scope = super::scope_of(&path);
            metas.insert(path, (contents, scope));
        }
        strengths_of(&self.roots.config.path, &metas).ok()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "downgrade_tests.rs"]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "downgrade_routes_tests.rs"]
mod routes_tests;
