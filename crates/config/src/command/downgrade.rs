//! The gate of a weaker channel: a change of the API that weakens how a secondary asks its
//! primaries takes effect only where its request names a strong entity tag of the running
//! revision.
//!
//! A channel has three strengths. Plain DNS is the weakest. TLS or QUIC that the chain of the
//! certificate of a primary checks is stronger. TLS or QUIC that pins check is the strongest. Two
//! sets of pins are of one strength. A change that moves a zone down, from TLS or QUIC to plain
//! DNS, or from pins to the chain, is a weaker change, whatever setting of the change caused it.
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
use settings::zones::{EncryptedSecondaries, Part, Placement};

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

/// The strength of each secondary zone of `files` whose channel is TLS or QUIC, by id, read from
/// its `zone.toml` alone. A zone that the map does not hold is plain. A file that does not read
/// is an error, a `zone.toml` that is not TOML included: the reader of the kind takes such a text
/// for no secondary, which would make it plain.
pub(super) fn strengths_of(
    root: &Path,
    files: &FileSet,
) -> Result<BTreeMap<ZoneId, Strength>, ConfigError> {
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
    Ok(strengths_in(&settings::zones::encrypted_secondaries_in(
        root, &parts,
    )?))
}

/// The strength of each zone of `encrypted`, the encrypted secondaries of a revision.
fn strengths_in(encrypted: &EncryptedSecondaries) -> BTreeMap<ZoneId, Strength> {
    encrypted
        .iter()
        .map(|(id, primaries)| {
            let strength = match primaries.pins().is_empty() {
                true => Strength::Chain,
                false => Strength::Pinned,
            };
            (id.clone(), strength)
        })
        .collect()
}

/// The words of the first zone that `candidate` weakens against `running`, in the order of the
/// ids, or `None` where no zone goes down. `running` is `None` where the running side did not
/// read, which counts as weaker: the gate cannot tell, so it fails closed.
pub(super) fn weakened(
    running: Option<&BTreeMap<ZoneId, Strength>>,
    candidate: &BTreeMap<ZoneId, Strength>,
) -> Option<String> {
    let Some(running) = running else {
        return Some(String::from(
            "the zone files of the running revision do not read, so this change can weaken how a \
             secondary asks its primaries",
        ));
    };
    running.iter().find_map(|(id, before)| {
        let after = candidate.get(id).copied().unwrap_or(Strength::Plain);
        (after < *before).then(|| {
            format!(
                "this change takes zone {id} from {} to {}",
                before.words(),
                after.words()
            )
        })
    })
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
    /// stale tag. It gives the result of its one build of the candidate, which the caller stages or
    /// refuses with, or `None` where it built none.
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
    ) -> Result<Built, CommandError> {
        if !is_zone_change(command) || self.control.answer_of(&command.id, again)?.is_some() {
            return Ok(None);
        }
        let Some(current) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(None);
        };
        let running = self.running_strengths(current.value());
        if running.as_ref().is_some_and(BTreeMap::is_empty) {
            return Ok(None);
        }
        let built = locked.build_set(command, Some(current), now);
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
    fn running_strengths(&self, current: u64) -> Option<BTreeMap<ZoneId, Strength>> {
        if let Some(snapshot) = self
            .live
            .as_ref()
            .map(|live| live.snapshot())
            .filter(|snapshot| snapshot.revision == current)
        {
            return Some(strengths_in(&snapshot.encrypted_secondaries));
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
