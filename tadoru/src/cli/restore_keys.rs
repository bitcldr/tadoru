//! The step of a restore for the key files of the signed zones: what the plan of `config` reads,
//! the lines of it, and the keys put in place under the mark.
//!
//! The generic placement of the files leaves these files to this step, so a key file of the node
//! stays whatever the archive carries.

use std::path::Path;
use std::sync::Arc;

use config::{HeldFacts, RestoreKeys, Roots};
use front::secrets::DnssecFiles;
use state::backup::{PinnedRoot, Staged, StagedSigning};

use super::restore::{Run, restore_step};

/// The line of a preview that stops at the marker of a publication, where the restore has to do
/// with a key file: only the run that finished the publication can look at the slots.
pub(super) const OVER_A_MARKER: &str = "this preview does not say which key files of signed zones \
                                        are placed. Finish the publication first";

/// The plan for the key files, with what puts them in place. A node with none and an archive with
/// none make a plan that does nothing, and open nothing.
pub(super) struct Keys {
    plan: RestoreKeys,
    files: Option<DnssecFiles>,
    /// The hold of the state root, which each open of the key files takes.
    owner: Arc<state::Owner>,
    unproved: Vec<(Vec<u8>, [u8; 32])>,
    /// Whether the archive says that its node had key files and no witness that reads.
    archive_lost: bool,
    /// The revision that the pointer of the node named before this restore placed a file.
    node: state::RanPointer,
}

/// What a restore has to do with key files.
pub(super) struct Concern {
    archive: StagedSigning,
    node: state::RanPointer,
    /// Whether a key file can stand here or in the archive.
    pub(super) keys: bool,
}

/// What a restore of `staged` over `pinned` has to do with key files. `node` is the revision that the
/// pointer of the node named before the restore placed a file.
pub(super) fn concern(pinned: &PinnedRoot, staged: &Staged, node: state::RanPointer) -> Concern {
    let archive = staged.signing();
    let here = pinned.path().join("secrets/dnssec");
    let none = std::fs::symlink_metadata(here)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    Concern {
        keys: !none || !archive.keys.is_empty(),
        archive,
        node,
    }
}

/// The rows of the published serial witness under `state_root` with the mark of a lost history, or
/// `None` where no part reads.
fn published(state_root: &Path) -> Result<Option<(state::WitnessRows, bool)>, String> {
    super::restore_witness::rows_at(state_root).map_err(|error| {
        format!("the published serial witness cannot be read: {error}. The mark stays")
    })
}

/// The word of the hold of an apex, by the key file with which this node last signed its zone.
type WordOf<'a> = dyn Fn(&[u8], Option<&[u8; 32]>) -> state::HoldWord + 'a;

/// What a run again does before it finishes the publication of its archive by the marker that it
/// read, with the plan for the keys: the clean-up of the zones and the sync of each key. The run
/// that left the marker can be one of a build that kept the next signed versions, or can have
/// stopped before a sync. While the marker stands, a step that fails leaves the published file to
/// the next run, which then builds nothing.
pub(super) fn resumed(
    roots: &Roots,
    (pinned, owner): (&PinnedRoot, &Arc<state::Owner>),
    (staged, concern): (&Staged, &Concern),
) -> Result<Keys, String> {
    super::restore_zones::zones_cleaned(pinned)?;
    let keys = Keys::planned(roots, (pinned, owner), (staged, concern), Run::Again)?;
    keys.synced()?;
    Ok(keys)
}

impl Keys {
    /// Look at each slot and at each key file of the archive. It changes nothing, and a preview and
    /// a run call it alike. `concern` is the answer of [`concern`].
    pub(super) fn planned(
        roots: &Roots,
        (pinned, owner): (&PinnedRoot, &Arc<state::Owner>),
        (staged, concern): (&Staged, &Concern),
        run: Run,
    ) -> Result<Self, String> {
        let (archive_lost, node) = (concern.archive.lost, concern.node);
        if !concern.keys {
            return Ok(Self {
                plan: RestoreKeys::NONE,
                files: None,
                owner: Arc::clone(owner),
                unproved: Vec::new(),
                archive_lost,
                node,
            });
        }
        let files = DnssecFiles::of(Arc::clone(owner)).map_err(|error| {
            format!(
                "the key files of the signed zones cannot be opened: {error}. Nothing was replaced"
            )
        })?;
        // No zone takes its id or its apex from a row of the witness.
        let restored = super::restore_witness::put_back_with(roots, staged, &|_| None)?;
        let zones: Vec<_> = restored
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
            .map(|zone| (zone.id().clone(), zone.apex().clone().into_owned()))
            .collect();
        // The check of the archive took each id by the grammar of a zone id.
        let archive = concern
            .archive
            .keys
            .iter()
            .filter_map(|(id, key)| Some((zone::ZoneId::new(id).ok()?, key.clone())))
            .collect();
        let plan = RestoreKeys::plan((&files, pinned.path()), &zones, archive, run.marked())?;
        Ok(Self {
            unproved: plan.unproved(),
            plan,
            files: Some(files),
            owner: Arc::clone(owner),
            archive_lost,
            node,
        })
    }

    pub(super) fn lines(&self, state_root: &Path) -> Vec<String> {
        self.plan.lines(state_root)
    }

    /// Whether a key file or the archive says that a zone was signed. Where neither side has a
    /// witness, the facts of the signing are then lost.
    pub(super) fn known(&self) -> bool {
        self.archive_lost || self.plan.known()
    }

    /// What this restore tells the witness for the signing of the zones, by the manifest of its
    /// archive: a new id, because nothing that a run before decided can act. `word` is
    /// [`Keys::word`] of this plan. No build writes an audit row of the signing yet.
    pub(super) fn signing<'a>(
        &'a self,
        manifest: &state::backup::Manifest,
        word: &'a WordOf<'a>,
    ) -> state::RestoreSigning<'a> {
        state::RestoreSigning {
            id: state::RestoreId::random(),
            keeps_ledger: !super::restore::carries_ledger(manifest),
            word,
            unproved: &self.unproved,
            ran: state::RanBefore {
                node: self.node,
                // The check of the archive held its pointer to the revision of its manifest.
                archive: state::RanPointer::At(Some(manifest.revision.value())),
            },
        }
    }

    /// `manager` with the key files of this node, for what a start here does.
    pub(super) fn given(&self, manager: config::ConfigManager) -> config::ConfigManager {
        config::with_key_files(manager, DnssecFiles::opener(Arc::clone(&self.owner)))
    }

    /// The pointer of the node from before this restore, for the mark.
    pub(super) fn node(&self) -> state::RanPointer {
        self.node
    }

    pub(super) fn word(&self, apex: &[u8], own: Option<&[u8; 32]>) -> state::HoldWord {
        self.plan.word(apex, own)
    }

    /// How a person ends each hold that stands after the restore of `restored`, and what `accept` does
    /// for a signed zone.
    pub(super) fn hold_lines(
        &self,
        preflight: &config::WitnessPreflight,
        restored: &settings::Unserved,
        state_root: &Path,
    ) -> Vec<String> {
        let mut lines: Vec<String> = preflight.signed_line(restored).into_iter().collect();
        if let Some(signing) = &preflight.signing {
            let facts = |apex: &[u8]| HeldFacts::after(preflight, apex);
            lines.extend(self.steps(&signing.held, &facts, restored, state_root));
        }
        lines
    }

    /// The lines of the slots and of the holds of a published state file under the state root of
    /// `roots`, on which a run ends the restore of `staged`: the run that published it stopped, and
    /// a preview over its marker does not have them.
    pub(super) fn published_lines(
        &self,
        roots: &Roots,
        staged: &Staged,
    ) -> Result<Vec<String>, String> {
        let state_root = &roots.state.path;
        let mut lines = self.lines(state_root);
        let Some((rows, lost)) = published(state_root)? else {
            return Ok(lines);
        };
        if rows.signing.holds.is_empty() {
            return Ok(lines);
        }
        let facts = |apex: &[u8]| HeldFacts::published(&rows, lost, apex);
        let restored = super::restore_witness::put_back_with(roots, staged, &|_| None)?;
        lines.extend(self.steps(&rows.signing.holds, &facts, &restored, state_root));
        Ok(lines)
    }

    /// The way out of each hold of `held`, where `facts` gives what the witness says of its apex.
    fn steps<'a>(
        &self,
        held: &[state::SigningHold],
        facts: &dyn Fn(&[u8]) -> HeldFacts<'a>,
        restored: &'a settings::Unserved,
        state_root: &Path,
    ) -> Vec<String> {
        if held.is_empty() {
            return Vec::new();
        }
        // A journal that does not read refuses the restore on its own.
        let frozen = zone_store::journal::frozen_zones(state_root).unwrap_or_default();
        let line = |hold: &state::SigningHold| {
            let zone = restored
                .zones
                .iter()
                .find(|zone| zone.apex().wire().eq_ignore_ascii_case(&hold.apex));
            let journal = |zone: &zone::Zone| {
                let (_, journal) = frozen.iter().find(|(id, _)| id == zone.id())?;
                Some(*journal)
            };
            let mut facts = facts(&hold.apex);
            facts.zone = zone.map(|zone| (zone, journal(zone)));
            self.plan.steps(&hold.apex, &facts, state_root)
        };
        held.iter().map(line).collect()
    }

    /// Whether the published state file under `state_root` still fits the slots, so the run can end
    /// the restore on it. A plan with no key counts too: the directory of the keys can have gone
    /// since then, and a published hold then names a key that is not there.
    pub(super) fn fits(&self, state_root: &Path) -> Result<bool, String> {
        let rows = published(state_root)?;
        Ok(rows.map_or(!self.known(), |(rows, _)| self.plan.fits(&rows.signing)))
    }

    /// Sync each key that counts, where no key waits for its place: a run over the marker of a
    /// publication places none, and builds again where one waits.
    pub(super) fn synced(&self) -> Result<(), String> {
        match self.plan.waits() {
            true => Ok(()),
            false => self.placed(),
        }
    }

    /// Put each key of the plan into its empty slot, and sync each key that counts.
    pub(super) fn placed(&self) -> Result<(), String> {
        let Some(files) = &self.files else {
            return Ok(());
        };
        match self.plan.place(files, &mut restore_step)? {
            0 => {}
            1 => println!("restored the key file of 1 signed zone"),
            placed => println!("restored the key files of {placed} signed zones"),
        }
        Ok(())
    }
}
