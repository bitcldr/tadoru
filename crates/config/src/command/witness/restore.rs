//! The serial witness of a restore.
//!
//! A restore meets the witness twice, both before its mark `restore-unfinished`, so each refusal
//! comes while nothing is replaced. The preflight ([`WitnessRestore::preflight_on`]) settles the
//! audit rows of the copy of the ledger of the node and runs the preview of the merge. The merge
//! into the build of the state file ([`WitnessRestore::merge_built`]) settles the open entries of
//! the built part by the audit rows of the node, settles the ledger that the restore puts in place,
//! opens the witness of the build, merges the copy of the archive, and writes the mark
//! `witness_since` where a store stands. The order of the settles is this: the ledger of the node
//! first, then the ledger that the restore puts in place, then the open entries of the copy inside
//! the merge.
//!
//! Neither step logs: a restore is a command, with no log of its own, so it prints the lines that
//! [`restore_settle_line`] gives.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use state::{
    ControlStore, DecisionSide, EndedDecision, HoldWord, MergeKind, MergedRow, RestoreSigning,
    RestoredSigning, SerialWitness, SettledCommand, StoreError, WitnessContent, WitnessFound,
    WitnessHere, WitnessMerge,
};

use super::hooks;
use super::lines::{Settler, apex_shown, content_words, settle_line};
use super::way_out::{NO_ACCEPT_FOR_SIGNED, PrintedCommand};
use crate::command::signing::guard::{Candidate, Protected};

/// Why the serial witness refused a restore, with the way out of each. A refusal of the preflight
/// of a first run comes before the mark of the restore, so nothing was replaced.
#[derive(Debug, thiserror::Error)]
pub enum WitnessRestoreError {
    /// The witness of this node, or the copy of the archive, cannot be read or written for a
    /// cause that the error names.
    #[error("{0}")]
    Store(StoreError),
    /// A settle of an audited command failed. Each settle that stands is in the refusal, and the
    /// next run or start settles the rest.
    #[error(
        "the restore could not settle the commands of the serial witness that did not finish: \
         {0}. Run the same archive again"
    )]
    Settle(StoreError),
    /// The merge of the copy refuses, with the way out of its cause.
    #[error("{}", merge_refusal(.0))]
    Merge(StoreError),
    /// The dry run could not write its scratch copies of the stores, such as on a full staging
    /// disk. The run with `--yes` makes no such copy, so this is no refusal of it.
    #[error(
        "the dry run could not write its scratch copies in the staging directory, a folder in \
         the state root that the restore removes ({0}). It judged neither the serial witness nor \
         the frozen journals here, and the run with --yes makes no such copies. Free space on the \
         disk of the state root to see what --yes does"
    )]
    Scratch(StoreError),
}

impl WitnessRestoreError {
    /// This refusal of a dry run with each path under a scratch directory of `places` named at the
    /// directory that it copies, so a refusal names the files of the node and not the copies.
    fn shown_at(self, places: &[(&Path, &Path)]) -> Self {
        let named = |text: String| {
            places.iter().fold(text, |text, (scratch, real)| {
                text.replace(&scratch.display().to_string(), &real.display().to_string())
            })
        };
        let at_scratch = |error: &StoreError| {
            let text = error.to_string();
            places
                .iter()
                .any(|(scratch, _)| text.contains(&scratch.display().to_string()))
        };
        let restated = |error: StoreError| StoreError::Failed {
            operation: "the dry run of the serial witness of the restore",
            problem: named(error.to_string()),
        };
        match self {
            Self::Store(error) if at_scratch(&error) => Self::Store(restated(error)),
            Self::Settle(error) if at_scratch(&error) => Self::Settle(restated(error)),
            Self::Merge(error) if at_scratch(&error) => Self::Merge(restated(error)),
            Self::Scratch(error) if at_scratch(&error) => Self::Scratch(restated(error)),
            other => other,
        }
    }
}

/// A refusal of the witness of a restore, with each settle that it wrote before the refusal: a
/// settle stands, and nothing else names it, so the restore prints its line.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct WitnessRestoreRefused {
    pub settled: Vec<SettledCommand>,
    pub error: WitnessRestoreError,
    /// Whether the dry run refused ([`WitnessRestore::dry_run`]): its settles were written on the
    /// scratch copies alone, so they are what the run would settle.
    pub dry_run: bool,
    /// Whether the dry run had made and opened its copy of the ledger of this node, in `here` of
    /// its scratch directory, when its preflight refused. A check that reads that ledger, such as
    /// the one of the stub zones, can then read the copy. A refusal of the names of the witness,
    /// of a copy and of the scratch directory comes before it, and leaves this `false`.
    pub copied: bool,
}

impl WitnessRestoreRefused {
    /// The lines that a restore prints of the refusal: each settle, as what the run would settle
    /// where the dry run refused, and then the refusal with its way out.
    pub fn lines(&self) -> Vec<String> {
        let by = match self.dry_run {
            true => Settler::DryRun,
            false => Settler::Restore,
        };
        let mut lines: Vec<String> = self
            .settled
            .iter()
            .map(|settled| settle_line(by, settled))
            .collect();
        lines.push(self.error.to_string());
        lines
    }
}

/// The text of a refusal of the merge, with its way out.
fn merge_refusal(error: &StoreError) -> String {
    match error {
        StoreError::WitnessFull { rows, limit } => format!(
            "the serial witness would hold {rows} apexes after the restore, {} over its limit of \
             {limit}, so the restore merges nothing. Stop the server, and run `tadoru zone \
             witness reset <apex>` for the apexes that no secondary follows any more, then \
             restore again",
            rows.saturating_sub(*limit)
        ),
        StoreError::WitnessCommandConflict { command } => format!(
            "the archive and the serial witness here each hold command {command} with another \
             intent, so one id names two commands, and the restore merges nothing. Restore \
             another archive"
        ),
        StoreError::WitnessAppliedFull { entries, limit } => format!(
            "a restore would leave {entries} entries of audited commands in the serial witness, \
             past the {limit} that a restore fills, and merges nothing. An entry goes 30 days \
             after its command settles: restore again after that, or restore another archive"
        ),
        StoreError::WitnessCommandOpen { command } => format!(
            "the entry of command {command} of the serial witness is open, so the restore merges \
             nothing. Run the same archive again, which settles it first"
        ),
        // Each of these names its own way out: a reset of the local row, another archive, or the
        // earliest deadline of the quarantine.
        error => error.to_string(),
    }
}

/// What stands of the witness of this node, as the preflight read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessHereKind {
    /// A store that reads, with the mark of a lost history or not.
    Own { lost: bool },
    /// A lost witness, which the merge makes again with the mark of a lost history.
    Lost,
    /// Neither the mark nor a store.
    Absent,
}

/// A row of the witness as the revision of a restore judges against it: the merged row, or the
/// row of the node where the copy does not name its apex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredRow {
    pub content: WitnessContent,
    /// The mark of a spent history.
    pub spent_at: Option<UnixSeconds>,
}

/// What the preflight of a restore found and would do.
#[derive(Debug)]
pub struct WitnessPreflight {
    pub here: WitnessHereKind,
    /// Each settle that the preflight wrote, for its line.
    pub settled: Vec<SettledCommand>,
    /// The preview of the merge, where the archive carries a copy.
    pub merge: Option<WitnessMerge>,
    /// What the restore does with the holds and the decisions of the signing, where it leaves a
    /// witness.
    pub signing: Option<RestoredSigning>,
    /// Whether the restore leaves a witness: a store stands, or the merge makes one.
    pub witnessed: bool,
    /// Whether the witness after the restore holds the mark of a lost history.
    pub lost: bool,
    /// Why the witness of this node is lost, where it is: a file that does not read, a lone log,
    /// or the mark with no store.
    pub lost_cause: Option<String>,
    /// Each row after the restore that reads, by its apex in lowercased wire form.
    pub rows: BTreeMap<Vec<u8>, RestoredRow>,
    /// Each row after the restore past the bound, by its apex: its first serial and its serial.
    pub past_bound: BTreeMap<Vec<u8>, (Serial, Serial)>,
    /// Whether it ran on scratch copies of the stores, as a dry run does
    /// ([`WitnessRestore::dry_run`]), so its settles are what the run would settle.
    pub dry_run: bool,
}

impl WitnessPreflight {
    /// Take a witness of the node that reads as one with the mark of a lost history where
    /// `unknown` says that the node mark did not read, which counts as a witness that existed.
    fn marked_unknown(&mut self, unknown: bool) {
        if unknown && self.here == (WitnessHereKind::Own { lost: false }) {
            self.here = WitnessHereKind::Own { lost: true };
            self.lost = true;
        }
    }

    /// Whether the restore leaves a hold of the signed zone at `apex`.
    fn holds(&self, apex: &[u8]) -> bool {
        let signing = self.signing.as_ref();
        signing.is_some_and(|signing| signing.held.iter().any(|hold| hold.apex == apex))
    }

    /// The line that a restore of `restored` adds where a lost history stops each zone with no row and
    /// one of them is signed.
    pub fn signed_line(&self, restored: &settings::Unserved) -> Option<String> {
        let stops = |zone: &zone::Zone| {
            let apex = super::apex_of(zone);
            let signed = Candidate::Zone(zone).is_signed() || self.holds(&apex);
            signed && !self.rows.contains_key(&apex) && !self.past_bound.contains_key(&apex)
        };
        let told = self.witnessed && self.lost && restored.zones.iter().any(stops);
        told.then(|| String::from(NO_ACCEPT_FOR_SIGNED))
    }

    /// The row of the apex `apex` after the restore, as the judgment reads it, for the build of a
    /// catalog zone of the revision that the restore puts back ([`settings::zones::Rows`]). `None`
    /// where the apex has no row there, or a row past the bound.
    pub fn witnessed(&self, apex: &dns_proto::Name<'_>) -> Option<zone::Witnessed> {
        self.witnessed_at(&super::apex_key(apex))
    }

    /// [`Self::witnessed`] by the apex in lowercased wire form.
    pub(super) fn witnessed_at(&self, apex: &[u8]) -> Option<zone::Witnessed> {
        let content = &self.rows.get(apex)?.content;
        let state = match content.state {
            state::WitnessState::Served => zone::RowState::Served,
            state::WitnessState::Fenced => zone::RowState::Fenced,
        };
        zone::Witnessed::new(
            content.first,
            content.serial,
            content.digest.map(zone::ContentDigest::new),
            content.digest_version,
            state,
        )
        .ok()
    }
}

/// What the merge of a restore did.
#[derive(Debug)]
pub struct WitnessRestored {
    /// What the open found, or `None` where no store stands and the restore made none.
    pub found: Option<WitnessFound>,
    /// Each settle of the restored ledger and of the merge, for its line.
    pub settled: Vec<SettledCommand>,
    /// The merge, where the archive carries a copy.
    pub merge: Option<WitnessMerge>,
    /// What the restore did with the holds and the decisions of the signing, where a store stands.
    pub signing: Option<RestoredSigning>,
    /// What the preflight says of the signed zones ([`WitnessPreflight::signed_line`]), which the
    /// caller puts here, because the merge does not read the restored revision.
    pub signed_line: Option<String>,
    /// Whether the restore wrote the mark `witness_since` into the restored ledger, or found it.
    pub marked: bool,
}

/// The witness of a restore: the state root whose witness it reads, the ledger that stands there,
/// the copy of the archive where it carries one, and the time.
pub struct WitnessRestore<'a> {
    pub state_root: &'a Path,
    pub ledger: &'a ControlStore,
    pub copy: Option<&'a SerialWitness>,
    /// The id of the restore, and the key file that each held zone gets.
    pub signing: RestoreSigning<'a>,
    pub now: UnixSeconds,
}

impl WitnessRestore<'_> {
    /// The preflight of a run, on what the run read of the witness of the node, `here`, from a
    /// copy of the state file, with `self.ledger` the copy of the ledger of the node: it changes
    /// no file of the node. `unknown` says that the node mark did not read, which counts as a
    /// witness that existed, so a part that reads comes back with the mark of a lost history.
    ///
    /// A run again after a stop under the mark settles no audit row of the copy of the ledger of
    /// the node as `unknown`. Before the files go in, that copy is of the ledger of the node, whose
    /// rows are the evidence of the node. After them, it is of the ledger that the first run put
    /// in, whose rows at `received` the merge of that run settled `unknown` before it went in, so
    /// no row of the archive reads as evidence. The settle of the rows at `received` of the ledger
    /// that the restore puts in place runs in the merge into the build.
    ///
    /// # Errors
    ///
    /// [`WitnessRestoreRefused`], with each settle that the preflight wrote before the refusal:
    /// [`WitnessRestoreError::Merge`] for each refusal of the merge,
    /// [`WitnessRestoreError::Settle`] for a settle that failed, and
    /// [`WitnessRestoreError::Store`] for a witness that cannot be read for a cause that is no
    /// damage.
    pub fn preflight_on(
        &self,
        staged: &ControlStore,
        here: WitnessHere,
        unknown: bool,
        scratch: &Path,
    ) -> Result<WitnessPreflight, WitnessRestoreRefused> {
        let mut settled = Vec::new();
        match self.preflight_into(staged, false, scratch, &mut settled, Some(here)) {
            Ok(mut preflight) => {
                preflight.settled = settled;
                preflight.marked_unknown(unknown);
                Ok(preflight)
            }
            Err(error) => Err(WitnessRestoreRefused {
                settled,
                error,
                dry_run: false,
                copied: false,
            }),
        }
    }

    /// The merge of a run before its mark, into the build of the state file under
    /// `self.state_root`, with `self.ledger` the ledger that the restore puts in place: the open
    /// entries of the built part settle by the audit rows of `node`, the copy of the ledger of the
    /// node, and the prunes run. Then it settles the rows at `received` of `self.ledger` as
    /// `unknown`, opens the part of the build with no make ([`SerialWitness::open_at_restore`]),
    /// merges the copy, and writes the mark `witness_since` where a part stands. Where no part
    /// stands, which the build leaves where the node had no witness and the archive no copy, it
    /// changes nothing of the witness. No file of the node changes, so a refusal leaves the node as
    /// it was.
    ///
    /// # Errors
    ///
    /// As [`WitnessRestore::preflight_on`], with each settle that the merge wrote.
    pub fn merge_built(
        &self,
        node: &ControlStore,
    ) -> Result<WitnessRestored, WitnessRestoreRefused> {
        let mut settled = Vec::new();
        let built = |settled: &mut Vec<SettledCommand>| {
            let store_error = WitnessRestoreError::Store;
            let now = self.now;
            if let Some(store) =
                SerialWitness::open_at_restore(self.state_root).map_err(store_error)?
            {
                hooks::fault(Step::Settle).map_err(WitnessRestoreError::Settle)?;
                state::settle_witness_commands_into(node, &store, now, settled)
                    .map_err(WitnessRestoreError::Settle)?;
                hooks::fault(Step::PruneApplied).map_err(store_error)?;
                store.prune_applied(now).map_err(store_error)?;
                hooks::fault(Step::PruneQuarantine).map_err(store_error)?;
                store.prune_quarantine(now).map_err(store_error)?;
            }
            self.merge_into(settled)
        };
        match built(&mut settled) {
            Ok(mut restored) => {
                restored.settled = settled;
                Ok(restored)
            }
            Err(error) => Err(WitnessRestoreRefused {
                settled,
                error,
                dry_run: false,
                copied: false,
            }),
        }
    }

    fn preflight_into(
        &self,
        staged: &ControlStore,
        rerun: bool,
        scratch: &Path,
        settled: &mut Vec<SettledCommand>,
        here: Option<WitnessHere>,
    ) -> Result<WitnessPreflight, WitnessRestoreError> {
        let store_error = WitnessRestoreError::Store;
        if rerun {
            settled.extend(
                state::settle_restored_witness_commands(self.ledger, self.now)
                    .map_err(WitnessRestoreError::Settle)?,
            );
        }
        let here = match here {
            Some(here) => here,
            None => {
                SerialWitness::read_at_restore(self.state_root, self.ledger).map_err(store_error)?
            }
        };
        let mut preflight = WitnessPreflight {
            here: WitnessHereKind::Absent,
            settled: Vec::new(),
            merge: None,
            signing: None,
            witnessed: true,
            lost: true,
            lost_cause: None,
            rows: BTreeMap::new(),
            past_bound: BTreeMap::new(),
            dry_run: false,
        };
        let scratch_store;
        let target = match &here {
            WitnessHere::Store { store, rows } => {
                hooks::fault(Step::Settle).map_err(WitnessRestoreError::Settle)?;
                state::settle_witness_commands_into(self.ledger, store, self.now, settled)
                    .map_err(WitnessRestoreError::Settle)?;
                hooks::fault(Step::PruneApplied).map_err(store_error)?;
                store.prune_applied(self.now).map_err(store_error)?;
                hooks::fault(Step::PruneQuarantine).map_err(store_error)?;
                store.prune_quarantine(self.now).map_err(store_error)?;
                let lost = store.file().map_err(store_error)?.history_lost.is_some();
                preflight.here = WitnessHereKind::Own { lost };
                preflight.lost = lost;
                for row in &rows.rows {
                    preflight.rows.insert(
                        row.apex.clone(),
                        RestoredRow {
                            content: row.content(),
                            spent_at: row.spent_at,
                        },
                    );
                }
                for row in &rows.past_bound {
                    preflight
                        .past_bound
                        .insert(row.apex.clone(), (row.first, row.serial));
                }
                Some(&**store)
            }
            WitnessHere::Lost { problem } => {
                // The ledger that the restore puts in place must say that a witness existed, or the
                // merge reads no mark and no store as a first start, and the lost history of this
                // node is forgotten.
                staged.mark_witness_since(self.now).map_err(store_error)?;
                preflight.here = WitnessHereKind::Lost;
                preflight.lost_cause = Some(problem.clone());
                None
            }
            WitnessHere::Absent => {
                // With no copy, the restore makes a store only where the restored ledger says that
                // a witness existed: then it is lost.
                preflight.witnessed =
                    self.copy.is_some() || staged.witness_since().map_err(store_error)?.is_some();
                preflight.lost = preflight.witnessed;
                None
            }
        };
        // With no copy, the restore still holds the zones of this node that were served signed.
        if self.copy.is_none() && !preflight.witnessed {
            return Ok(preflight);
        }
        let target = match target {
            Some(store) => store,
            None => {
                scratch_store = SerialWitness::lost_scratch(
                    scratch,
                    self.now,
                    preflight.here == WitnessHereKind::Lost,
                )
                .map_err(store_error)?;
                &scratch_store
            }
        };
        let Some(copy) = self.copy else {
            preflight.signing = Some(
                target
                    .preview_restore_signing(&self.signing, self.now)
                    .map_err(WitnessRestoreError::Merge)?,
            );
            return Ok(preflight);
        };
        let merge = target
            .preview_merge(copy, staged, &self.signing, self.now)
            .map_err(WitnessRestoreError::Merge)?;
        preflight.signing = Some(merge.signing.clone());
        preflight.lost |= merge.marked_lost;
        for row in &merge.rows {
            preflight.past_bound.remove(&row.apex);
            preflight.rows.insert(
                row.apex.clone(),
                RestoredRow {
                    content: row.merged,
                    spent_at: row.spent,
                },
            );
        }
        preflight.merge = Some(merge);
        Ok(preflight)
    }

    /// The scratch copies of the dry run: the ledger file of `state_root`, with its side files,
    /// and the ledger in `staged` that the restore puts in place, copied into `scratch` and opened
    /// there. `staged` is the directory of that ledger, or `state_root` itself where the archive
    /// carries none and the ledger here stays. The caller holds the lock of the state root, so no
    /// writer changes a store while it is copied. The copies come first, so the dry run reads the
    /// mark `witness_since` of each ledger from them before it reads the witness of the node.
    ///
    /// # Errors
    ///
    /// A ledger of the node that does not read is [`WitnessRestoreError::Store`], and a scratch
    /// copy that cannot be written is [`WitnessRestoreError::Scratch`], which the run with `--yes`
    /// never meets.
    pub fn dry_copies(
        state_root: &Path,
        staged: &Path,
        scratch: &Path,
    ) -> Result<DryCopies, WitnessRestoreRefused> {
        let (here_at, staged_at) = (scratch.join("here"), scratch.join("staged"));
        // A refusal names the files of the node, and no path of their copies.
        let mut places = vec![(here_at.clone(), state_root.to_path_buf())];
        if staged != state_root {
            places.push((staged_at.clone(), staged.to_path_buf()));
        }
        let (node, staged) = {
            let shown = DryCopies::shown(&places);
            let store_error =
                |error: StoreError| shown(on_copies(WitnessRestoreError::Store(error)));
            // The copy of the ledger of the node, by the rules of the run: its files are copied
            // and recovered in a folder of their own, and a damaged ledger gives the rows that a
            // point read still gives.
            let files = scratch.join("here-files");
            for folder in [&here_at, &files] {
                // Each place is new and empty: a name in it takes the place of a copy.
                let taken = std::fs::create_dir_all(folder)
                    .and_then(|()| std::fs::read_dir(folder))
                    .and_then(|mut names| match names.next() {
                        None => Ok(()),
                        Some(name) => Err(std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            format!("{} stands where a copy goes", name?.path().display()),
                        )),
                    });
                taken.map_err(|error| {
                    shown(WitnessRestoreError::Scratch(StoreError::Failed {
                        operation: "making a place for the dry run of a restore",
                        problem: error.to_string(),
                    }))
                })?;
            }
            let node = ControlStore::node_copy(state_root, (&here_at, &files))
                .and_then(|node| hooks::fault(Step::Open).map(|()| node))
                .map_err(store_error)?;
            let staged = match staged == state_root {
                true => None,
                false => {
                    copy_store(staged, state::STATE_FILE, &staged_at).map_err(&shown)?;
                    Some(ControlStore::open(&staged_at).map_err(store_error)?)
                }
            };
            (node, staged)
        };
        Ok(DryCopies {
            node,
            staged,
            places,
        })
    }

    /// The dry run of the preflight on the scratch copies of [`WitnessRestore::dry_copies`], which
    /// changes no file of the node and none of the archive. `here` is what
    /// `state::state_file::restore_preview` read of the witness of the node from its copy of the
    /// state file, with the part copied alone into a state file under the staging directory where
    /// it reads, and `unknown` says that the node mark that the restore goes by did not read. It
    /// runs the preflight on the copies, as [`WitnessRestore::preflight_on`] does. `copy` is the
    /// copy of the archive, which the preview reads alone.
    ///
    /// # Errors
    ///
    /// As [`WitnessRestore::preflight_on`], with each settle that it would write, and a scratch
    /// place that cannot be made, [`WitnessRestoreError::Scratch`].
    pub fn dry_run(
        copies: DryCopies,
        (here, unknown): (WitnessHere, bool),
        copy: Option<&SerialWitness>,
        signing: RestoreSigning<'_>,
        now: UnixSeconds,
        scratch: &Path,
    ) -> Result<WitnessPreflight, WitnessRestoreRefused> {
        let shown = DryCopies::shown(&copies.places);
        let merge = scratch.join("merge");
        std::fs::create_dir_all(&merge).map_err(|error| {
            shown(WitnessRestoreError::Scratch(StoreError::Failed {
                operation: "making a place for the dry run of a restore",
                problem: error.to_string(),
            }))
        })?;
        // The audit rows of the open entries of the witness of the node, where the copy of the
        // ledger took the branch of damage, as the run puts them in.
        if let WitnessHere::Store { store, .. } = &here {
            let open: Vec<[u8; 16]> = store
                .open_applied()
                .map_err(|error| shown(WitnessRestoreError::Store(error)))?
                .iter()
                .map(|entry| entry.command)
                .collect();
            copies
                .node
                .audits_of(&open)
                .map_err(|error| shown(on_copies(WitnessRestoreError::Store(error))))?;
        }
        let here_at = scratch.join("here");
        let restore = WitnessRestore {
            state_root: &here_at,
            ledger: &copies.node.store,
            copy,
            signing,
            now,
        };
        let staged = copies.staged.as_ref().unwrap_or(&copies.node.store);
        let mut settled = Vec::new();
        // A run again settles no audit row of the node as `unknown`, as the run does.
        match restore.preflight_into(staged, false, &merge, &mut settled, Some(here)) {
            Ok(mut preflight) => {
                preflight.settled = settled;
                preflight.dry_run = true;
                preflight.marked_unknown(unknown);
                Ok(preflight)
            }
            Err(error) => Err(WitnessRestoreRefused {
                settled,
                copied: true,
                ..shown(on_copies(error))
            }),
        }
    }

    fn merge_into(
        &self,
        settled: &mut Vec<SettledCommand>,
    ) -> Result<WitnessRestored, WitnessRestoreError> {
        let store_error = WitnessRestoreError::Store;
        settled.extend(
            state::settle_restored_witness_commands(self.ledger, self.now)
                .map_err(WitnessRestoreError::Settle)?,
        );
        // The ledger of this node keeps its overrides, whose receipts stay beside it.
        if !self.signing.keeps_ledger {
            state::settle_restored_overrides(self.ledger, self.copy, self.now)
                .map_err(WitnessRestoreError::Settle)?;
        }
        let Some(store) = SerialWitness::open_at_restore(self.state_root).map_err(store_error)?
        else {
            return Ok(WitnessRestored {
                found: None,
                settled: Vec::new(),
                merge: None,
                signing: None,
                signed_line: None,
                marked: false,
            });
        };
        // What the part says, beside the ledger that the restore put back: a part with the mark of
        // a lost history that a copy comes to with no mark here is a node with no witness of its own.
        let marked = self.ledger.witness_since().map_err(store_error)?.is_some();
        let lost = store.file().map_err(store_error)?.history_lost.is_some();
        let found = match (lost, marked) {
            (true, false) if self.copy.is_some() => WitnessFound::Unowned { moved: Vec::new() },
            (true, _) => WitnessFound::Lost { moved: Vec::new() },
            (false, true) => WitnessFound::Marked,
            (false, false) => WitnessFound::Unmarked,
        };
        let (merge, signing) = match self.copy {
            Some(copy) => {
                let merge = store
                    .merge(copy, self.ledger, &self.signing, self.now)
                    .map_err(WitnessRestoreError::Merge)?;
                settled.extend(merge.settled.iter().cloned());
                let signing = merge.signing.clone();
                (Some(merge), signing)
            }
            None => {
                let signing = store
                    .restore_signing(&self.signing, self.now)
                    .map_err(WitnessRestoreError::Merge)?;
                (None, signing)
            }
        };
        self.ledger
            .mark_witness_since(self.now)
            .map_err(store_error)?;
        Ok(WitnessRestored {
            found: Some(found),
            settled: Vec::new(),
            merge,
            signing: Some(signing),
            signed_line: None,
            marked: true,
        })
    }
}

impl WitnessPreflight {
    /// The decision of the restore for the witness, from what the preflight read at `now`: the
    /// part of the node stays where it reads, it comes back with the mark of a lost history where
    /// a witness existed, a new one is made where one comes to a node with none, and none where
    /// neither.
    pub fn decision(&self, now: UnixSeconds) -> state::state_file::RestoreWitness {
        decided(self.here, self.witnessed, now)
    }
}

/// The decision of the restore for the witness, from what stands here and whether the restore
/// leaves a witness, as the preflight reads it, at `now`.
pub fn decided(
    here: WitnessHereKind,
    witnessed: bool,
    now: UnixSeconds,
) -> state::state_file::RestoreWitness {
    use state::state_file::RestoreWitness;
    match here {
        WitnessHereKind::Own { .. } => RestoreWitness::Kept,
        WitnessHereKind::Lost => RestoreWitness::Lost { at: now },
        WitnessHereKind::Absent if witnessed => RestoreWitness::Unowned { at: now },
        WitnessHereKind::Absent => RestoreWitness::Unmade,
    }
}

/// The scratch copies of the ledgers that a dry run of a restore reads, from
/// [`WitnessRestore::dry_copies`].
pub struct DryCopies {
    /// The copy of the ledger of the node, by the rules of the run.
    node: state::NodeCopy,
    staged: Option<ControlStore>,
    /// Each scratch directory with the directory of the node that it copies, so a refusal names
    /// the files of the node.
    places: Vec<(PathBuf, PathBuf)>,
}

impl DryCopies {
    /// The copy of the ledger of the node.
    #[must_use]
    pub fn node(&self) -> &state::NodeCopy {
        &self.node
    }

    /// Whether `node`, the node mark that the restore goes by, counts as a witness that existed, a
    /// mark that stands or one that did not read, and whether the mark `witness_since` stands in
    /// the copy of the ledger that the restore puts in place.
    ///
    /// # Errors
    ///
    /// A copy that does not read, as [`WitnessRestoreError::Store`].
    pub fn marks(&self, node: state::NodeMark) -> Result<(bool, bool), WitnessRestoreRefused> {
        let shown = Self::shown(&self.places);
        let read = |ledger: &ControlStore| {
            ledger
                .witness_since()
                .map(|since| since.is_some())
                .map_err(|error| shown(on_copies(WitnessRestoreError::Store(error))))
        };
        let here = node != state::NodeMark::Known(None);
        let staged = match &self.staged {
            Some(staged) => read(staged)?,
            None => here,
        };
        Ok((here, staged))
    }

    /// The refusal of the dry run for `error`, with each path of a copy named as the path of the
    /// node.
    fn shown(
        places: &[(PathBuf, PathBuf)],
    ) -> impl Fn(WitnessRestoreError) -> WitnessRestoreRefused + '_ {
        move |error| {
            let places: Vec<(&Path, &Path)> = places
                .iter()
                .map(|(scratch, real)| (scratch.as_path(), real.as_path()))
                .collect();
            WitnessRestoreRefused {
                settled: Vec::new(),
                error: error.shown_at(&places),
                dry_run: true,
                copied: false,
            }
        }
    }
}

/// The decision of the restore for the witness from what the dry run read of the node, `here`, as
/// [`decided`] gives it from the preflight: `witnessed` says whether the restore leaves a witness
/// where the node has none, because the archive carries a copy or the ledger that the restore puts
/// in place holds the mark.
pub fn decided_here(
    here: &WitnessHere,
    witnessed: bool,
    now: UnixSeconds,
) -> state::state_file::RestoreWitness {
    let kind = match here {
        WitnessHere::Store { .. } => WitnessHereKind::Own { lost: false },
        WitnessHere::Lost { .. } => WitnessHereKind::Lost,
        WitnessHere::Absent => WitnessHereKind::Absent,
    };
    decided(kind, witnessed, now)
}

/// Copy the database `name` of `from`, with its side files where they stand (`-wal`, `-shm` and
/// `-journal`, `state::backup::SIDE_FILES`), into the directory `to`, which it makes, for the dry
/// run of a restore. A hot journal of the store goes with it, so the copy opens as the store does.
/// A name is opened with no link followed, and must be a regular file.
fn copy_store(from: &Path, name: &str, to: &Path) -> Result<(), WitnessRestoreError> {
    use rustix::fs::{FileType, Mode, OFlags};
    let failed = |error: &dyn std::fmt::Display| StoreError::Failed {
        operation: "copying a store for the dry run of a restore",
        problem: error.to_string(),
    };
    // A file of the node that does not read is what the run meets too. The copy that cannot be
    // written is the dry run's alone.
    let here = |error: &dyn std::fmt::Display| WitnessRestoreError::Store(failed(error));
    let scratch = |error: &dyn std::fmt::Display| WitnessRestoreError::Scratch(failed(error));
    std::fs::create_dir_all(to).map_err(|error| scratch(&error))?;
    // No link is followed and no open blocks: a FIFO at a name, or a link to one, refuses at once,
    // since the type of the file is read from the descriptor before any read of it.
    for side in std::iter::once("").chain(state::backup::SIDE_FILES) {
        let file = format!("{name}{side}");
        let path = from.join(&file);
        let opened = match rustix::fs::open(
            &path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(opened) => opened,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(rustix::io::Errno::LOOP) => {
                return Err(here(&format!(
                    "{} is a link, not a regular file",
                    path.display()
                )));
            }
            Err(error) => return Err(here(&format!("{}: {error}", path.display()))),
        };
        let kind = rustix::fs::fstat(&opened).map_err(|error| here(&error))?;
        if FileType::from_raw_mode(kind.st_mode) != FileType::RegularFile {
            return Err(here(&format!("{} is not a regular file", path.display())));
        }
        let mut source = std::fs::File::from(opened);
        let mut target =
            std::fs::File::create_new(to.join(&file)).map_err(|error| scratch(&error))?;
        copy_bytes(&mut source, &mut target).map_err(|failed| match failed {
            CopyFailed::Read(error) => here(&format!("{}: {error}", path.display())),
            CopyFailed::Write(error) => scratch(&error),
        })?;
    }
    Ok(())
}

/// `error` of a write on the scratch copies of the dry run, as [`WitnessRestoreError::Scratch`]
/// where it found no room: the run with `--yes` writes on no copy. The cause of a
/// [`StoreError`] is held as text, so no room is the words of SQLite, "database or disk is full"
/// (`SQLITE_FULL`), or of the system, "No space left on device (os error 28)". Every other error
/// keeps its kind, since the run can meet it too.
fn on_copies(error: WitnessRestoreError) -> WitnessRestoreError {
    match error {
        WitnessRestoreError::Store(error)
        | WitnessRestoreError::Settle(error)
        | WitnessRestoreError::Merge(error)
            if no_room(&error) =>
        {
            WitnessRestoreError::Scratch(error)
        }
        other => other,
    }
}

/// The preflight and the merge on the stores in place, for the tests of this crate. A restore runs
/// them on its copies and its build instead.
#[cfg(test)]
mod testing {
    use std::path::Path;

    use state::ControlStore;

    use super::{WitnessPreflight, WitnessRestore, WitnessRestoreRefused, WitnessRestored};

    impl WitnessRestore<'_> {
        /// The preflight on the stores in place, for the tests of this crate: settle the audit
        /// rows of the node, and run the preview of the merge against the store that reads, or
        /// against a store with a lost history under `scratch` where none reads. `staged` is the
        /// ledger that the restore puts in place. `rerun` says that the mark of an unfinished
        /// restore stands, so the ledger in place can be the archive's: its rows at `received`
        /// settle `unknown` first. A restore runs [`WitnessRestore::preflight_on`] on the copies
        /// instead.
        ///
        /// # Errors
        ///
        /// As [`WitnessRestore::preflight_on`].
        pub fn preflight(
            &self,
            staged: &ControlStore,
            rerun: bool,
            scratch: &Path,
        ) -> Result<WitnessPreflight, WitnessRestoreRefused> {
            let mut settled = Vec::new();
            match self.preflight_into(staged, rerun, scratch, &mut settled, None) {
                Ok(mut preflight) => {
                    preflight.settled = settled;
                    Ok(preflight)
                }
                Err(error) => Err(WitnessRestoreRefused {
                    settled,
                    error,
                    dry_run: false,
                    copied: false,
                }),
            }
        }

        /// The merge on the stores in place, for the tests of this crate: the rest of
        /// [`WitnessRestore::merge_built`] after its settle by the node. A restore runs
        /// [`WitnessRestore::merge_built`] on its build instead.
        ///
        /// # Errors
        ///
        /// As [`WitnessRestore::merge_built`].
        pub fn merge(&self) -> Result<WitnessRestored, WitnessRestoreRefused> {
            let mut settled = Vec::new();
            match self.merge_into(&mut settled) {
                Ok(mut restored) => {
                    restored.settled = settled;
                    Ok(restored)
                }
                Err(error) => Err(WitnessRestoreRefused {
                    settled,
                    error,
                    dry_run: false,
                    copied: false,
                }),
            }
        }
    }
}

/// Whether `error` says that a write found no room on its disk.
pub(super) fn no_room(error: &StoreError) -> bool {
    let text = error.to_string();
    ["database or disk is full", "(os error 28)"]
        .iter()
        .any(|words| text.contains(words))
}

/// A step of the preflight that writes on the stores, where a test can make the next write fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// The open of the copy of the ledger, which can make its `-shm` or migrate it.
    Open,
    /// The settle of the audit rows of this node.
    Settle,
    /// The prune of the applied entries of the witness.
    PruneApplied,
    /// The prune of the quarantine of the witness.
    PruneQuarantine,
}

/// The side of a copy that failed: reading the file of the node, or writing its scratch copy.
#[derive(Debug)]
pub(super) enum CopyFailed {
    Read(std::io::Error),
    Write(std::io::Error),
}

/// Copy every byte of `source` into `target`, and say which side failed. A read that fails is the
/// file of the node, which the run with `--yes` reads too; a write that fails is the scratch copy
/// of the dry run alone.
pub(super) fn copy_bytes(
    source: &mut impl std::io::Read,
    target: &mut impl std::io::Write,
) -> Result<(), CopyFailed> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(CopyFailed::Read(error)),
        };
        let chunk = buffer.get(..read).unwrap_or_default();
        target.write_all(chunk).map_err(CopyFailed::Write)?;
    }
    target.flush().map_err(CopyFailed::Write)
}

impl WitnessPreflight {
    /// The lines that a restore prints of its preflight, since a restore has no log: what stands
    /// of the witness here and what the restore makes of it, each settle, and the preview of the
    /// merge. A dry run says what it would settle.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let way_out = "each restored zone at an apex with no row stops until `tadoru zone witness \
                       accept` or `tadoru zone witness raise`";
        match self.here {
            WitnessHereKind::Own { lost: true } => lines.push(format!(
                "the serial witness of this node holds the mark of a lost history, so {way_out}"
            )),
            WitnessHereKind::Own { lost: false } => {}
            WitnessHereKind::Lost => lines.push(format!(
                "the serial witness of this node is lost: {}. The restore makes it again with the \
                 mark of a lost history, so {way_out}",
                self.lost_cause.as_deref().unwrap_or("it does not read")
            )),
            WitnessHereKind::Absent if !self.witnessed => lines.push(String::from(
                "this node has no serial witness, and the restore makes none: the next start is a \
                 first start",
            )),
            WitnessHereKind::Absent => lines.push(format!(
                "this node has no serial witness of its own, so the restore makes one with the \
                 mark of a lost history, and {way_out}"
            )),
        }
        let by = match self.dry_run {
            true => Settler::DryRun,
            false => Settler::Restore,
        };
        lines.extend(self.settled.iter().map(|settled| settle_line(by, settled)));
        if let Some(merge) = &self.merge {
            lines.extend(merge_lines(merge, true));
        }
        if let Some(signing) = &self.signing {
            lines.extend(signing_lines(signing, true));
        }
        lines
    }
}

impl WitnessRestored {
    /// The lines that a restore prints of its merge, since a restore has no log: a witness made
    /// again or made for a node with none, each settle, and each row that the merge changed.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let moved = |moved: &[std::path::PathBuf]| -> Vec<String> {
            moved
                .iter()
                .map(|moved| format!("moved {} aside", moved.display()))
                .collect()
        };
        let made_again = "so the restore made it again with the mark of a lost history: each zone \
                          at an apex with no row stops until `tadoru zone witness accept` or \
                          `tadoru zone witness raise`";
        match &self.found {
            None => lines.push(String::from(
                "this node has no serial witness, and the archive carries no copy, so the restore \
                 made none: the next start is a first start",
            )),
            Some(WitnessFound::Lost { moved: aside }) => {
                lines.push(format!(
                    "the serial witness of this node was lost, {made_again}"
                ));
                lines.extend(moved(aside));
            }
            Some(WitnessFound::Damaged {
                moved: aside,
                problem,
            }) => {
                lines.push(format!(
                    "the serial witness of this node did not read: {problem}. It was lost, \
                     {made_again}"
                ));
                lines.extend(moved(aside));
            }
            Some(WitnessFound::Unowned { moved: aside }) => {
                lines.push(String::from(
                    "this node had no serial witness of its own, so the restore made one with the \
                     mark of a lost history: each restored zone stops until `tadoru zone witness \
                     accept`",
                ));
                lines.extend(moved(aside));
            }
            Some(WitnessFound::First | WitnessFound::Unmarked | WitnessFound::Marked) => {}
        }
        lines.extend(
            self.settled
                .iter()
                .map(|settled| settle_line(Settler::Restore, settled)),
        );
        if let Some(merge) = &self.merge {
            lines.extend(merge_lines(merge, false));
        }
        lines.extend(self.signed_line.clone());
        if let Some(signing) = &self.signing {
            lines.extend(signing_lines(signing, false));
        }
        lines
    }
}

/// Whether the process of a restore holds the serial witness for the revision of the restore: only
/// where the merge opened the part `serials` of the state file under `state_root`. Where the node
/// has no witness and the archive no copy, the restore made no part, and the next start is a first
/// start.
pub fn restore_holds_witness(restored: &WitnessRestored, state_root: &Path) -> bool {
    restored.found.is_some()
        && std::fs::symlink_metadata(state_root.join(state::STATE_FILE))
            .is_ok_and(|found| found.file_type().is_file())
}

/// The lines of a merge: the mark of a lost history that the copy brings, each row that the merge
/// changes with its rule, the count of the rows that change nothing, and the settle of each open
/// entry of the copy. A `preview` says what the merge would settle.
fn merge_lines(merge: &WitnessMerge, preview: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if merge.marked_lost {
        lines.push(String::from(
            "the copy of the archive holds the mark of a lost history, so the history of this node \
             is marked lost too: each zone at an apex with no row stops until `tadoru zone witness \
             accept` or `tadoru zone witness raise`",
        ));
    }
    let mut same = 0usize;
    for row in &merge.rows {
        match merged_row_line(row) {
            Some(line) => lines.push(line),
            None => same += 1,
        }
    }
    if same > 0 {
        lines.push(format!(
            "{same} of the rows of the copy change nothing here"
        ));
    }
    let by = match preview {
        true => Settler::DryRun,
        false => Settler::Restore,
    };
    lines.extend(merge.settled.iter().map(|settled| settle_line(by, settled)));
    lines
}

/// The lines of what a restore does with the signing of the zones: each hold, each decision that it
/// ended, and the mark of lost facts. A hold says no cause, because a zone can be held that was
/// never served signed. A node and an archive with a copy that never signed a zone give none.
fn signing_lines(signing: &RestoredSigning, preview: bool) -> Vec<String> {
    let (is_held, ends) = match preview {
        true => ("will be held", "will end"),
        false => ("is held", "ended"),
    };
    let held = signing.held.iter().map(|hold| {
        let key = match hold.word {
            HoldWord::Node => "the key file of this node",
            HoldWord::Archive => "the key file of an archive",
            HoldWord::None => "no key file",
        };
        format!(
            "{}: the zone {is_held} and answers SERVFAIL, with {key}",
            apex_shown(&hold.apex)
        )
    });
    let ended = signing.ended.iter().map(|EndedDecision { side, command }| {
        let whose = match side {
            DecisionSide::Node => "this node",
            DecisionSide::Archive => "the archive",
        };
        format!(
            "the open decision {command} of {whose} about signing {ends}, and the rest of its \
             work is cancelled"
        )
    });
    let lost = signing.lost.then(|| {
        format!(
            "it is not known which zones were served signed before, so the facts of the signing \
             {} marked as lost",
            if preview { "will be" } else { "are" }
        )
    });
    held.chain(ended).chain(lost).collect()
}

/// The way out of a row that keeps its serial `witness` where the copy holds `copy`, at or past the
/// bound from the first serial of the row (`MergeKind::TwoFirstsPastBound`): the commands that take
/// the zone past `copy`, with the server stopped. It holds where the zone serves `witness`, as a
/// zone whose row it is does, and for every scheme of its serial.
///
/// A reset makes `witness` the first serial F. A raise then passes `copy` only where `copy + 2`
/// stays less than 2^31 from F, so one round, a reset, a raise to `copy + 1` and a start, serves
/// where `copy` lies less than 2^31 - 2 past `witness`. The start moves the zone to a serial S
/// ahead of `copy + 1` and inside 2^31 from F, whatever its scheme gives: S - `copy` stays below
/// 2^31 - (`copy` - F), so S is ahead of `copy`.
///
/// Where `copy` lies 2^31 - 2 to 2^31 past `witness`, the first round raises to `witness` plus
/// 2^30, and the start moves the zone to some Z past that and inside 2^31 from F. The clock of
/// `unixtime` or `date` can put Z anywhere in that arc, so Z can already lie ahead of `copy`: then
/// the zone is done. Else Z lies at or behind `copy`, less than 2^30 + 2 behind `copy + 1`, so a
/// second reset and a raise to `copy + 1` have room, and the last start serves a serial ahead of
/// `copy` and less than 2^31 past it.
fn past_copy_way_out(apex: &str, witness: Serial, copy: Serial) -> String {
    let past = copy.plus(1);
    let reset = format!("`{}`", PrintedCommand::Reset { apex });
    let raise = |serial: Serial| {
        let raise = PrintedCommand::Raise {
            apex,
            serial: Some(serial),
            max_expire: false,
        };
        format!("`{raise}`")
    };
    match copy.distance_from(witness) < (1 << 31) - 2 {
        true => format!(
            "with the server stopped, run {reset}, then {}, and start the server",
            raise(past)
        ),
        false => format!(
            "with the server stopped, run {reset}, then {}, and start the server until the zone \
             serves. Where it then serves a serial ahead of {copy}, that is all. Else stop it, run \
             {reset} again and {}, and start the server",
            raise(witness.plus(1 << 30)),
            raise(past)
        ),
    }
}

/// The line of one row of a merge, or `None` for a row that the merge leaves as it was.
fn merged_row_line(row: &MergedRow) -> Option<String> {
    let apex = apex_shown(&row.apex);
    let merged = content_words(&row.merged);
    let spent = match row.spent {
        Some(_) => ", with the mark of a spent history, so its zone stops until a reset",
        None => "",
    };
    match (row.kind, row.local) {
        (MergeKind::TwoFirstsPastBound, Some(local)) => Some(format!(
            "{apex}: the copy holds serial {}, at or past 2^31 from the first serial {} here, so \
             the row stays at {merged}. Its secondaries can hold serial {}: {}{spent}",
            row.archive.serial,
            local.first,
            row.archive.serial,
            past_copy_way_out(&apex, local.serial, row.archive.serial)
        )),
        (_, Some(local)) if local == row.merged => None,
        (MergeKind::New, _) | (_, None) => {
            Some(format!("{apex}: a new row from the copy, {merged}{spent}"))
        }
        (MergeKind::OneFirst, Some(local)) => Some(format!(
            "{apex}: {merged}, was {}{spent}",
            content_words(&local)
        )),
        (MergeKind::TwoFirsts, Some(local)) => Some(format!(
            "{apex}: two histories meet, so the row comes in fenced: {merged}, was {}{spent}",
            content_words(&local)
        )),
    }
}

/// The line of a restore for one settle of an audited command, in the words of the line of a
/// start.
pub fn restore_settle_line(settled: &SettledCommand) -> String {
    super::lines::settle_line(super::lines::Settler::Restore, settled)
}

/// What the revision of a restore does with one zone, as its preview says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// The serial of the zone moves from `from` to `to`, past the serial `past` that this node
    /// served.
    Moves {
        from: Serial,
        to: Serial,
        past: Serial,
    },
    /// The zone serves nothing, for the reason with its way out. A row with the mark of a spent
    /// history stops its zone so, with the way out of the reset.
    Stops(String),
    /// A secondary zone, whose copy no archive holds and the restore deletes: the start serves no
    /// copy of it, and it transfers again from its primaries. Its serial is not judged.
    TransfersAgain,
    /// The zone is the local root: an archive holds no copy of it, so the walk asks the root
    /// servers until it transfers again.
    RootTransfersAgain,
}

/// The preview of one restored zone that moves or stops. A zone that serves as it is has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreJudgment {
    pub zone: zone::ZoneId,
    pub apex: String,
    pub outcome: RestoreOutcome,
}

impl RestoreJudgment {
    /// The line of the preview of a restore.
    pub fn line(&self) -> String {
        match &self.outcome {
            RestoreOutcome::Moves { from, to, past } => format!(
                "zone {} ({}): its serial moves from {from} to {to}, past serial {past} that this \
                 node served",
                self.zone, self.apex
            ),
            RestoreOutcome::Stops(reason) => {
                format!("zone {} ({}) stops: {reason}", self.zone, self.apex)
            }
            RestoreOutcome::TransfersAgain => format!(
                "zone {} ({}) is a secondary zone, and an archive holds no copy, so after the \
                 start it serves nothing until it transfers again from its primaries",
                self.zone, self.apex
            ),
            RestoreOutcome::RootTransfersAgain => format!(
                "zone {} ({}) is a local root. An archive holds no copy, so where the server \
                 walks from the root, the walk asks the root servers until it transfers again",
                self.zone, self.apex
            ),
        }
    }

    /// The line of each secondary zone and of the local root of `restored`, the revision that a
    /// restore puts back, in the order of the ids: each transfers again, whatever the witness
    /// holds, so it needs no judgment.
    pub fn transfers_again(restored: &settings::Unserved) -> Vec<Self> {
        let mut judged: Vec<Self> = restored
            .zones
            .iter()
            .filter(|zone| restored.secondaries.contains(zone.id()))
            .map(|zone| Self {
                zone: zone.id().clone(),
                apex: zone.apex().to_string(),
                outcome: RestoreOutcome::TransfersAgain,
            })
            .collect();
        judged.extend(restored.local_root.as_ref().map(|root| Self {
            zone: root.id().clone(),
            apex: dns_proto::Name::root().to_string(),
            outcome: RestoreOutcome::RootTransfersAgain,
        }));
        judged.sort_by(|a, b| a.zone.cmp(&b.zone));
        judged
    }
}

/// The judgment of each zone of `restored`, the revision that a restore puts back, against the rows
/// that `preflight` says stand after it, at `now`: each zone that moves, and each that stops. It
/// judges the files, as the gate of the revision does for a zone that serves them. A zone that its
/// journal serves can move once more at the next start. A catalog zone that `restored` built
/// ahead of its row moved in its build, so it gets the line of a move too.
pub fn restore_judgments(
    restored: &settings::Unserved,
    preflight: &WitnessPreflight,
    now: UnixSeconds,
) -> Vec<RestoreJudgment> {
    if !preflight.witnessed {
        return Vec::new();
    }
    let defaults = restored.server.zone_defaults().serial();
    let mut judged = Vec::new();
    for zone in restored.zones.iter().filter(|zone| super::witnessed(zone)) {
        let apex = super::apex_of(zone);
        let name = zone.apex();
        let stop = |reason: String| RestoreJudgment {
            zone: zone.id().clone(),
            apex: name.to_string(),
            outcome: RestoreOutcome::Stops(reason),
        };
        // The steps of a hold say all of a held zone.
        if preflight.holds(&apex) {
            continue;
        }
        // A restore ends each open change of the signing, so the row of no apex belongs to one.
        let protected = Protected::default();
        if let Some((first, serial)) = preflight.past_bound.get(&apex) {
            let reason = super::past_bound_reason(name, *first, *serial, &protected);
            judged.push(stop(reason));
            continue;
        }
        let row = preflight.rows.get(&apex).map(|row| state::WitnessRow {
            apex: apex.clone(),
            first: row.content.first,
            serial: row.content.serial,
            digest: row.content.digest,
            digest_version: row.content.digest_version,
            state: row.content.state,
            zone_id: None,
            served_at: now,
            max_expire: None,
            spent_at: row.spent_at,
        });
        // The mark of a spent history stops the zone, whatever its text, as the start stops it.
        if let Some(row) = row.as_ref().filter(|row| row.spent_at.is_some()) {
            let reason = super::spent_reason(name, row.first, row.serial, &protected);
            judged.push(stop(reason));
            continue;
        }
        let candidate = Candidate::Zone(zone);
        if candidate.is_signed() {
            // The serial and the records of the source say nothing of what the zone serves.
            let fenced = |row: &state::WitnessRow| row.state == state::WitnessState::Fenced;
            if row.as_ref().map_or(preflight.lost, fenced) {
                let reason = super::gate::row_stop_text(name, candidate, row.as_ref(), &protected);
                judged.push(stop(reason));
            }
            continue;
        }
        let held = row.as_ref().and_then(super::witnessed_of);
        let scheme = zone.overrides().serial().unwrap_or(defaults);
        let serial = zone.soa().serial;
        match zone::Witnessed::judge(
            held.as_ref(),
            preflight.lost,
            (serial, zone.digest()),
            scheme,
            super::system_time(now.value()),
        ) {
            // A catalog zone moves in its build: one ahead of a row it has is its move.
            zone::Judgment::Ahead
                if let Some(row) = &row
                    && restored.catalogs.contains(zone.id()) =>
            {
                judged.push(RestoreJudgment {
                    zone: zone.id().clone(),
                    apex: name.to_string(),
                    outcome: RestoreOutcome::Moves {
                        from: row.serial,
                        to: serial,
                        past: row.serial,
                    },
                });
            }
            zone::Judgment::Same | zone::Judgment::Ahead => {}
            zone::Judgment::MovePast { to, .. } => judged.push(RestoreJudgment {
                zone: zone.id().clone(),
                apex: name.to_string(),
                outcome: RestoreOutcome::Moves {
                    from: serial,
                    to,
                    past: row.as_ref().map_or(serial, |row| row.serial),
                },
            }),
            zone::Judgment::Stop(why) => {
                let reason = super::gate::stop_text(zone, row.as_ref(), why, &protected);
                judged.push(stop(reason));
            }
        }
    }
    judged
}
