//! The serial witness of a restore (ADR-194 Decision 13, ADR-197, ADR-317,
//! `docs/12-zone-replication/01-serial-witness.md`, "Backup and restore", task 17).
//!
//! A restore meets the witness twice. Before its mark `restore-unfinished`, the preflight
//! ([`WitnessRestore::preflight`]) settles the audit rows of the node against the ledger in place
//! and runs the preview of the merge, so each refusal of the merge comes while nothing is
//! replaced. After its files, the merge ([`WitnessRestore::merge`]) settles the restored ledger,
//! opens the witness as a start does, merges the copy of the archive, and writes the mark
//! `witness_since` where a store stands. The order of the settles is the one of task 6: the stores
//! in place first, then the restored ledger, then the open entries of the copy inside the merge.
//!
//! Neither step logs: a restore is a command, with no log of its own, so it prints the lines that
//! [`restore_settle_line`] gives.

use std::collections::BTreeMap;
use std::path::Path;

use state::{
    AuditState, ControlStore, SerialWitness, SettledCommand, StoreError, WitnessContent,
    WitnessFound, WitnessHere, WitnessMerge,
};

/// Where a restore stands when its witness refuses it, for the way out of a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreStage {
    /// The preflight of a first run, before the mark of the restore: nothing was replaced.
    Preflight,
    /// The preflight of a run again, while the mark of an unfinished restore stands.
    Rerun,
    /// The merge, after the files of the restore are in place.
    Merge,
}

/// Why the serial witness refused a restore, with the way out of each. A refusal of the preflight
/// of a first run comes before the mark of the restore, so nothing was replaced.
#[derive(Debug, thiserror::Error)]
pub enum WitnessRestoreError {
    /// The witness of this node, or the copy of the archive, cannot be read or written for a
    /// cause that the error names.
    #[error("{0}")]
    Store(StoreError),
    /// A name of the witness here holds a link, a file of another kind or a file of two names
    /// (W17P-003), with the way out of the stage of the restore (A-004).
    #[error("{} {why}, so the serial witness there is not the state root's alone. {}", path.display(), not_plain_way_out(*stage))]
    NotPlain {
        path: std::path::PathBuf,
        why: String,
        stage: RestoreStage,
    },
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
}

/// The way out of a name of the witness that is not the state root's alone, at `stage`.
fn not_plain_way_out(stage: RestoreStage) -> &'static str {
    match stage {
        RestoreStage::Preflight => {
            "Nothing was replaced. Put the file itself there, alone, and run the restore again"
        }
        RestoreStage::Rerun => {
            "The restore that stopped is still unfinished. Put the file itself there, alone, and \
             run the same archive again"
        }
        RestoreStage::Merge => {
            "The files of the restore are in place, and its witness is not merged yet. Put the \
             file itself there, alone, and run the same archive again"
        }
    }
}

impl WitnessRestoreError {
    /// `error` of the witness at `stage`.
    fn at(stage: RestoreStage) -> impl Fn(StoreError) -> Self {
        move |error| match error {
            StoreError::WitnessNotPlain { path, why } => Self::NotPlain { path, why, stage },
            error => Self::Store(error),
        }
    }
}

/// A refusal of the witness of a restore, with each settle that it wrote before the refusal: a
/// settle stands, and nothing else names it, so the restore prints its line (C-003).
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct WitnessRestoreRefused {
    pub settled: Vec<SettledCommand>,
    pub error: WitnessRestoreError,
}

/// The text of a refusal of the merge, with its way out (task 17).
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
    /// The mark of a spent history (ADR-308).
    pub spent_at: Option<i64>,
}

/// What the preflight of a restore found and would do.
#[derive(Debug)]
pub struct WitnessPreflight {
    pub here: WitnessHereKind,
    /// Each settle that the preflight wrote, for its line.
    pub settled: Vec<SettledCommand>,
    /// The preview of the merge, where the archive carries a copy.
    pub merge: Option<WitnessMerge>,
    /// Whether the restore leaves a witness: a store stands, or the merge makes one.
    pub witnessed: bool,
    /// Whether the witness after the restore holds the mark of a lost history.
    pub lost: bool,
    /// Each row after the restore that reads, by its apex in lowercased wire form.
    pub rows: BTreeMap<Vec<u8>, RestoredRow>,
    /// Each row after the restore past the bound, by its apex: its first serial and its serial.
    pub past_bound: BTreeMap<Vec<u8>, (u32, u32)>,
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
    /// Whether the restore wrote the mark `witness_since` into the restored ledger, or found it.
    pub marked: bool,
}

/// The witness of a restore: the state root whose witness it reads, the ledger that stands there,
/// the copy of the archive where it carries one, and the time.
pub struct WitnessRestore<'a> {
    pub state_root: &'a Path,
    pub ledger: &'a ControlStore,
    pub copy: Option<&'a SerialWitness>,
    pub now: i64,
}

impl WitnessRestore<'_> {
    /// The preflight, before the mark of the restore: settle the audit rows of the node, and run
    /// the preview of the merge against the store that reads, or against a store with a lost
    /// history under `scratch` where none reads. `staged` is the ledger that the restore puts in
    /// place. `rerun` says that the mark of an unfinished restore stands, so the ledger in place
    /// can be the archive's: its rows at `received` settle `unknown` first (ADR-317 point 4).
    ///
    /// # Errors
    ///
    /// [`WitnessRestoreRefused`], with each settle that the preflight wrote before the refusal:
    /// [`WitnessRestoreError::Merge`] for each refusal of the merge,
    /// [`WitnessRestoreError::Settle`] for a settle that failed, [`WitnessRestoreError::NotPlain`]
    /// for a name of the witness here that is not the state root's alone, and
    /// [`WitnessRestoreError::Store`] for a witness that cannot be read for a cause that is no
    /// damage.
    pub fn preflight(
        &self,
        staged: &ControlStore,
        rerun: bool,
        scratch: &Path,
    ) -> Result<WitnessPreflight, WitnessRestoreRefused> {
        let mut settled = Vec::new();
        match self.preflight_into(staged, rerun, scratch, &mut settled) {
            Ok(mut preflight) => {
                preflight.settled = settled;
                Ok(preflight)
            }
            Err(error) => Err(WitnessRestoreRefused { settled, error }),
        }
    }

    fn preflight_into(
        &self,
        staged: &ControlStore,
        rerun: bool,
        scratch: &Path,
        settled: &mut Vec<SettledCommand>,
    ) -> Result<WitnessPreflight, WitnessRestoreError> {
        let stage = match rerun {
            true => RestoreStage::Rerun,
            false => RestoreStage::Preflight,
        };
        let store_error = WitnessRestoreError::at(stage);
        if rerun {
            settled.extend(
                state::settle_restored_witness_commands(self.ledger, self.now)
                    .map_err(WitnessRestoreError::Settle)?,
            );
        }
        let here =
            SerialWitness::read_at_restore(self.state_root, self.ledger).map_err(&store_error)?;
        let mut preflight = WitnessPreflight {
            here: WitnessHereKind::Absent,
            settled: Vec::new(),
            merge: None,
            witnessed: true,
            lost: true,
            rows: BTreeMap::new(),
            past_bound: BTreeMap::new(),
        };
        let scratch_store;
        let target = match &here {
            WitnessHere::Store { store, rows } => {
                state::settle_witness_commands_into(self.ledger, store, self.now, settled)
                    .map_err(WitnessRestoreError::Settle)?;
                store.prune_applied(self.now).map_err(&store_error)?;
                store.prune_quarantine(self.now).map_err(&store_error)?;
                let lost = store.file().map_err(&store_error)?.history_lost.is_some();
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
            WitnessHere::Lost { .. } => {
                // The ledger that the restore puts in place must say that a witness existed, or
                // the merge reads no mark and no store as a first start, and the lost history of
                // this node is forgotten (A-001, ADR-317 point 6).
                staged.mark_witness_since(self.now).map_err(&store_error)?;
                preflight.here = WitnessHereKind::Lost;
                None
            }
            WitnessHere::Absent => {
                // With no copy, the restore makes a store only where the restored ledger says that
                // a witness existed: then it is lost.
                preflight.witnessed =
                    self.copy.is_some() || staged.witness_since().map_err(&store_error)?.is_some();
                preflight.lost = preflight.witnessed;
                None
            }
        };
        let Some(copy) = self.copy else {
            return Ok(preflight);
        };
        let target = match target {
            Some(store) => store,
            None => {
                scratch_store =
                    SerialWitness::lost_scratch(scratch, self.now).map_err(&store_error)?;
                &scratch_store
            }
        };
        let merge = target
            .preview_merge(copy, staged, self.now)
            .map_err(WitnessRestoreError::Merge)?;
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

    /// The merge, after the files of the restore are in place: `ledger` is the restored ledger.
    /// It settles that ledger's rows at `received` as `unknown`, opens the witness as a start does
    /// ([`SerialWitness::open_at_restore`]), merges the copy, and writes the mark `witness_since`
    /// where a store stands. Where no store stands and the archive carries no copy, it changes
    /// nothing of the witness.
    ///
    /// # Errors
    ///
    /// As [`WitnessRestore::preflight`], with each settle that the merge wrote. The mark of the
    /// restore stands, so a run of the same archive takes it up again.
    pub fn merge(&self) -> Result<WitnessRestored, WitnessRestoreRefused> {
        let mut settled = Vec::new();
        match self.merge_into(&mut settled) {
            Ok(mut restored) => {
                restored.settled = settled;
                Ok(restored)
            }
            Err(error) => Err(WitnessRestoreRefused { settled, error }),
        }
    }

    fn merge_into(
        &self,
        settled: &mut Vec<SettledCommand>,
    ) -> Result<WitnessRestored, WitnessRestoreError> {
        let store_error = WitnessRestoreError::at(RestoreStage::Merge);
        settled.extend(
            state::settle_restored_witness_commands(self.ledger, self.now)
                .map_err(WitnessRestoreError::Settle)?,
        );
        let opened = SerialWitness::open_at_restore(
            self.state_root,
            self.ledger,
            self.now,
            self.copy.is_some(),
        )
        .map_err(&store_error)?;
        let Some(start) = opened else {
            return Ok(WitnessRestored {
                found: None,
                settled: Vec::new(),
                merge: None,
                marked: false,
            });
        };
        let merge = match self.copy {
            Some(copy) => {
                let merge = start
                    .store
                    .merge(copy, self.ledger, self.now)
                    .map_err(WitnessRestoreError::Merge)?;
                settled.extend(merge.settled.iter().cloned());
                Some(merge)
            }
            None => None,
        };
        self.ledger
            .mark_witness_since(self.now)
            .map_err(&store_error)?;
        Ok(WitnessRestored {
            found: Some(start.found),
            settled: Vec::new(),
            merge,
            marked: true,
        })
    }
}

/// The line of a restore for one settle of an audited command, in the words of the line of a
/// start.
pub fn restore_settle_line(settled: &SettledCommand) -> String {
    let command: String = settled
        .command
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect();
    let Some(intent) = settled.summary.as_deref() else {
        return format!(
            "the restore settled entry {command} of the serial witness as unknown: its audit row \
             is gone, so nothing says which rows its command intended. Read the rows of the \
             witness after the restore, and run the command again where they are not what you \
             meant"
        );
    };
    match settled.state {
        AuditState::Applied => format!(
            "the restore settled command {command} of the serial witness, which did not finish: \
             it landed ({intent})"
        ),
        AuditState::Failed => format!(
            "the restore settled command {command} of the serial witness, which did not finish: \
             it did not land, so run it again ({intent})"
        ),
        AuditState::Unknown | AuditState::Received => format!(
            "the restore settled command {command} of the serial witness as unknown: nothing \
             proves whether it landed. Compare the rows of the witness with {intent}, and run it \
             again where they differ"
        ),
    }
}

/// What the revision of a restore does with one zone, as its preview says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// The serial of the zone moves from `from` to `to`, past the serial `past` that this node
    /// served.
    Moves { from: u32, to: u32, past: u32 },
    /// The zone serves nothing, for the reason with its way out.
    Stops(String),
    /// The row of the apex holds the mark of a spent history at `serial` (ADR-308). The gate of
    /// this build does not read the mark until task 11g2, so the zone serves: the preview says what
    /// the revision does, and names the mark (C-002).
    Spent { serial: u32 },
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
            RestoreOutcome::Spent { serial } => format!(
                "zone {} ({}): the serial witness holds the mark of a spent history at serial \
                 {serial}. A change that finds no serial past it stops the zone until `tadoru \
                 zone witness reset {}`",
                self.zone, self.apex, self.apex
            ),
        }
    }
}

/// The judgment of each zone of `restored`, the revision that a restore puts back, against the
/// rows that `preflight` says stand after it, at `now`: each zone that moves, and each that stops.
/// It judges the files, as the gate of the revision does for a zone that serves them. A zone that
/// its journal serves can move once more at the next start (SWA-12).
pub fn restore_judgments(
    restored: &crate::Unserved,
    preflight: &WitnessPreflight,
    now: i64,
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
        if let Some((first, serial)) = preflight.past_bound.get(&apex) {
            judged.push(stop(super::past_bound_reason(name, *first, *serial)));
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
        if let Some(row) = row.as_ref().filter(|row| row.spent_at.is_some()) {
            judged.push(RestoreJudgment {
                zone: zone.id().clone(),
                apex: name.to_string(),
                outcome: RestoreOutcome::Spent { serial: row.serial },
            });
        }
        let held = row.as_ref().and_then(super::witnessed_of);
        let scheme = zone.overrides().serial().unwrap_or(defaults);
        let serial = zone.soa().serial;
        match zone::Witnessed::judge(
            held.as_ref(),
            preflight.lost,
            (serial, zone.digest()),
            scheme,
            super::system_time(now),
        ) {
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
                judged.push(stop(super::gate::stop_text(zone, row.as_ref(), why)));
            }
        }
    }
    judged
}
