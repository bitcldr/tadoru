//! The frozen journals of a restore.
//!
//! An archive carries no journal, so each journal of the state root stays over a restore. A journal
//! that ends in a freeze that stands keeps its zone frozen at its head H, and a thaw from H must
//! move past the row of the apex in one frame. The merge of a restore can raise that row past the
//! reach of every thaw frame. The revision of the restore would then stop the zone, after the files
//! are replaced. So the restore asks here before its mark, while nothing is replaced:
//! [`frozen_past_restore`] gives each journal that the rows of the preflight leave out of reach,
//! and each journal that does not say whether its zone is frozen. It reads the files, so a state
//! root whose manager does not open is checked too, and the ledger where the manager opens, which
//! says whether a cut or a remake left the freeze state of a journal in doubt.

use std::path::Path;

use dns_proto::Serial;
use zone::Origin;

use super::super::ConfigManager;
use super::WitnessPreflight;
use crate::command::signing::guard::Candidate;

/// A journal of the state root that refuses a restore, with the way out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrozenPastRestore {
    /// The journal of `zone` ends in a freeze at `head`, and the row of `apex` after the restore
    /// holds `serial`, 2^31 - 1 or more ahead of it, where no thaw frame from `head` reaches.
    /// `damaged` says that a damaged frame follows the freeze, so the start stops the zone for its
    /// journal and no thaw takes it before a cut.
    PastReach {
        zone: zone::ZoneId,
        apex: String,
        head: Serial,
        serial: Serial,
        damaged: bool,
    },
    /// The journal of `zone`, whose apex `apex` has a row after the restore, does not say whether
    /// the zone is frozen, for the reason `why`.
    Unread {
        zone: zone::ZoneId,
        apex: String,
        why: String,
    },
}

impl std::fmt::Display for FrozenPastRestore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PastReach {
                zone,
                apex,
                head,
                serial,
                damaged: false,
            } => write!(
                formatter,
                "zone {zone} is frozen at serial {head} by its journal here, and the serial \
                 witness holds serial {serial} for {apex} after this restore, too far past it for \
                 a thaw to move past it in one step. Thaw the zone first with `tadoru zone thaw \
                 {zone}`, then restore. A thaw that waits for the next start lands at that start. \
                 Where this server holds no zone {zone}, restore an archive that does not hold it"
            ),
            // The start stops a zone whose journal holds a damaged frame after its freeze, so the
            // thaw refuses it until the cut.
            Self::PastReach {
                zone,
                apex,
                head,
                serial,
                damaged: true,
            } => write!(
                formatter,
                "zone {zone} is frozen at serial {head} by its journal here, before a damaged \
                 frame, and the serial witness holds serial {serial} for {apex} after this \
                 restore, too far past it for a thaw to move past it in one step. With the server \
                 stopped, cut the journal back to the freeze with `tadoru zone journal cut \
                 {zone}`, and state the freeze with `tadoru zone journal settle-freeze {zone} \
                 --frozen-at {head}`. Start the server, thaw the zone with `tadoru zone thaw \
                 {zone}`, and then restore"
            ),
            Self::Unread { zone, apex, why } => write!(
                formatter,
                "the journal of zone {zone} here does not say whether the zone is frozen ({why}), \
                 so this restore cannot hold it to the serial that the serial witness holds for \
                 {apex} after it. With the server stopped, make the journal read where it does \
                 not, with `tadoru zone journal cut {zone}` or `tadoru zone journal remake \
                 {zone}`, and state its freeze state with `tadoru zone journal settle-freeze \
                 {zone}` and `--not-frozen`, or `--frozen-at <serial>` where it was frozen. Then \
                 restore"
            ),
        }
    }
}

/// Where the zone of a frozen journal stands in the running revision, for the way out of a refusal:
/// a thaw, a cut, a remake and a statement of a freeze state take a primary zone of the running
/// revision alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunningKind {
    Primary,
    Stub,
    Absent,
}

impl FrozenPastRestore {
    /// The zone of the journal.
    pub fn zone(&self) -> &zone::ZoneId {
        match self {
            Self::PastReach { zone, .. } | Self::Unread { zone, .. } => zone,
        }
    }

    /// The words of the refusal, with a way out that the running kind of its zone allows, as
    /// `manager` reads it. A primary of the running revision, or a running revision that does not
    /// say, keeps the words of [`std::fmt::Display`]. A stub, or no zone at the id, takes no
    /// command of a journal, so the words name a restore of another archive, or a primary made at
    /// the id first, with the server running, which takes the journal back. They promise no more
    /// than that: the restore run again then names the way out of a primary.
    pub fn line_for(&self, manager: Option<&ConfigManager>) -> String {
        let kind = manager.and_then(|manager| manager.running_kind(self.zone()));
        let (what, first) = match kind {
            Some(RunningKind::Stub) => (
                "runs here as a stub zone",
                "start the server, delete the stub, and make",
            ),
            Some(RunningKind::Absent) => {
                ("is not a zone of this server", "start the server and make")
            }
            Some(RunningKind::Primary) | None => return self.to_string(),
        };
        let zone = self.zone();
        let instead = |commands: &str| {
            format!(
                "Zone {zone} {what}, so no {commands} takes its journal here. Restore an archive \
                 that does not hold zone {zone}, or {first} zone {zone} here as a primary zone, \
                 which takes its journal back. Then stop the server and restore again: the refusal \
                 then names the way out of a zone of this server"
            )
        };
        match self {
            Self::PastReach {
                apex,
                head,
                serial,
                damaged,
                ..
            } => {
                let before = match damaged {
                    true => ", before a damaged frame,",
                    false => "",
                };
                let way = match damaged {
                    true => instead("cut, statement or thaw"),
                    false => instead("thaw"),
                };
                format!(
                    "zone {zone} is frozen at serial {head} by its journal here{before} and the \
                     serial witness holds serial {serial} for {apex} after this restore, too far \
                     past it for a thaw to move past it in one step. {way}"
                )
            }
            Self::Unread { apex, why, .. } => format!(
                "the journal of zone {zone} here does not say whether the zone is frozen ({why}), \
                 so this restore cannot hold it to the serial that the serial witness holds for \
                 {apex} after it. {}",
                instead("cut, remake or statement")
            ),
        }
    }
}

impl ConfigManager {
    /// Where zone `id` stands in the running revision: a primary, a stub, or no zone, where no
    /// revision runs too. `None` where the record of the running revision does not read.
    fn running_kind(&self, id: &zone::ZoneId) -> Option<RunningKind> {
        let Some(revision) = self.generations.current().ok()? else {
            return Some(RunningKind::Absent);
        };
        let record = self.recorded_generation(revision).ok()??;
        let meta = Path::new(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::META);
        if !record.manifest.iter().any(|entry| entry.path == meta) {
            return Some(RunningKind::Absent);
        }
        // From its `zone.toml` alone, so a stub whose other files do not read is still one; a
        // `zone.toml` that does not read says nothing, and the words of a primary stay.
        match self.kind_in(&record, id) {
            super::super::hand_edit::Running::Stub => Some(RunningKind::Stub),
            super::super::hand_edit::Running::Primary => Some(RunningKind::Primary),
            super::super::hand_edit::Running::Unread(_) => None,
        }
    }
}

/// Each journal under `state_root` that refuses the restore whose revision is `restored` and whose
/// rows `preflight` gives: a journal of a zone of the operator in `restored`, by its id, whose apex
/// in `restored` has a row after the restore, and that ends in a freeze whose head that row leaves
/// out of reach of a thaw frame, or that does not say whether it ends in one. A row behind the head
/// needs nothing of the thaw, since any serial ahead of the head is ahead of it. A zone with a
/// signing policy refuses only by a freeze out of reach that a damaged frame follows, because no
/// command brings that journal back after the restore. In each other case its thaw counts from its
/// source alone, and its row is of the signed serial. A journal of a zone id that `restored` does
/// not hold is not checked: a later revision that makes the zone over it judges it. A row past the
/// bound counts as a row: the zone stops `witness-bound` after the restore, and its reset keeps
/// that serial, which a thaw from the head must still pass. Nothing where no witness stands after
/// the restore.
///
/// A journal whose whole frames read thawed and whose last frame is damaged can have lost a freeze
/// there, so it does not say. A whole thawed journal that a cut or a remake made without reading
/// what it replaced does not say either, as the start reads it from the ledger of `manager`. Where
/// no manager opens, nothing reads the ledger, so every whole thawed journal does not say: that
/// fails safe.
pub fn frozen_past_restore(
    state_root: &Path,
    restored: &settings::Unserved,
    preflight: &WitnessPreflight,
    manager: Option<&ConfigManager>,
) -> Vec<FrozenPastRestore> {
    if !preflight.witnessed {
        return Vec::new();
    }
    let zones_dir = state_root.join(crate::ZONES_DIR);
    let mut refused = Vec::new();
    for zone in restored
        .zones
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator)
    {
        let apex_wire = super::apex_of(zone);
        let Some(serial) = preflight
            .rows
            .get(&apex_wire)
            .map(|row| row.content.serial)
            .or_else(|| {
                preflight
                    .past_bound
                    .get(&apex_wire)
                    .map(|(_, serial)| *serial)
            })
        else {
            continue;
        };
        let id = zone.id();
        let apex = zone.apex().to_string();
        let unread = |why: String| FrozenPastRestore::Unread {
            zone: id.clone(),
            apex: apex.clone(),
            why,
        };
        let path = zones_dir.join(id.as_str()).join(zone_store::journal::FILE);
        // Through held directories, so a link, a named pipe or a socket at the place does not
        // say, and no read waits on it.
        let bytes = match zone_store::journal::held::read(state_root, id) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(error) => {
                refused.push(unread(error.to_string()));
                continue;
            }
        };
        let reading = match zone::journal::outline(&bytes) {
            Ok(reading) => reading,
            Err(error) => {
                refused.push(unread(format!("{} does not read: {error}", path.display())));
                continue;
            }
        };
        if reading.header.zone != *id {
            refused.push(unread(format!(
                "{} holds the journal of zone {}",
                path.display(),
                reading.header.zone
            )));
            continue;
        }
        let damaged = matches!(reading.end, zone::journal::End::Damaged { .. });
        let freeze = match reading.state() {
            Ok(zone::journal::Freezing::Frozen(freeze)) => freeze,
            Ok(zone::journal::Freezing::Thawed) if damaged => {
                refused.push(unread(format!(
                    "a damaged frame of {} follows its last whole frame, and can be a freeze",
                    path.display()
                )));
                continue;
            }
            Ok(zone::journal::Freezing::Thawed) => {
                let journal = reading.header.id.octets();
                // Only the ledger says whether a cut or a remake made the journal without reading
                // what it replaced. Where the manager does not open, nothing says, so the journal
                // refuses: that fails safe.
                let doubted = match manager {
                    None => Some(format!(
                        "the ledger of this state root does not open, so nothing says whether a \
                         cut or a remake made {} without reading the journal that it replaced",
                        path.display()
                    )),
                    Some(manager) => manager
                        .doubt_of_reading(
                            id,
                            false,
                            Some(journal),
                            crate::command::journal::updates::ReadFor::Generation,
                        )
                        .map(|_| {
                            format!(
                                "the ledger does not show that the cut or the remake that made {} \
                                 read the journal that it replaced",
                                path.display()
                            )
                        }),
                };
                if let Some(why) = doubted {
                    refused.push(unread(why));
                }
                continue;
            }
            Err(error) => {
                refused.push(unread(format!(
                    "the marks of {} are out of order: {error}",
                    path.display()
                )));
                continue;
            }
        };
        if !freeze.serial.is_ahead_of(serial) && !zone::thaws_past(freeze.serial, serial) {
            refused.push(FrozenPastRestore::PastReach {
                zone: id.clone(),
                apex,
                head: freeze.serial,
                serial,
                damaged,
            });
        }
    }
    let signed = |id: &zone::ZoneId| {
        restored
            .zones
            .iter()
            .any(|zone| zone.id() == id && Candidate::Zone(zone).is_signed())
    };
    refused.retain(|refusal| {
        matches!(refusal, FrozenPastRestore::PastReach { damaged: true, .. })
            || !signed(refusal.zone())
    });
    refused
}
