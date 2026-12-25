//! The key files of the signed zones in a restore: what happens at the slot of each zone, and which
//! key file each held zone gets.
//!
//! The slot of a zone is its `keys.toml`, under the id and the apex that the restored revision
//! gives. A restore puts a key of the archive only into an empty slot. It moves and replaces no key
//! file of this node, because a key of an archive can be older than a change of the keys. A preview
//! and a run make the plan with one call, which changes nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::fs::File;
use std::path::{Path, PathBuf};

use dns_proto::{Name, Serial};
use signer::{KeyFile, KeyFileError, KeyFileId, KeyFileVerdict};
use state::backup::StagedKey;
use state::{HoldWord, SigningRows, WitnessRows};
use zone::{RowState, Witnessed, ZoneId};
use zone_store::journal::FrozenJournal;

use super::command::raise_room;
use super::{WitnessPreflight, apex_key, apex_shown, thaw, witnessed_of};
use crate::command::{KeyCommit, KeyFileFault, KeyFiles, KeyStand};

/// What stands at the slot of a zone on this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Here {
    Empty,
    Reads(KeyFileId),
    OtherApex,
    Damaged(KeyFileFault),
}

/// What the archive has for the slot of a zone.
enum FromArchive {
    Nothing,
    Sealed,
    TooLong,
    Damaged(KeyFileError),
    /// Of a later build.
    Later,
    /// It does not load now, and it can be a good one. The slot has a key that reads.
    Unloaded(KeyFileError),
    Reads(KeyFile),
}

struct Slot {
    zone: ZoneId,
    apex: Name<'static>,
    here: Here,
    archive: FromArchive,
}

impl Slot {
    /// The key file of the archive that the restore puts into the slot.
    fn placed(&self) -> Option<&KeyFile> {
        match (&self.here, &self.archive) {
            (Here::Empty, FromArchive::Reads(file)) => Some(file),
            _ => None,
        }
    }

    /// The key file that reads for the zone at the slot after the restore.
    fn after(&self) -> Option<KeyFileId> {
        match self.here {
            Here::Reads(identity) => Some(identity),
            _ => self.placed().map(KeyFile::identity),
        }
    }

    fn path(&self, state_root: &Path) -> PathBuf {
        slot_of(state_root, &self.zone)
    }
}

/// The directory of the key files, in the state root.
const KEYS_DIR: &str = "secrets/dnssec";

/// The path of the key file of `zone` under `state_root`.
fn slot_of(state_root: &Path, zone: &ZoneId) -> PathBuf {
    let directory = state_root.join(KEYS_DIR).join(zone.as_str());
    directory.join("keys.toml")
}

/// The plan of a restore for the key files. It holds keys, so it has no `Debug`.
pub struct RestoreKeys {
    slots: Vec<Slot>,
    /// The ids of key files of the archive that the restored revision has no zone for.
    unzoned: Vec<ZoneId>,
    /// Whether a restore stood unfinished before this run, so a key at a slot can be one that it
    /// placed.
    unfinished: bool,
    known: bool,
}

impl RestoreKeys {
    /// The plan where no key file stands here or in the archive: it does nothing.
    pub const NONE: Self = Self {
        slots: Vec::new(),
        unzoned: Vec::new(),
        unfinished: false,
        known: false,
    };

    /// Read each slot of `zones`, the zones of the restored revision, and the key files of
    /// `archive`. `unfinished` says that a restore stood unfinished here before this run.
    ///
    /// # Errors
    ///
    /// The words of the refusal, before anything changed: a key file here that does not read now or
    /// that a later build wrote, or a staged file that does not open or whose key does not load,
    /// where no key that reads has its slot. The restore cannot tell what such a file is, so it does
    /// not go on beside it.
    pub fn plan(
        (files, state_root): (&dyn KeyFiles, &Path),
        zones: &[(ZoneId, Name<'static>)],
        archive: Vec<(ZoneId, StagedKey)>,
        unfinished: bool,
    ) -> Result<Self, String> {
        let unread = |path: &Path, why: &dyn Display| {
            format!(
                "the key file {} cannot be judged ({why}), so this restore cannot tell whether the \
                 zone has its keys. Nothing was replaced. Make it read, or move it to another name \
                 with the server stopped, then restore again",
                path.display()
            )
        };
        let directory = state_root.join(KEYS_DIR);
        let here: BTreeSet<ZoneId> = files
            .zones()
            .map_err(|fault| unread(&directory, &fault))?
            .into_iter()
            .collect();
        let mut archive: BTreeMap<ZoneId, StagedKey> = archive.into_iter().collect();
        let mut known = !archive.is_empty();
        let mut slots = Vec::new();
        for (zone, apex) in zones {
            let archived = archive.remove(zone);
            if archived.is_none() && !here.contains(zone) {
                continue;
            }
            let here = match files.read(zone, apex) {
                Ok(None) => Here::Empty,
                Ok(Some(file)) => Here::Reads(file.identity()),
                Err(KeyFileFault::Content(KeyFileError::OtherApex)) => Here::OtherApex,
                Err(fault) if fault.verdict() == KeyFileVerdict::Damaged => Here::Damaged(fault),
                Err(fault) => return Err(unread(&slot_of(state_root, zone), &fault)),
            };
            let slot = Slot {
                here,
                archive: match archived {
                    None => FromArchive::Nothing,
                    Some(StagedKey::Sealed) => FromArchive::Sealed,
                    Some(StagedKey::TooLong) => FromArchive::TooLong,
                    Some(StagedKey::At(path)) => {
                        let read = File::open(&path)
                            .map_err(|error| KeyFileError::Unread(error.kind()))
                            .and_then(|mut file| KeyFile::read_from(apex, &mut file));
                        match read {
                            Ok(file) => FromArchive::Reads(file),
                            Err(KeyFileError::Version) => FromArchive::Later,
                            // The file can be a good one, and the next run can read it.
                            Err(error @ (KeyFileError::Unread(_) | KeyFileError::Key(_))) => {
                                if !matches!(here, Here::Reads(_)) {
                                    return Err(not_loaded(apex, &error, unfinished));
                                }
                                FromArchive::Unloaded(error)
                            }
                            Err(error) => FromArchive::Damaged(error),
                        }
                    }
                },
                zone: zone.clone(),
                apex: apex.clone(),
            };
            known |= slot.here != Here::Empty;
            slots.push(slot);
        }
        // A key file of a zone that the restored revision lacks says that a zone was signed here.
        // Its content does not count, so one that does not read says the same.
        known = known
            || here
                .iter()
                .filter(|id| !zones.iter().any(|(zone, _)| zone == *id))
                .any(|id| !matches!(files.current(id), Ok(None)));
        Ok(Self {
            slots,
            unzoned: archive.into_keys().collect(),
            unfinished,
            known,
        })
    }

    /// Whether a key file stands here or in the archive. Where no witness says which zones were
    /// signed, these facts are then lost.
    pub fn known(&self) -> bool {
        self.known
    }

    fn slot(&self, apex: &[u8]) -> Option<&Slot> {
        self.slots.iter().find(|slot| apex_key(&slot.apex) == apex)
    }

    /// Which key file the zone of `apex`, in the lowercased wire form, gets. `own` is the identity
    /// of the key file with which this node last signed the zone. No other file is known to be of
    /// this node: a restore before this one can have placed it.
    pub fn word(&self, apex: &[u8], own: Option<&[u8; 32]>) -> HoldWord {
        match self.slot(apex).and_then(Slot::after) {
            None => HoldWord::None,
            Some(identity) if own == Some(identity.octets()) => HoldWord::Node,
            Some(_) => HoldWord::Archive,
        }
    }

    /// Each apex whose slot keeps a key that an unfinished restore can have placed, with the
    /// identity of the key. The zone is held unless this node signed with that key, also where no
    /// witness names the apex: the reason went with that restore. So it is where this archive has
    /// the same key, because it can be older than the first signed version of the zone.
    pub fn unproved(&self) -> Vec<(Vec<u8>, [u8; 32])> {
        self.slots
            .iter()
            .filter(|_| self.unfinished)
            .filter_map(|slot| match slot.here {
                Here::Reads(here) => Some((apex_key(&slot.apex), *here.octets())),
                _ => None,
            })
            .collect()
    }

    /// Whether a key of the archive waits for its empty slot.
    pub fn waits(&self) -> bool {
        self.slots.iter().any(|slot| slot.placed().is_some())
    }

    /// Whether the published `rows` of the signing still fit the slots, so a run can end the
    /// restore on them: no key waits for its place, and no hold needs another word.
    pub fn fits(&self, rows: &SigningRows) -> bool {
        let own = |apex: &[u8]| {
            let mut served = rows.served_signed.iter();
            served.find(|row| row.apex == apex).and_then(|row| row.key)
        };
        let held = |apex: &[u8]| rows.holds.iter().any(|hold| hold.apex == apex);
        !self.waits()
            && rows.holds.iter().all(|hold| {
                hold.word == HoldWord::Archive
                    || hold.word == self.word(&hold.apex, own(&hold.apex).as_ref())
            })
            && self
                .unproved()
                .iter()
                .all(|(apex, key)| held(apex) || own(apex) == Some(*key))
    }

    /// Put each key of the plan into its empty slot, under the mark of the restore, and sync each
    /// key that counts, also one that stood there: the run before can have stopped between its
    /// rename and its sync. `step` runs at each point where a cut matters.
    ///
    /// # Errors
    ///
    /// The words of the failure. The mark stays, and a run again looks at each slot again.
    pub fn place(
        &self,
        files: &dyn KeyFiles,
        step: &mut dyn FnMut(&'static str) -> Result<(), String>,
    ) -> Result<usize, String> {
        let mut placed = 0;
        for slot in &self.slots {
            let failed = |why: KeyFileFault| {
                format!(
                    "the signing keys of {} are not in place: {why}. The restore is not finished, \
                     and its mark stays. Look at the disk first, then run the same archive again",
                    slot.apex
                )
            };
            let zone = &slot.zone;
            if let Some(file) = slot.placed() {
                step("before a key file is prepared")?;
                // The next file belongs to a decision that this restore ends.
                files.discard(zone).map_err(failed)?;
                let identity = files
                    .prepare(zone, &slot.apex, None, file)
                    .map_err(failed)?;
                step("before a key file is placed")?;
                match files.commit(zone, None, identity) {
                    KeyCommit::Written => placed += 1,
                    KeyCommit::NotWritten(fault) | KeyCommit::Unknown(fault) => {
                        return Err(failed(fault));
                    }
                }
            }
            if let Some(identity) = slot.after() {
                match files.confirm(zone, Some(identity), identity) {
                    Ok(KeyStand::To) => {}
                    Ok(_) => return Err(failed(KeyFileFault::Other)),
                    Err(fault) => return Err(failed(fault)),
                }
            }
        }
        Ok(placed)
    }

    /// What the restore does at each slot, for the preview and the run.
    pub fn lines(&self, state_root: &Path) -> Vec<String> {
        let mut lines: Vec<String> = self
            .slots
            .iter()
            .flat_map(|slot| slot_lines(slot, state_root))
            .collect();
        for (apex, _) in self.unproved() {
            if let Some(slot) = self.slot(&apex) {
                lines.push(format!(
                    "{} is not known to be of this node: a restore that did not finish can have \
                     put it there",
                    slot.path(state_root).display()
                ));
            }
        }
        lines.extend(self.unzoned.iter().map(|zone| {
            format!(
                "the signing keys of the zone id {zone} in the archive are left out, because the \
                 restored configuration has no zone with that id"
            )
        }));
        lines
    }

    /// The way out of the hold of `apex`: see [`hold_steps`].
    pub fn steps(&self, apex: &[u8], facts: &HeldFacts<'_>, state_root: &Path) -> String {
        let (zone, row) = facts.judged(state_root);
        let archived = match self.slot(apex).map(|slot| &slot.archive) {
            Some(FromArchive::Reads(_) | FromArchive::Sealed) => Archived::Yes,
            Some(FromArchive::Later) => Archived::ByLaterBuild,
            _ => Archived::No,
        };
        let at = match self.slot(apex).map(|slot| (slot, slot.after(), slot.here)) {
            Some((_, Some(_), _)) => HeldSlot::Reads,
            None | Some((_, None, Here::Empty)) => HeldSlot::Empty { archived },
            Some((slot, None, _)) => {
                let path = slot.path(state_root);
                HeldSlot::Blocked {
                    aside: free_name(&path),
                    path,
                    archived,
                }
            }
        };
        hold_steps(&apex_shown(apex), &zone, &at, row)
    }
}

/// The refusal for a key of the archive that does not load, and that can be a good one. A restore
/// with no passphrase is no way out over an unfinished one: that run is refused.
fn not_loaded(apex: &Name<'_>, error: &KeyFileError, unfinished: bool) -> String {
    let ways = match unfinished {
        false => "restore with no passphrase, which leaves every secret of the archive out",
        true => {
            "the restore that did not finish still needs an end: run the archive of that restore \
             again, or another archive with --replace-unfinished. Or restore this archive into new \
             empty roots with no passphrase, which leaves every secret of it out"
        }
    };
    format!(
        "the signing keys of {apex} in the archive cannot be judged ({error}), and they can be \
         good. Nothing was replaced. Restore again. If that fails too, {ways}"
    )
}

/// What a restore leaves at the apex of a zone that is held.
pub struct HeldFacts<'a> {
    /// The zone of the restored configuration at the apex, and its journal where that is frozen.
    pub zone: Option<(&'a zone::Zone, Option<FrozenJournal>)>,
    row: Option<Witnessed>,
    /// Whether the row is past its bound or has the mark of a spent history.
    ended: bool,
    /// The mark of a lost history of the store.
    lost: bool,
}

impl HeldFacts<'_> {
    /// What the witness says of `apex` after the restore of `preflight`, with no zone.
    pub fn after(preflight: &WitnessPreflight, apex: &[u8]) -> Self {
        let row = preflight.rows.get(apex);
        Self {
            zone: None,
            row: preflight.witnessed_at(apex),
            ended: preflight.past_bound.contains_key(apex)
                || row.is_some_and(|row| row.spent_at.is_some()),
            lost: preflight.lost,
        }
    }

    /// What the published `rows` say of `apex`, with no zone. `lost` is the mark of their store.
    pub fn published(rows: &WitnessRows, lost: bool, apex: &[u8]) -> Self {
        let row = rows.rows.iter().find(|row| row.apex == apex);
        Self {
            zone: None,
            row: row.and_then(witnessed_of),
            ended: rows.past_bound.iter().any(|row| row.apex == apex)
                || row.is_some_and(|row| row.spent_at.is_some()),
            lost,
        }
    }

    fn judged(&self, state_root: &Path) -> (HeldZone, HeldRow) {
        // The steps end the freeze of a damaged journal before the row, so its head bounds nothing.
        let (zone, head) = match self.zone {
            None => (HeldZone::Gone, None),
            Some((_, None)) => (HeldZone::There, None),
            Some((zone, Some(FrozenJournal::Damaged(_)))) => {
                let id = zone.id().clone();
                let journal = state_root.join(crate::ZONES_DIR).join(id.as_str());
                let journal = journal.join(zone_store::journal::FILE);
                let aside = free_name(&journal);
                let zone = HeldZone::Damaged {
                    zone: id,
                    journal,
                    aside,
                };
                (zone, None)
            }
            Some((zone, Some(FrozenJournal::Whole(freeze)))) => {
                let head = freeze.serial;
                // A row past its bound is not here, and its reset keeps the serial, so nothing says
                // that the zone is past it. A row that a raise comes before judges nothing, and
                // gives a bump too.
                let bump = (self.ended && self.row.is_none())
                    || thaw::needs_bump(zone, head, (self.row.as_ref(), self.lost));
                let zone = zone.id().clone();
                (HeldZone::Frozen { zone, bump }, Some(head))
            }
        };
        let row = HeldRow::of((self.row.as_ref(), self.ended, self.lost), head);
        (zone, row)
    }
}

/// A command that the steps of a restore print. Its `Display` is the one place that writes such a
/// command, so each argument of it passes [`quoted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrintedCommand<'a> {
    /// With a place for the serial, which the person fills in.
    Raise {
        apex: &'a str,
    },
    Reset {
        apex: &'a str,
    },
    Thaw {
        zone: &'a ZoneId,
        bump: bool,
    },
    /// Make the journal again, empty, with no freeze.
    Remake {
        zone: &'a ZoneId,
    },
    /// The argument of the import comes with the command itself.
    Import,
    Serve {
        apex: &'a str,
    },
    Leave {
        apex: &'a str,
    },
    /// A file that came to `to` since then stays.
    Move {
        from: &'a str,
        to: &'a str,
    },
}

impl Display for PrintedCommand<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The command line takes an argument with a dash in front for an option.
        let name = |apex: &str| match apex.strip_prefix('-') {
            Some(rest) => quoted(&format!("\\045{rest}")),
            None => quoted(apex),
        };
        let id = |zone: &ZoneId| {
            let dash = match zone.as_str().starts_with('-') {
                true => "-- ",
                false => "",
            };
            format!("{dash}{}", quoted(zone.as_str()))
        };
        match self {
            Self::Raise { apex } => {
                write!(out, "tadoru zone witness raise {} <serial>", name(apex))
            }
            Self::Reset { apex } => write!(out, "tadoru zone witness reset {}", name(apex)),
            Self::Thaw { zone, bump } => {
                let bump = if *bump { " --serial-bump" } else { "" };
                write!(out, "tadoru zone thaw{bump} {}", id(zone))
            }
            Self::Remake { zone } => write!(out, "tadoru zone journal remake {}", id(zone)),
            Self::Import => out.write_str("tadoru zone signing import"),
            Self::Serve { apex } => {
                write!(out, "tadoru zone signing override {} --serve", name(apex))
            }
            Self::Leave { apex } => {
                write!(out, "tadoru zone signing override {} --leave", name(apex))
            }
            Self::Move { from, to } => write!(out, "mv -n -- {} {}", quoted(from), quoted(to)),
        }
    }
}

/// `text` as one argument for a shell, which takes it as it is.
fn quoted(text: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._/".contains(&byte);
    match !text.is_empty() && text.bytes().all(plain) {
        true => String::from(text),
        false => format!("'{}'", text.replace('\'', r"'\''")),
    }
}

/// What the restored configuration does with a zone that is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldZone {
    /// It has no such zone.
    Gone,
    There,
    /// The journal of the zone is frozen. `bump` says that its thaw needs `--serial-bump`.
    Frozen {
        zone: ZoneId,
        bump: bool,
    },
    /// A damaged frame follows the freeze of `journal`, so the start stops the zone, and no thaw
    /// takes it. After a restore no cut and no remake takes it either, because the restored revision
    /// does not know the journal. `aside` is a free name beside it.
    Damaged {
        zone: ZoneId,
        journal: PathBuf,
        aside: PathBuf,
    },
}

/// What stands at the slot of a zone that is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldSlot {
    Reads,
    /// A file that is no key file of the zone. `aside` is a free name beside it.
    Blocked {
        path: PathBuf,
        aside: PathBuf,
        archived: Archived,
    },
    Empty {
        archived: Archived,
    },
}

/// What a run of the restore again can bring for the slot of a zone that is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Archived {
    No,
    /// A run with the passphrase brings the key file.
    Yes,
    /// The key file is of a later build, so a run of that build brings it.
    ByLaterBuild,
}

/// What the serial witness says of a zone that is held, after the restore. In each case but the
/// first, the zone answers nothing before a command of the witness, on either way out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldRow {
    Serves,
    /// The restore brought the row. A raise takes a serial from `lowest` to `highest`.
    Fenced {
        lowest: Serial,
        highest: Serial,
    },
    /// The history was lost, and the apex has no row.
    Missing,
    /// The history of the apex has no serial left for a raise.
    Ended,
}

impl HeldRow {
    /// By the row of the apex, by `ended` and `lost` of [`HeldFacts`], and by `head`, where the zone
    /// is frozen. The order is that of the stops. A fenced row that no raise can pass needs the
    /// reset, as the raise itself says.
    fn of((row, ended, lost): (Option<&Witnessed>, bool, bool), head: Option<Serial>) -> Self {
        match row {
            _ if ended => Self::Ended,
            Some(row) if row.state() == RowState::Fenced => {
                match raise_room(row.first(), row.serial(), head) {
                    Some((lowest, highest)) => Self::Fenced { lowest, highest },
                    None => Self::Ended,
                }
            }
            None if lost => Self::Missing,
            Some(_) | None => Self::Serves,
        }
    }

    fn step(self, apex: &str) -> Option<String> {
        let (raise, reset) = (
            PrintedCommand::Raise { apex },
            PrintedCommand::Reset { apex },
        );
        let step = match self {
            Self::Serves => return None,
            // A reset starts the history again at the serial of the row, so a raise after it
            // reaches further.
            Self::Fenced { lowest, highest } => format!(
                "run `{raise}` with a serial from {lowest} to {highest} that is past each serial \
                 that a secondary holds. If no serial of that range is past each of them, first \
                 run `{reset}`, and then the raise"
            ),
            Self::Missing => {
                format!("run `{raise}` with a serial past each serial that a secondary holds")
            }
            Self::Ended => format!("run `{reset}`"),
        };
        Some(format!("with the server stopped, {step}"))
    }
}

/// The end of the damaged journal of `zone`, where it has one.
fn repair(zone: &HeldZone) -> Option<String> {
    let HeldZone::Damaged {
        zone,
        journal,
        aside,
    } = zone
    else {
        return None;
    };
    Some(format!(
        "with the server stopped, move the damaged journal of the zone out of the way: {}. Then run \
         `{}`, which makes an empty journal for the files of the archive",
        moved((journal, aside), crate::ZONES_DIR),
        PrintedCommand::Remake { zone }
    ))
}

/// What a person does to end the hold of the zone `apex`, in order, in one line. It comes from what
/// is there and not from the word of the hold, which only says whether evidence can end it.
pub fn hold_steps(apex: &str, zone: &HeldZone, slot: &HeldSlot, row: HeldRow) -> String {
    let leave = format!("run `{}`", PrintedCommand::Leave { apex });
    if *zone == HeldZone::Gone {
        return format!("{apex}: the zone is gone. To end its hold, {leave}");
    }
    // The server serves only once it runs again, and only then can it sign.
    let start = || String::from("start the server");
    let mut steps = Vec::new();
    let archived = match slot {
        HeldSlot::Reads => Archived::No,
        HeldSlot::Empty { archived } => *archived,
        HeldSlot::Blocked {
            path,
            aside,
            archived,
        } => {
            steps.push(format!(
                "stop the server, and move the key file that does not fit out of the way: {}",
                moved((path, aside), KEYS_DIR)
            ));
            *archived
        }
    };
    match archived {
        Archived::No => {}
        Archived::Yes => steps.push(String::from(
            "run this restore again, with the passphrase of the archive, which puts the key file \
             of the archive in place",
        )),
        Archived::ByLaterBuild => steps.push(String::from(
            "if you have the later build that wrote the archive, run this restore again with it, \
             which puts the key file of the archive in place, and follow its steps. If not, go on",
        )),
    }
    let again = archived == Archived::Yes;
    if !again {
        steps.extend(repair(zone));
        steps.extend(row.step(apex));
        if *slot != HeldSlot::Reads {
            steps.push(format!(
                "bring the key with `{}`, or make a new key and put its DS at the parent of the \
                 zone",
                PrintedCommand::Import
            ));
        }
        steps.push(start());
        steps.push(format!("run `{}`", PrintedCommand::Serve { apex }));
    }
    let mut out = format!(
        "{apex}: to serve the zone signed again, {}",
        steps.join(". Then ")
    );
    // Also with a key that reads: a zone that never was served signed has no version to serve.
    let thaw = match zone {
        HeldZone::Frozen { zone, bump } => Some(PrintedCommand::Thaw { zone, bump: *bump }),
        HeldZone::Damaged { .. } | HeldZone::There | HeldZone::Gone => None,
    };
    if *zone != HeldZone::There || !again {
        let mut steps: Vec<_> = repair(zone)
            .into_iter()
            .chain(row.step(apex))
            .chain([start()])
            .collect();
        steps.extend(thaw.map(|thaw| format!("run `{thaw}`")));
        steps.push(leave);
        out.push_str(". Or, to end its signing, ");
        out.push_str(&steps.join(". Then "));
    }
    out
}

/// A name beside `path` that no file has, so a move to it replaces nothing.
fn free_name(path: &Path) -> PathBuf {
    let named = |number: u32| {
        let mut name = path.as_os_str().to_owned();
        name.push(".aside");
        if number > 1 {
            name.push(format!("-{number}"));
        }
        PathBuf::from(name)
    };
    let mut number = 1;
    while named(number).symlink_metadata().is_ok() {
        number += 1;
    }
    named(number)
}

/// How a person moves the file `path` of a zone, in its directory below `within` of the state root,
/// to `aside`: by a command, or in words where no line can show the path as it is.
fn moved((path, aside): (&Path, &Path), within: &str) -> String {
    let shown = |path: &'_ Path| {
        let text = path.to_str()?;
        (!text.chars().any(char::is_control)).then(|| String::from(text))
    };
    if let (Some(from), Some(to)) = (shown(path), shown(aside)) {
        let (from, to) = (from.as_str(), to.as_str());
        return format!("run `{}`", PrintedCommand::Move { from, to });
    }
    let zone = path.parent().and_then(Path::file_name).unwrap_or_default();
    format!(
        "in the directory {within}/{} of the state root, give {} another name that no file there has",
        zone.display(),
        path.file_name().unwrap_or_default().display()
    )
}

/// What the restore does at one slot.
fn slot_lines(slot: &Slot, state_root: &Path) -> Vec<String> {
    let at = slot.path(state_root);
    let (path, apex) = (at.display(), &slot.apex);
    let mut lines = Vec::new();
    match slot.here {
        Here::Empty => {}
        Here::Reads(_) => lines.push(format!("{path} stays: it holds signing keys of {apex}")),
        Here::OtherApex => lines.push(format!(
            "{path} stays, and nothing uses it: it holds keys of another zone than {apex}"
        )),
        Here::Damaged(fault) => lines.push(format!(
            "{path} stays, and nothing uses it: it is damaged ({fault})"
        )),
    }
    let left_out = |why: &str| {
        format!("the signing keys of {apex} in the archive are left out, because {why}")
    };
    match (&slot.archive, slot.here) {
        (FromArchive::Nothing, _) => {}
        (FromArchive::Sealed, _) => {
            lines.push(left_out("this run has no passphrase for the archive"));
        }
        (FromArchive::TooLong, _) => {
            lines.push(left_out("the entry is longer than a key file can be"));
        }
        (FromArchive::Damaged(error), _) => {
            lines.push(left_out(&format!("they do not read ({error})")));
        }
        (FromArchive::Unloaded(error), _) => {
            lines.push(left_out(&format!(
                "they do not load now ({error}), and the key file here stays in any case"
            )));
        }
        (FromArchive::Later, _) => {
            lines.push(left_out(
                "a later build wrote them, and this one does not read them",
            ));
        }
        (FromArchive::Reads(_), Here::Empty) => {
            lines.push(format!(
                "{path} comes from the archive, with signing keys of {apex}"
            ));
        }
        (FromArchive::Reads(file), Here::Reads(here)) if file.identity() == here => {}
        (FromArchive::Reads(_), _) => lines.push(left_out(&format!(
            "a restore puts no key over another file. To take the keys of the archive, stop the \
             server, {}, and restore again",
            moved((&at, &free_name(&at)), KEYS_DIR)
        ))),
    }
    lines
}

/// Whether `octets` read as the key file of `apex`, for a backup, which seals these same octets.
///
/// # Errors
///
/// Why they do not read.
pub fn key_file_reads(apex: &Name<'_>, mut octets: &[u8]) -> Result<(), KeyFileError> {
    KeyFile::read_from(apex, &mut octets).map(drop)
}

/// A new key file of `apex` with its identity, for a test, also of another crate: only `signer`
/// writes these files, and only to a file.
///
/// # Panics
///
/// Where the crypto library makes no key, or the directory for temporary files takes no file.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
#[allow(clippy::expect_used)]
pub fn key_file_for_tests(apex: &Name<'_>) -> (Vec<u8>, [u8; 32]) {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::sync::atomic::{AtomicU32, Ordering};

    use signer::{KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, SigningAlgorithm, StoredKey};

    static NEXT: AtomicU32 = AtomicU32::new(0);
    let (algorithm, role) = (NewKeyAlgorithm::EcdsaP256Sha256, KeyRole::Csk);
    let key = StoredKey::generate(algorithm, role, RolloverState::Active).expect("a new key");
    let of = SigningAlgorithm::EcdsaP256Sha256;
    let file = KeyFile::new(1, apex, of, KeyMode::Csk, vec![key]).expect("a set of one key");
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("tadoru-test-key-{}-{number}", std::process::id());
    let path = std::env::temp_dir().join(name);
    let mut options = std::fs::OpenOptions::new();
    let to = options.write(true).create_new(true).mode(0o600).open(&path);
    file.write_to(&to.expect("a temporary file"))
        .expect("the text of the key file");
    let octets = std::fs::read(&path).expect("the text of the key file");
    std::fs::remove_file(path).expect("the temporary file goes");
    (octets, *file.identity().octets())
}

// The tests make their keys with `key_file_for_tests`, which a release build has not.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "restore_keys_tests.rs"]
mod tests;
