//! The key `record_expiry` of a zone, judged at the head of the zone, the files of the revision
//! with the journal replayed, when a revision turns it on or off (ADR-334 point 2, reviews
//! ZE-A-001 and ZE-A-002 of `11-console-parity/01-zone-editing.md`).
//!
//! - A turn on, a rollback included, is refused over an expiry time at or before now, so an old
//!   mark or note never deletes a record at once (`expiry-past-on`). It is refused too while the
//!   clock gate does not trust the clock, which could be far behind. A later mark, the text of a
//!   comment before, is named in a warning once the generation is active.
//! - A turn off is refused while the zone at its head, read with the key, holds an expiry time
//!   (`expiry-held`). The journal replays a second time, over the files read with the key on. A
//!   rollback that turns the key off takes the notes of the files that it puts back, which hold no
//!   time, so it clears every time and is not refused.
//!
//! A start and a restore adopt what they find, and a refusal there takes DNS down, so neither is
//! judged by these rules of the key. Every rule of a zone still runs on the files that they read:
//! files that leave no NS of the apex without an expiry time stop a start (ADR-334 point 5,
//! decision 391). The zone clock holds the sweep of a restore onto another state root (ADR-334
//! point 7).

use std::path::{Path, PathBuf};

use super::updates::{ReadFor, ZoneRecord};
use super::{CommandError, ConfigManager, Payload};
use crate::error::{ConfigError, Rule};
use crate::generation::{ConfigGeneration, FileSet};

/// How many records a refusal or a warning names.
const NAMED: usize = 5;

/// The zones whose key `record_expiry` a revision turns on or off, before their journals replay.
#[derive(Default)]
pub(super) struct Turns {
    /// The zones that the revision turns the key on for.
    on: Vec<zone::ZoneId>,
    /// The zones that the revision turns the key off for.
    off: Vec<TurnedOff>,
}

/// A zone that a revision turns the key off for.
struct TurnedOff {
    id: zone::ZoneId,
    /// The zone at the files of the revision read with the key on, which the journal replays over
    /// again. `None` for a rollback, whose files the zone takes exactly.
    marked: Option<zone::Zone>,
}

/// The records with an expiry time still to come of a zone that a revision turns the key on for,
/// logged once the generation is active.
#[derive(Debug)]
pub(super) struct Expiring {
    zone: zone::ZoneId,
    /// Each record, as a line of a zone file, with its expiry time, in canonical DNS order.
    records: Vec<(String, u64)>,
}

impl Expiring {
    /// Write the warning to the log.
    pub(super) fn log(&self) {
        let named: Vec<String> = self
            .records
            .iter()
            .take(NAMED)
            .map(|(line, at)| format!("{line} at {}", moment(*at)))
            .collect();
        tracing::warn!(
            zone = %self.zone,
            records = self.records.len(),
            first = %named.join("; "),
            "record_expiry is on, so the ;expires= mark of each of these records is now the expiry \
             time of the record, the time at which it is to leave the zone. Before the key, the \
             mark was the text of a comment"
        );
    }
}

impl ConfigManager {
    /// The zones of `checked`, the zones of the revision at its files, whose key `record_expiry`
    /// the revision of `payload` turns on or off against the running generation `parent`. `files`
    /// is the file set of the revision. A start and a restore (`Payload::Adopt`) turn nothing.
    ///
    /// A zone that `parent` does not hold had the key off. A zone whose `zone.toml` keeps the
    /// digest that `parent` records keeps its key, and no file of `parent` is read. A `zone.toml`
    /// of `parent` that cannot be read leaves the key of before unknown, so both checks apply.
    pub(super) fn expiry_turns(
        &self,
        payload: &Payload,
        checked: &crate::Unserved,
        parent: Option<&ConfigGeneration>,
        files: &FileSet,
    ) -> Result<Turns, CommandError> {
        let mut turns = Turns::default();
        if matches!(payload, Payload::Adopt) {
            return Ok(turns);
        }
        let rollback = matches!(payload, Payload::Rollback { .. });
        let root = &self.roots.config.path;
        for zone in checked
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
        {
            let id = zone.id();
            let keyed = zone.record_expiry();
            let before = parent.map_or(Some(false), |parent| {
                self.expiry_key_in(parent, files, id, keyed)
            });
            if keyed && before != Some(true) {
                turns.on.push(id.clone());
            }
            if !keyed && before != Some(false) {
                let marked = match rollback {
                    true => None,
                    false => {
                        let parts = crate::zones::parts_in_set(root, files, id)
                            .map_err(CommandError::Invalid)?;
                        let marked =
                            crate::zones::one_with_expiry(root, id, &parts).map_err(|error| {
                                // Files whose every NS of the apex has an expiry time read, and
                                // hold those times, so the turn off meets the rule of the times
                                // that it would leave (decision 396).
                                if error.rule == Some(Rule::ApexNsExpiry) {
                                    return refusal(
                                        root,
                                        id,
                                        Rule::ExpiryHeld,
                                        format!(
                                            "turns the expiry times of zone {id} off, and its \
                                             files hold an expiry time on every NS record of the \
                                             apex. Clear the expiry time of each record first, \
                                             then turn the key off"
                                        ),
                                    );
                                }
                                CommandError::Invalid(ConfigError::invalid(
                                    &meta_of(root, id),
                                    "record_expiry",
                                    format!(
                                        "turns the expiry times of zone {id} off, and its files \
                                         do not read with the key on, so nothing says which \
                                         expiry times they hold: {error}. Fix or delete each \
                                         ;expires= mark first"
                                    ),
                                ))
                            })?;
                        Some(marked)
                    }
                };
                turns.off.push(TurnedOff {
                    id: id.clone(),
                    marked,
                });
            }
        }
        Ok(turns)
    }

    /// The key `record_expiry` of zone `id` in the generation `parent`: off where `parent` holds
    /// no `zone.toml` of the zone, and `keyed`, the key of the revision, where the `zone.toml` of
    /// `files` keeps the digest that `parent` records. `None` where the file of `parent` does not
    /// read.
    fn expiry_key_in(
        &self,
        parent: &ConfigGeneration,
        files: &FileSet,
        id: &zone::ZoneId,
        keyed: bool,
    ) -> Option<bool> {
        let meta = Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META);
        let Some(entry) = parent.manifest.iter().find(|entry| entry.path == meta) else {
            return Some(false);
        };
        if files
            .get(&meta)
            .is_some_and(|(bytes, _)| crate::generation::digest_of(bytes) == entry.digest)
        {
            return Some(keyed);
        }
        let bytes = super::read_recorded(&self.generations.directory(parent.revision), entry)
            .inspect_err(|error| {
                tracing::warn!(
                    zone = %id,
                    %error,
                    "the zone.toml of the running generation does not read, so the check of \
                     record_expiry takes the key of before as unknown"
                );
            })
            .ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        let raw: crate::raw::Zone = toml::from_str(text).ok()?;
        Some(raw.record_expiry == Some(true))
    }

    /// Judge each turn of `turns` on the zones of `snapshot`, the zones of revision `revision` at
    /// their heads under `marks`, at the time `now` in seconds since 1970, with the verdict `clock`
    /// of the clock gate where the process holds one. The records whose expiry times are still to
    /// come in each zone that the key turns on for, or the refusal.
    pub(super) fn judge_expiry_turns(
        &self,
        turns: Turns,
        (snapshot, marks): (&crate::Snapshot, &crate::generation::Marks),
        revision: u64,
        (now, clock): (i64, Option<tadoru_core::Clock>),
    ) -> Result<Vec<Expiring>, CommandError> {
        let root = &self.roots.config.path;
        let now = u64::try_from(now).unwrap_or(0);
        let head_of = |id: &zone::ZoneId| {
            snapshot
                .zones
                .iter()
                .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
        };
        let mut expiring = Vec::new();
        for id in turns.on {
            let Some(head) = head_of(&id) else {
                continue;
            };
            stopped(head, root, "on")?;
            if let Some(clock) = clock.filter(|clock| clock.grace()) {
                return Err(CommandError::Invalid(ConfigError::invalid(
                    &meta_of(root, &id),
                    "record_expiry",
                    format!(
                        "turns the expiry times of zone {id} on, and the clock of this machine is \
                         {}, so nothing says which expiry times have passed. Turn the key on once \
                         a time client sets the clock",
                        clock.as_str()
                    ),
                )));
            }
            let (past, later): (Vec<_>, Vec<_>) =
                timed(head).into_iter().partition(|(_, at)| *at <= now);
            if !past.is_empty() {
                return Err(refusal(
                    root,
                    &id,
                    Rule::ExpiryPastOn,
                    format!(
                        "turns the expiry times of zone {id} on, and the zone, with the changes \
                         of its journal, holds {} that {}: {}. Each would leave the zone at \
                         once. Delete each such ;expires= mark or expiry time, or give it a later \
                         time, first",
                        count(past.len()),
                        match past.len() {
                            1 => "has passed",
                            _ => "have passed",
                        },
                        named(&past)
                    ),
                ));
            }
            if !later.is_empty() {
                expiring.push(Expiring {
                    zone: id,
                    records: later,
                });
            }
        }
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        for TurnedOff { id, marked } in turns.off {
            let Some(head) = head_of(&id) else {
                continue;
            };
            let held = match marked {
                // The journal replays again over the files read with the key on, as the check of
                // the generation read it, so each note keeps where it came from (RE-C-002).
                Some(marked) => {
                    stopped(head, root, "off")?;
                    let again = self
                        .replay_one(
                            &zones_dir,
                            &marked,
                            ZoneRecord::in_marks(marks, &id),
                            revision,
                            ReadFor::Generation,
                        )
                        .map_err(|stop| {
                            CommandError::Invalid(ConfigError::invalid(
                                &meta_of(root, &id),
                                "record_expiry",
                                format!(
                                    "turns the expiry times of zone {id} off, and its journal does \
                                     not replay over its files read with the key on, so nothing \
                                     says which expiry times it holds: {stop}"
                                ),
                            ))
                        })?;
                    match again.into_replayed() {
                        Some(head) => timed(&head),
                        None => timed(&marked),
                    }
                }
                // A rollback: the zone takes the notes of the files that it puts back, so this
                // holds nothing unless a journal replayed over them.
                None => timed(head),
            };
            if !held.is_empty() {
                return Err(refusal(
                    root,
                    &id,
                    Rule::ExpiryHeld,
                    format!(
                        "turns the expiry times of zone {id} off, and the zone, with the changes \
                         of its journal, still holds {}: {}. Clear the expiry time of each \
                         record first, then turn the key off",
                        count(held.len()),
                        named(&held)
                    ),
                ));
            }
        }
        Ok(expiring)
    }
}

/// Each record of `zone` with an expiry time, served or turned off, in canonical DNS order, as a
/// line of a zone file, with its time. The SOA has none.
fn timed(zone: &zone::Zone) -> Vec<(String, u64)> {
    zone.notes()
        .into_iter()
        .filter_map(|(record, notes)| {
            let at = notes.expiry()?;
            Some((zone::Zone::master_line(record), at.get()))
        })
        .collect()
}

/// The refusal of a turn of zone `id` over a zone that is stopped for its journal, whose head
/// nothing can read. `turn` is `on` or `off`.
fn stopped(head: &zone::Zone, root: &Path, turn: &str) -> Result<(), CommandError> {
    match head.stopped() {
        Some(reason) => Err(CommandError::Invalid(ConfigError::invalid(
            &meta_of(root, head.id()),
            "record_expiry",
            format!(
                "turns the expiry times of zone {} {turn}, and the zone is stopped for its \
                 journal ({reason}), so nothing reads the expiry times at its head. Bring the \
                 zone back first",
                head.id()
            ),
        ))),
        None => Ok(()),
    }
}

/// The refusal `rule` of the key `record_expiry` of zone `id`, which names its `zone.toml`.
fn refusal(root: &Path, id: &zone::ZoneId, rule: Rule, problem: String) -> CommandError {
    CommandError::Invalid(
        ConfigError::invalid(&meta_of(root, id), "record_expiry", problem).with_rule(rule),
    )
}

/// The `zone.toml` of zone `id` in the config root `root`.
fn meta_of(root: &Path, id: &zone::ZoneId) -> PathBuf {
    root.join(crate::zones::DIR)
        .join(id.as_str())
        .join(crate::zones::META)
}

/// "an expiry time", or the count of them.
fn count(records: usize) -> String {
    match records {
        1 => String::from("an expiry time"),
        many => format!("{many} expiry times"),
    }
}

/// The first [`NAMED`] records of `records`, each with its time, and how many more.
fn named(records: &[(String, u64)]) -> String {
    let mut out: Vec<String> = records
        .iter()
        .take(NAMED)
        .map(|(line, at)| format!("{line} expires at {}", moment(*at)))
        .collect();
    if records.len() > NAMED {
        out.push(format!("and {} more", records.len() - NAMED));
    }
    out.join("; ")
}

/// `seconds` since 1970 in the form of the mark, such as `2026-11-07T12:00:00Z`.
fn moment(seconds: u64) -> String {
    let at = std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(seconds))
        .unwrap_or(std::time::UNIX_EPOCH);
    crate::moment::to_datetime(at).to_string()
}
