//! The thaw of a frozen zone: the files of its directory in the config root, checked and compared
//! with the zone at its freeze, become a generation that commits the thaw, and the thaw transaction
//! goes into the journal after the flip.
//!
//! The command applier thaws under its lock, so no update, generation or checkpoint comes between
//! the steps. A signed zone that is too large for the lock is digested and signed between two turns,
//! and the last turn does each step again.
//!
//! Activating the generation is the commit of the thaw. A start that finds the journal without the
//! thaw appends it from the record of the generation (`ConfigGeneration::thaws`).

use std::path::{Path, PathBuf};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use crate::command::By;
use dns_proto::Serial;

use super::hooks;
use crate::command::StoppedHandle;
use crate::command::ZonesHandle;
use crate::command::applying::Purpose;
use crate::command::journal::updates::{Head, ZoneRecord};
use crate::command::signing::guard::StartBars;
use crate::command::signing::turn::{Held, Turn};
use crate::command::witness::{ThawCause, ThawJudged};
use crate::command::{
    Applied, Command, CommandError, CommandId, ConfigManager, Payload, UpdateFailed,
};
use crate::generation::ThawRecord;
use crate::projected::Record;
use settings::error::ConfigError;

/// Whether a thaw moves the serial of the edited file ([`ZonesHandle::thaw`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThawSerial {
    /// The serial stays as the operator wrote it, and the serial rule refuses a change at the
    /// serial of the freeze.
    AsWritten,
    /// Where the records changed and the serial is not ahead of the freeze, the thaw moves it by
    /// the scheme of the zone and writes it into `records.zone` (`tadoru zone thaw --serial-bump`).
    Bump,
}

/// What a thaw did ([`ZonesHandle::thaw`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Thaw {
    /// The zone is thawed by the generation of this revision, and its journal holds the thaw.
    Made(Applied),
    /// The generation of this revision commits the thaw, and the thaw could not be appended to the
    /// journal, for this reason. The zone is stopped, no change of the configuration comes before
    /// the next start, and the start appends the thaw.
    Unfinished { applied: Applied, why: String },
    /// The zone is not frozen, as its journal reads, and nothing was written. A thaw sent again
    /// after a thaw that landed meets this.
    NotFrozen,
}

impl ZonesHandle<'_> {
    /// Thaw zone `zone` with the command `id` from `origin` at the time `now`.
    ///
    /// Under the lock of the applier, it refuses what the freeze refuses: a zone that this
    /// process holds stopped or whose last update did not settle, an unfinished command that a
    /// start settles first, an id that the ledger holds already, and a live snapshot of another
    /// revision. It refuses a zone that the running revision does not hold, and a zone that the
    /// journal, read as the next start reads it, does not hold frozen. It then reads every file of
    /// the directory of the zone in the config root, and checks the zone that they make. A zone
    /// that does not read, that has no `zone.toml` or `records.zone`, or that the edit turns off
    /// is refused, and the zone stays frozen. Where the records differ from the zone at its
    /// freeze, the serial of the file must be ahead of the serial of the freeze by RFC 1982, and a
    /// refusal names both. The generation then commits the thaw, and the applier appends it.
    ///
    /// # Errors
    ///
    /// Each refusal. [`CommandError::Busy`], where the work of a large signed zone never fits, and a
    /// clock that allows no signature record nothing, also for a request with a key.
    pub fn thaw(
        self,
        zone: &zone::ZoneId,
        id: CommandId,
        (origin, authority, acting): By,
        now: UnixSeconds,
        serial: ThawSerial,
    ) -> Result<Thaw, CommandError> {
        self.manager.thaw_as(
            zone,
            id,
            (origin, authority, acting),
            now.value(),
            serial,
            false,
        )
    }

    /// [`ZonesHandle::thaw`] of a request that carries a key, so `id` names every try of it. A
    /// refusal, and a zone that is not frozen, are recorded under `id` as a failed command, under
    /// the lock that decided them, so a retry of the key gets that answer and never thaws later.
    ///
    /// # Errors
    ///
    /// As [`ZonesHandle::thaw`]. A thaw that is busy, and one that the clock or a stop of the server
    /// ends, keeps no row, so the same key works later.
    pub fn thaw_keyed(
        self,
        zone: &zone::ZoneId,
        id: CommandId,
        (origin, authority, acting): By,
        now: UnixSeconds,
        serial: ThawSerial,
    ) -> Result<Thaw, CommandError> {
        self.manager.thaw_as(
            zone,
            id,
            (origin, authority, acting),
            now.value(),
            serial,
            true,
        )
    }
}

impl ConfigManager {
    /// [`ZonesHandle::thaw`], keeping its refusal under `id` where `keyed`.
    fn thaw_as(
        &self,
        zone: &zone::ZoneId,
        id: CommandId,
        by: By,
        now: i64,
        serial: ThawSerial,
        keyed: bool,
    ) -> Result<Thaw, CommandError> {
        // A large source is digested, and a large version is made, between two turns with no lock.
        self.in_turns(|held, turn| {
            self.thaw_turn(
                (held, turn),
                zone,
                id.clone(),
                by.clone(),
                now,
                (serial, keyed),
            )
        })
    }

    /// One turn of [`ConfigManager::thaw_as`], with the lock in `held`. Each turn reads the files, the
    /// journal and the freeze again.
    fn thaw_turn(
        &self,
        (held, turn): (Held<'_>, &Turn<'_>),
        zone: &zone::ZoneId,
        id: CommandId,
        by: By,
        now: i64,
        (serial, keyed): (ThawSerial, bool),
    ) -> Result<Thaw, CommandError> {
        // Every owed result is tried with the lock, as for every generation. A zone that
        // still owes one is in the way, so the refusal is kept under no key.
        let mut tried = self.hold_asked_for_with(held, &by, zone, Purpose::Command, None)?;
        tried.clear(&id, tadoru_core::Again::Never, |row| {
            self.ask_stored(&by.1, row, false)
        })?;
        self.frozen_refusal(zone)?;
        // A freeze that is not at its end can still be taken back, so nothing says yet whether the zone
        // is frozen. No key keeps this refusal.
        tried.locked().settle_for_files(zone)?;
        self.owed_refusal(zone)?;
        let (origin, acting) = (by.0.clone(), by.2.clone());
        let summary = format!("zone thaw {zone}, refused");
        match self.thaw_locked(
            (tried.generation()?, turn),
            zone,
            id.clone(),
            by,
            now,
            serial,
        ) {
            Ok(Thaw::NotFrozen) if keyed => {
                let problem = format!("zone {zone} is not frozen, so there is nothing to thaw");
                self.keep_refused(&id, (&origin, &acting), &summary, &problem, now)?;
                Ok(Thaw::NotFrozen)
            }
            // The clock allows no signature, or the server stops. A run between two turns ends the
            // thaw for the same cause, with no row, so the same key works later.
            Err(error) if turn.has_ended() => Err(error),
            Err(error) => {
                Err(self.kept_refusal(keyed, &id, (&origin, &acting), &summary, error, now))
            }
            thawed => thawed,
        }
    }

    /// The rest of [`ZonesHandle::thaw`], under the lock of the applier.
    fn thaw_locked(
        &self,
        (tried, turn): (crate::command::applying::Tried<'_>, &Turn<'_>),
        zone: &zone::ZoneId,
        id: CommandId,
        (origin, authority, acting): By,
        now: i64,
        serial: ThawSerial,
    ) -> Result<Thaw, CommandError> {
        // A secondary keeps no journal, so it holds no freeze to thaw.
        self.refuse_onto_journalless(zone)?;
        let locked = tried.locked();
        if let Some(reason) = locked.zone_book().stop_reason(zone) {
            return Err(refused(
                self,
                zone,
                &format!("the zone is stopped: {reason}"),
            ));
        }
        if let Some(Head::Unsettled { .. }) = self.head(zone) {
            return Err(refused(
                self,
                zone,
                "the last update of the zone did not settle, and the next update or start \
                 settles it",
            ));
        }
        if let Some(waits) = self.thaw_waits()?
            && waits.zone == *zone
        {
            let first =
                "a thaw of the zone waits for the start to append it. Start the server first";
            return Err(refused(self, zone, waits.left.as_deref().unwrap_or(first)));
        }
        locked.no_unfinished_command(zone)?;
        if let Some(row) = self.control.get(&id)? {
            // Another try of the key was refused after this one looked for its row.
            if row.state == tadoru_core::CommandState::Failed {
                return Err(CommandError::AlreadyFailed {
                    id: row.id,
                    problem: (row.problem)
                        .unwrap_or_else(|| String::from("no reason was recorded")),
                });
            }
            return Err(refused(
                self,
                zone,
                &format!("command {id} was recorded before, so this thaw writes nothing"),
            ));
        }
        let Some(revision) = self.verified_current()? else {
            return Err(refused(self, zone, "no revision runs"));
        };
        if let Some(live) = &self.live {
            let live = live.revision();
            if live != settings::live::Live::NOTHING_PUBLISHED && live != revision {
                return Err(refused(
                    self,
                    zone,
                    &format!(
                        "revision {revision} runs and revision {live} serves, so a start or a \
                         generation settles them first"
                    ),
                ));
            }
        }
        let files = self.current_files(Some(revision))?;
        let root = &self.roots.config.path;
        let parts = settings::zones::parts_in_set(root, &files, zone)?;
        if parts.meta.is_none() {
            return Err(refused(
                self,
                zone,
                &format!("revision {revision} holds no such zone"),
            ));
        }
        let at_freeze = settings::zones::one(root, zone, &parts)?;
        self.finish_journal(zone, revision.value())
            .map_err(|failure| match failure {
                UpdateFailed::Command(error) => error,
                other => refused(self, zone, &other.to_string()),
            })?;
        let record = self
            .recorded_generation(revision)?
            .ok_or_else(|| refused(self, zone, "the running revision has no record"))?;
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let reading = self
            .replay_one(
                &zones_dir,
                &at_freeze,
                ZoneRecord::in_generation(&record, zone),
                revision.value(),
                crate::command::journal::updates::ReadFor::Generation,
            )
            .map_err(|stop| {
                tried.locked().stop_where_it_differs(zone, &stop);
                refused(self, zone, &stop.refusal())
            })?;
        // A zone that is not frozen is an answer, as `Freeze::Already` is: a thaw that lost a race
        // to another, or that is sent again after a lost answer, meets it. Review found it answered
        // as a configuration that does not validate.
        let Some(frozen) = reading.frozen() else {
            return Ok(Thaw::NotFrozen);
        };

        // The files of the zone in the config root, as the watcher reads them, against the files
        // that the revision holds.
        let only_in_revision = self.is_only_in_revision(zone, &files);
        let mut changes = match only_in_revision {
            true => Vec::new(),
            false => {
                self.check_not_moved(zone, &files)?;
                self.zone_changes(zone, &files)?
            }
        };
        let changed = changes.iter().filter_map(|change| match change {
            Payload::ReplaceFile { path, content } => {
                Some((path.as_path(), Some(content.as_bytes()), true))
            }
            Payload::CreateFile { path, content } => {
                Some((path.as_path(), Some(content.as_bytes()), false))
            }
            Payload::DeleteFile { path } => Some((path.as_path(), None, true)),
            _ => None,
        });
        if let Some((path, left)) = self.left_from_before(revision, changed) {
            return Err(CommandError::ZoneState(ConfigError::invalid(
                &root.join(path),
                "thaw",
                format!("zone {zone} takes no thaw, because {left}. Then thaw the zone again"),
            )));
        }
        let mut edited = files;
        for change in &changes {
            match change {
                Payload::ReplaceFile { path, content } | Payload::CreateFile { path, content } => {
                    let scope = crate::command::scope_of(path);
                    edited.insert(path.clone(), (content.clone().into_bytes(), scope));
                }
                Payload::DeleteFile { path } => {
                    edited.remove(path);
                }
                _ => {}
            }
        }
        // The files that a person wrote in the configuration root can change the settings and the name
        // of the zone too. The word of the thaw is asked for them before their serial is judged,
        // because a key keeps that refusal.
        self.ask_files(&authority, &edited)?;
        // The bump rewrites `records.zone` through `zone::Document::apply`, which writes each
        // backslash right before a CRLF line end as `\013`. So the files that the operator wrote
        // meet the check of a new text first, as in a thaw without the bump, and the bump never
        // hides a new such backslash.
        let serial_mode = serial;
        if serial == ThawSerial::Bump {
            crate::command::escapes::refuse_escapes_of(&changes, &self.roots.config.path)?;
        }
        // The serial witness, before the record of the thaw binds its serial to the mark that the
        // generation commits: the thaw stays one frame from the head, and moves past the row of
        // its apex in that frame.
        let (judged, candidate) = self.thaw_judgment(
            zone,
            &edited,
            (&at_freeze, frozen.serial),
            (revision.value(), now),
        );
        let bump = match (&judged, serial) {
            (ThawJudged::Held { reason }, _) => {
                return Err(refused(
                    self,
                    zone,
                    &format!("the zone is stopped: {reason}"),
                ));
            }
            (
                &ThawJudged::Stopped {
                    stop,
                    first,
                    witness,
                },
                _,
            ) => {
                return Err(own_refused(
                    self,
                    zone,
                    &thaw_stop_problem(
                        zone,
                        candidate.as_ref(),
                        stop,
                        (first, witness, frozen.serial),
                    ),
                ));
            }
            (&ThawJudged::Move { to, witness, cause }, ThawSerial::AsWritten)
                if cause != ThawCause::Head =>
            {
                return Err(own_refused(
                    self,
                    zone,
                    &behind_problem(
                        zone,
                        candidate.as_ref(),
                        (to, witness, cause, frozen.serial),
                    ),
                ));
            }
            (&ThawJudged::Move { to, .. }, ThawSerial::Bump) => {
                self.bumped_to(zone, &edited, to)?
            }
            (
                ThawJudged::Unjudged | ThawJudged::SourceOnly | ThawJudged::AsWritten,
                ThawSerial::Bump,
            ) => self.bumped_records(
                zone,
                &edited,
                (&at_freeze, frozen.serial),
                (revision.value(), now),
            )?,
            (_, ThawSerial::AsWritten) => None,
        };
        let mut bumped_from = None;
        if let Some(bumped) = bump {
            let path = Path::new(crate::ZONES_DIR)
                .join(zone.as_str())
                .join(settings::zones::RECORDS);
            // The text that the bump replaces, bound to the generation of the thaw, so that its
            // projection writes over that text alone and keeps no copy of it. Where the root holds no
            // text of the zone, there is none to bind.
            bumped_from = edited
                .get(&path)
                .filter(|_| !only_in_revision)
                .map(|(text, _)| <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(text)));
            changes.retain(
                |change| !matches!(change, Payload::ReplaceFile { path: at, .. } if *at == path),
            );
            edited.insert(
                path.clone(),
                (bumped.clone().into_bytes(), crate::command::scope_of(&path)),
            );
            changes.push(Payload::ReplaceFile {
                path,
                content: bumped,
            });
        }
        let serial = self
            .thawed_zone(zone, &edited, &at_freeze, frozen.serial)?
            .soa()
            .serial;
        let thaw = ThawRecord {
            zone: zone.as_str().to_string(),
            sequence: frozen.sequence.checked_add(1).ok_or_else(|| {
                refused(
                    self,
                    zone,
                    "the journal is at the highest sequence there is",
                )
            })?,
            serial_before: frozen.serial,
            serial_after: serial,
            time: u64::try_from(now).unwrap_or(0),
            command: crate::command::journal::updates::command_digest(&id),
            bumped_from,
        };
        let applied = self.apply_turn(
            tried,
            Command {
                id,
                origin,
                authority,
                acting,
                revision: None,
                payload: Payload::Thaw {
                    zone: zone.clone(),
                    files: changes,
                    thaw,
                },
            },
            tadoru_core::Again::Never,
            now,
            turn,
        )?;
        // The line of a bump past the row, once the generation is active: a crash right after the
        // flip loses it.
        if let (
            &ThawJudged::Move {
                to,
                witness: Some(witness),
                cause: ThawCause::Row(reason),
            },
            ThawSerial::Bump,
            Some(candidate),
        ) = (&judged, serial_mode, &candidate)
        {
            tracing::warn!(
                zone = %zone,
                apex = %candidate.apex(),
                from = candidate.soa().serial.value(),
                to = to.value(),
                witness = witness.value(),
                reason = crate::command::witness::reason_word(reason),
                "moved the serial of a zone past the serial it served"
            );
            crate::command::witness::count_move(reason);
        }
        // The generation commits the thaw. Where its append failed, the start finishes it, and
        // the answer says why the append failed.
        let problem = locked.zone_book().take_thaw_problem(zone);
        Ok(match self.zones().waiting_thaw()? {
            Some((waiting, why)) if waiting == *zone => Thaw::Unfinished {
                applied,
                why: problem.unwrap_or(why),
            },
            _ => Thaw::Made(applied),
        })
    }

    /// Whether the files of `zone` stand in the revision `files` alone, so its thaw takes them
    /// unchanged. A zone made again over its frozen journal is one: its files waited from the start,
    /// so this server never wrote them into the configuration root. A record that reads must name
    /// no file of the zone, nothing at all can be in its directory, and no new zone can be there that
    /// it moved to. Where one of them is not certain, the thaw reads the directory and refuses.
    fn is_only_in_revision(&self, zone: &zone::ZoneId, files: &crate::generation::FileSet) -> bool {
        let root = &self.roots.config.path;
        let directory = Path::new(crate::ZONES_DIR).join(zone.as_str());
        let Some(record) = Record::read(&self.roots.state.path).usable() else {
            return false;
        };
        let named = record.paths().any(|path| path.starts_with(&directory));
        let is_empty = match crate::walk::there_below(root, &directory) {
            Ok(false) => true,
            Ok(true) => crate::walk::directory_below(root, &directory)
                .and_then(|there| Ok(there.names()?.next().is_none()))
                .unwrap_or(false),
            Err(_) => false,
        };
        // A place that cannot be looked at counts as one where the zone can be.
        let moved = || self.new_zones_in_root(files, true);
        !named && is_empty && moved().is_ok_and(|moved| moved.is_empty())
    }

    /// The new zones in the configuration root, which the revision `files` does not hold, in order.
    /// `unseen` says whether one whose `zone.toml` cannot be looked at counts. A plain file beside the
    /// zones is no zone, and a root with no directory of zones has no new one.
    fn new_zones_in_root(
        &self,
        files: &crate::generation::FileSet,
        unseen: bool,
    ) -> Result<Vec<String>, crate::walk::Refused> {
        let root = &self.roots.config.path;
        let zones = match crate::walk::directory_below(root, Path::new(crate::ZONES_DIR)) {
            Err(crate::walk::Refused::Missing(_)) => return Ok(Vec::new()),
            zones => zones?,
        };
        let mut new: Vec<String> = Vec::new();
        for name in zones.names()? {
            let Ok(id) = name?.into_string() else {
                continue;
            };
            let meta = Path::new(crate::ZONES_DIR)
                .join(&id)
                .join(settings::zones::META);
            let there = match crate::walk::there_below(root, &meta) {
                Err(crate::walk::Refused::NotDirectory(_)) => false,
                there => there.unwrap_or(unseen),
            };
            if zone::ZoneId::new(&id).is_ok() && !files.contains_key(&meta) && there {
                new.push(id);
            }
        }
        new.sort();
        Ok(new)
    }

    /// Refuse the thaw of `zone` where its directory is gone from the configuration root, and
    /// name the new zone directories there, which the revision `files` does not hold, as where it
    /// can have moved. The watcher holds such a directory for the thaw (`Waiting`), and the thaw
    /// does not move a zone: the operator moves it back, thaws, and renames it after the thaw.
    fn check_not_moved(
        &self,
        zone: &zone::ZoneId,
        files: &crate::generation::FileSet,
    ) -> Result<(), CommandError> {
        let root = &self.roots.config.path;
        // Only a directory that is not there is gone. A directory without its `zone.toml` keeps the
        // refusal of a zone that does not read, and a look that fails says why.
        let unread = |error: std::io::Error| {
            refused(
                self,
                zone,
                &format!("its directory in the configuration root cannot be looked at: {error}"),
            )
        };
        if super::freeze::directory_there(root, zone).map_err(unread)? {
            return Ok(());
        }
        // The names through held directories, so a link at `zones` cannot put the names of a tree
        // outside the root into the refusal.
        let listed = |problem: crate::walk::Refused| {
            refused(
                self,
                zone,
                &format!(
                    "its directory in the configuration root cannot be looked at: {}",
                    problem.into_config("zones")
                ),
            )
        };
        let moved = self.new_zones_in_root(files, false).map_err(listed)?;
        let problem = match moved.as_slice() {
            [] => format!(
                "its directory is gone from the configuration root. Put it back in \
                 zones/{zone}/, then thaw"
            ),
            [one] => format!(
                "its directory is gone from the configuration root, and zones/{one}/ looks like \
                 it moved there. Move it back to zones/{zone}/, run tadoru zone thaw {zone}, and \
                 rename it after the thaw"
            ),
            many => format!(
                "its directory is gone from the configuration root, and the new zones {} are \
                 there, so it is not clear where it moved. Move it back to zones/{zone}/, then \
                 thaw",
                many.join(", ")
            ),
        };
        Err(refused(self, zone, &problem))
    }

    /// The text of the `records.zone` of `zone` in `edited` with its serial moved, where its records
    /// differ from `at_freeze`, the zone at the freeze at serial `frozen`, and its serial is not
    /// ahead of it: the serial after `frozen` by the scheme of the zone, or else of `[zones]` of
    /// revision `revision`, at the time `now`. Only the serial of the SOA
    /// line changes, through [`zone::Document::apply`], so the layout and the comments of the file
    /// stay. `None` where nothing needs to move, or the files make no zone, which the check of the
    /// thaw then refuses. A `records.zone` that `$INCLUDE` splits is refused: the text alone holds
    /// no whole zone to rewrite. So is one that ends in a backslash that escapes nothing, with the
    /// refusal of a new text that ends so, its file and its line.
    fn bumped_records(
        &self,
        zone: &zone::ZoneId,
        edited: &crate::generation::FileSet,
        (at_freeze, frozen): (&zone::Zone, Serial),
        (revision, now): (u64, i64),
    ) -> Result<Option<String>, CommandError> {
        let root = &self.roots.config.path;
        let parts = settings::zones::parts_in_set(root, edited, zone)?;
        if parts.meta.is_none() || parts.records.is_none() {
            return Ok(None);
        }
        let (read, document) = settings::zones::document_of(root, zone, &parts)?;
        if settings::zones::same_records(&read, at_freeze) || read.soa().serial.is_ahead_of(frozen)
        {
            return Ok(None);
        }
        let scheme = self.thaw_scheme(&read, revision)?;
        let at = std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(
                u64::try_from(now).unwrap_or(0),
            ))
            .unwrap_or(std::time::UNIX_EPOCH);
        let next = scheme.next(frozen, at);
        self.serial_moved(zone, &read, &document, next)
    }

    /// The scheme of the serial of `read`, a zone that a thaw of the running revision `revision`
    /// makes: its `zone.toml`, and else `[zones]` of the snapshot that serves, where it is the one
    /// of the running revision. A live set that has published nothing holds no `[zones]` of it, so
    /// the revision is read instead.
    fn thaw_scheme(
        &self,
        read: &zone::Zone,
        revision: u64,
    ) -> Result<zone::SerialScheme, CommandError> {
        Ok(match read.overrides().serial() {
            Some(scheme) => scheme,
            None => match &self.live {
                Some(live) if live.revision() == revision => {
                    live.snapshot().server.zone_defaults().serial()
                }
                _ => self
                    .snapshot_of(Revision::new(revision))?
                    .server
                    .zone_defaults()
                    .serial(),
            },
        })
    }

    /// What the serial witness says of a thaw of `zone` whose files are `edited`, from the zone at
    /// the freeze `at_freeze` at serial `frozen`, under the running revision `revision` at `now`,
    /// with the zone that the files make. A set that makes no zone is the check of the thaw's to
    /// refuse, and the witness says nothing of it.
    fn thaw_judgment(
        &self,
        zone: &zone::ZoneId,
        edited: &crate::generation::FileSet,
        (at_freeze, frozen): (&zone::Zone, Serial),
        (revision, now): (u64, i64),
    ) -> (ThawJudged, Option<zone::Zone>) {
        let root = &self.roots.config.path;
        let candidate = settings::zones::parts_in_set(root, edited, zone)
            .ok()
            .filter(|parts| parts.meta.is_some() && parts.records.is_some())
            .and_then(|parts| settings::zones::one_quietly(root, zone, &parts).ok());
        let Some(read) = candidate else {
            return (ThawJudged::Unjudged, None);
        };
        let Ok(scheme) = self.thaw_scheme(&read, revision) else {
            return (ThawJudged::Unjudged, Some(read));
        };
        let same = settings::zones::same_records(&read, at_freeze);
        (
            self.judge_thaw(&read, same, frozen, scheme, now),
            Some(read),
        )
    }

    /// The `records.zone` of `zone` in `edited` with its serial moved to `serial`, for
    /// `--serial-bump` past the row of the serial witness: the text with only the serial changed,
    /// where the files make a zone.
    fn bumped_to(
        &self,
        zone: &zone::ZoneId,
        edited: &crate::generation::FileSet,
        serial: Serial,
    ) -> Result<Option<String>, CommandError> {
        let root = &self.roots.config.path;
        let parts = settings::zones::parts_in_set(root, edited, zone)?;
        if parts.meta.is_none() || parts.records.is_none() {
            return Ok(None);
        }
        let (read, document) = settings::zones::document_of(root, zone, &parts)?;
        self.serial_moved(zone, &read, &document, serial)
    }

    /// [`serial_moved`] for a thaw: a text that ends in a backslash that escapes nothing is refused
    /// as a new text that ends so, with its file and its line, and a text that `$INCLUDE`
    /// splits with the way out of a thaw.
    fn serial_moved(
        &self,
        zone: &zone::ZoneId,
        read: &zone::Zone,
        document: &zone::Document,
        serial: Serial,
    ) -> Result<Option<String>, CommandError> {
        serial_moved(read, document, serial).map_err(|zone::Rewrite::Canonical| {
            // A `records.zone` that ends in a backslash that escapes nothing takes no serial in
            // place, and a thaw takes no new text that ends so, so the thaw names that first.
            let dangling = read.warnings().iter().find_map(|warning| match warning {
                zone::ZoneWarning::DanglingEscape { file, line, .. }
                    if file == settings::zones::RECORDS =>
                {
                    Some(*line)
                }
                _ => None,
            });
            if let Some(line) = dangling {
                let path = self
                    .roots
                    .config
                    .path
                    .join(crate::ZONES_DIR)
                    .join(zone.as_str())
                    .join(settings::zones::RECORDS);
                let error = zone::ZoneError::Line {
                    id: zone.clone(),
                    file: settings::zones::RECORDS.to_owned(),
                    line,
                    problem: zone::Problem::DanglingEscape,
                };
                return CommandError::Invalid(
                    settings::zones::refused(&path, &error).from_its_file(),
                );
            }
            own_refused(
                self,
                zone,
                "the serial cannot be moved in the text of its records.zone, for example where \
                 an $INCLUDE line splits the zone. Raise the serial in the SOA record by hand, \
                 then thaw",
            )
        })
    }

    /// Hold the bump of a thaw of `zone` to what the thaw read, whoever sends it: the
    /// `records.zone` of the configuration root has the digest `replaced`, and the `records.zone`
    /// of `files` is that text with the serial moved to `serial` and nothing else. The projection
    /// writes over a text with that digest with no copy, so a digest of another text, or a staged
    /// text that changes more than the serial, would lose an edit. Review found it unchecked.
    fn check_bumped(
        &self,
        zone: &zone::ZoneId,
        files: &crate::generation::FileSet,
        serial: Serial,
        replaced: [u8; 32],
    ) -> Result<(), CommandError> {
        let root = &self.roots.config.path;
        let path = Path::new(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(settings::zones::RECORDS);
        // Read as the projection reads it, through held directories, with no link at any step and
        // no file that is not regular, so a pipe cannot hold the applier.
        let read = crate::walk::read_below(root, &path, settings::max_bytes_of(&path));
        let Some(text) = read.ok().filter(|bytes| {
            <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(bytes)) == replaced
        }) else {
            return Err(refused(
                self,
                zone,
                "the thaw names a text of records.zone that the configuration root does not hold",
            ));
        };
        let mut taken = files.clone();
        let scope = crate::command::scope_of(&path);
        taken.insert(path.clone(), (text, scope));
        let parts = settings::zones::parts_in_set(root, &taken, zone)?;
        let (read, document) = settings::zones::document_of(root, zone, &parts)?;
        let moved = self.serial_moved(zone, &read, &document, serial)?;
        let staged = files.get(&path).map(|(bytes, _)| bytes.as_slice());
        if moved.is_none() || staged != moved.as_deref().map(str::as_bytes) {
            return Err(refused(
                self,
                zone,
                "the records.zone of the thaw is not the text of the configuration root with only \
                 its serial moved",
            ));
        }
        Ok(())
    }

    /// The zone `zone` that the file set `edited` makes, where a thaw takes it: it reads, it has a
    /// `zone.toml` and a `records.zone`, the edit does not turn it off, and where its records
    /// differ from `at_freeze`, the zone at the freeze at serial `frozen`, its serial is ahead of
    /// that serial by RFC 1982.
    fn thawed_zone(
        &self,
        zone: &zone::ZoneId,
        edited: &crate::generation::FileSet,
        at_freeze: &zone::Zone,
        frozen: Serial,
    ) -> Result<zone::Zone, CommandError> {
        let root = &self.roots.config.path;
        let parts = settings::zones::parts_in_set(root, edited, zone)?;
        if parts.meta.is_none() || parts.records.is_none() {
            return Err(own_refused(
                self,
                zone,
                "its directory in the config root has no zone.toml or no records.zone, so it \
                 makes no zone",
            ));
        }
        let thawed = settings::zones::one(root, zone, &parts)?;
        if !thawed.enabled() {
            return Err(own_refused(
                self,
                zone,
                "the edit turns the zone off. Thaw it first, then turn it off",
            ));
        }
        let serial = thawed.soa().serial;
        if !settings::zones::same_records(&thawed, at_freeze) && !serial.is_ahead_of(frozen) {
            return Err(own_refused(
                self,
                zone,
                &format!(
                    "the records changed and the serial did not move: the file is at serial \
                     {serial}, and the freeze at serial {frozen}. A secondary takes the change \
                     only where the serial is ahead of it (RFC 1982). Raise the serial in the SOA \
                     record, then thaw"
                ),
            ));
        }
        Ok(thawed)
    }
}

impl crate::command::Locked<'_> {
    /// Hold a thaw of zone `zone` to its journal and its files, for the staging of its generation
    /// from the file set `files` under the running revision `current`, as the command `id`,
    /// whatever made it: the zone is neither stopped nor unsettled, no other unfinished command
    /// comes first, the journal ends in the freeze that `thaw` follows, and the zone that `files`
    /// make is one that a thaw takes, at the serial that `thaw` records.
    pub(in crate::command) fn check_thaw(
        &self,
        zone: &zone::ZoneId,
        thaw: &ThawRecord,
        files: &crate::generation::FileSet,
        (current, id): (Option<u64>, &CommandId),
    ) -> Result<(), CommandError> {
        if thaw.zone != zone.as_str() {
            return Err(refused(self, zone, "the thaw names another zone"));
        }
        self.owed_refusal(zone)?;
        // What `thaw` refuses before its row, whoever made the command.
        if let Some(reason) = self.zone_book().stop_reason(zone) {
            return Err(refused(
                self,
                zone,
                &format!("the zone is stopped: {reason}"),
            ));
        }
        if let Some(Head::Unsettled { .. }) = self.head(zone) {
            return Err(refused(
                self,
                zone,
                "the last update of the zone did not settle, and the next update or start \
                 settles it",
            ));
        }
        if let Some(problem) = self.waiting_command(zone, Some(id))? {
            return Err(refused(self, zone, &problem));
        }
        let reading = self.journal_outline(zone)?;
        let follows = reading.frames.last().is_some_and(|last| {
            last.kind == zone::journal::Kind::Freeze
                && last.sequence.checked_add(1) == Some(thaw.sequence)
                && last.serial_after == thaw.serial_before
        });
        if !follows {
            return Err(refused(
                self,
                zone,
                "its journal does not end in the freeze that the thaw follows",
            ));
        }
        let held = self.current_files(current.map(Revision::new))?;
        let root = &self.roots.config.path;
        let at_freeze = settings::zones::one(
            root,
            zone,
            &settings::zones::parts_in_set(root, &held, zone)?,
        )?;
        let thawed = self.thawed_zone(zone, files, &at_freeze, thaw.serial_before)?;
        if thawed.soa().serial != thaw.serial_after {
            return Err(refused(
                self,
                zone,
                "the files are at another serial than the thaw records",
            ));
        }
        if let Some(replaced) = thaw.bumped_from {
            self.check_bumped(zone, files, thaw.serial_after, replaced)?;
        }
        Ok(())
    }
}

impl ConfigManager {
    /// The changes that make the files of `zone` in `files` the files of its directory in the
    /// config root: a whole file for each that differs or is new, and a deletion for each that is
    /// gone. Each is text, and a file that is not text is refused.
    pub(in crate::command) fn zone_changes(
        &self,
        zone: &zone::ZoneId,
        files: &crate::generation::FileSet,
    ) -> Result<Vec<Payload>, CommandError> {
        let root = &self.roots.config.path;
        let directory = Path::new(crate::ZONES_DIR).join(zone.as_str());
        let mut on_disk: std::collections::BTreeMap<PathBuf, Vec<u8>> =
            std::collections::BTreeMap::new();
        crate::command::walk_set(root, |path, contents, _| {
            if path.starts_with(&directory) && !crate::watcher::skipped(&path).is_some() {
                on_disk.insert(path, contents);
            }
            Ok(())
        })
        .map_err(CommandError::Invalid)?;
        let mut changes = Vec::new();
        for (path, contents) in &on_disk {
            if files.get(path).is_some_and(|(held, _)| held == contents) {
                continue;
            }
            let content = String::from_utf8(contents.clone()).map_err(|_| {
                CommandError::Invalid(ConfigError::invalid(
                    &root.join(path),
                    "content",
                    "is not text, so the zone takes it at no thaw",
                ))
            })?;
            changes.push(if files.contains_key(path) {
                Payload::ReplaceFile {
                    path: path.clone(),
                    content,
                }
            } else {
                Payload::CreateFile {
                    path: path.clone(),
                    content,
                }
            });
        }
        for path in files.keys() {
            if path.starts_with(&directory) && !on_disk.contains_key(path) {
                changes.push(Payload::DeleteFile { path: path.clone() });
            }
        }
        Ok(changes)
    }

    /// The first path of `changed` that no person changed, and what to do about it: what is there is
    /// what this server wrote last, and a write of `revision` did not come through. Each path comes
    /// with its bytes in the config root, and with whether `revision` holds it. No start corrects it,
    /// because the files of a frozen zone wait for the thaw. `None` where no record says what this
    /// server wrote.
    pub(super) fn left_from_before<'c>(
        &self,
        revision: Revision,
        mut changed: impl Iterator<Item = (&'c Path, Option<&'c [u8]>, bool)>,
    ) -> Option<(&'c Path, String)> {
        let record = Record::read(&self.roots.state.path).usable()?;
        let (path, on_disk, is_held) =
            changed.find(|(path, on_disk, _)| record.matches(path, *on_disk))?;
        let source = self.generations.directory(revision).join(path);
        let (path_is, source) = (path.display(), source.display());
        let left = match (on_disk, is_held) {
            // A removal that a person makes counts as one only where the record has the file, and the
            // thaw records it.
            (None, _) => format!(
                "{path_is} is not there, because a write of this server did not come through. If you \
                 want it gone, remove it after the thaw. Copy {source} there"
            ),
            (Some(_), is_held) => {
                let right = match is_held {
                    true => format!("Copy {source} there"),
                    false => String::from("Remove it"),
                };
                format!(
                    "{path_is} is as this server left it before revision {revision}, and a thaw \
                     takes the changes since then away. {right}, or change it in one place if you \
                     want it as it is"
                )
            }
        };
        Some((path, left))
    }
}

impl crate::command::Locked<'_> {
    /// Append the thaw `thaw` of zone `zone` to its journal, synced, after the flip of its
    /// generation `generation`. Where it cannot, the zone is stopped in this process, which the
    /// publish that follows keeps. The journal then does not hold the thaw that the running
    /// generation commits, so every later generation is refused until a start appends it
    /// ([`ZonesHandle::waiting_thaw`]).
    pub(in crate::command) fn finish_thaw(
        &self,
        zone: &zone::ZoneId,
        thaw: &ThawRecord,
        generation: &crate::generation::ConfigGeneration,
    ) {
        let outcome = match self.append_waiting_thaw(zone, thaw, generation) {
            Ok(Waits::Appended(place, history, header_base)) => Ok((place, history, header_base)),
            Ok(Waits::Holds) => Err("the journal holds the thaw already".to_string()),
            Ok(Waits::Not(why)) | Err(why) => Err(why),
        };
        match outcome {
            Ok((place, history, header_base)) => {
                self.set_head(
                    zone,
                    Head::At {
                        place,
                        history,
                        revision: generation.revision.value(),
                        header_base,
                    },
                );
            }
            Err(problem) => {
                self.zone_book().note_thaw_problem(zone, &problem);
                let reason: std::sync::Arc<str> = std::sync::Arc::from(
                    format!(
                        "the thaw could not be appended, and the next start appends it: {problem}"
                    )
                    .as_str(),
                );
                tracing::error!(%zone, %reason, "the zone is stopped");
                self.zone_book().stop(zone, std::sync::Arc::clone(&reason));
            }
        }
    }
}

impl ConfigManager {
    /// [`ConfigManager::finish_thaws`] of the running generation, for the recovery before it scans
    /// the journals. Empty where no generation runs, or where its pointer or its record does not
    /// read: the scan then reads the marks as not known, and keeps every waiting command. The
    /// recovery tries the thaws again after its loop, where the generation reads again.
    pub(in crate::command) fn finish_running_thaws(
        &self,
        bars: &StartBars<'_>,
    ) -> Vec<zone::ZoneId> {
        if hooks::running_thaws_fail() {
            return Vec::new();
        }
        let Ok(Some(revision)) = self.generations.current() else {
            return Vec::new();
        };
        let Ok(Some(generation)) = self.recorded_generation(revision) else {
            return Vec::new();
        };
        self.finish_thaws(&generation, bars)
    }

    /// Append each thaw that the running generation `generation` commits and that the journal of
    /// its zone does not hold yet, and give the zones of the thaws appended. The last run activated
    /// the generation and stopped before the append, or could not append it. A journal that holds
    /// the thaw is left alone. A journal that is not the one the marks name, that does not end in
    /// the freeze of the thaw, or past which the ledger knows a transaction, is left to the
    /// replay, which stops the zone for its reason. A torn frame after the freeze is the torn
    /// append of the thaw, and is cut first. `bars` says which thaw is not of this step
    /// ([`StartBars::leaves_thaw`]).
    pub(in crate::command) fn finish_thaws(
        &self,
        generation: &crate::generation::ConfigGeneration,
        bars: &StartBars<'_>,
    ) -> Vec<zone::ZoneId> {
        let mut appended = Vec::new();
        for thaw in &generation.thaws {
            let Ok(zone) = zone::ZoneId::new(&thaw.zone) else {
                continue;
            };
            if bars.leaves_thaw(&zone, generation.revision) {
                continue;
            }
            match self.append_waiting_thaw(&zone, thaw, generation) {
                Ok(Waits::Appended(..)) => {
                    tracing::warn!(
                        %zone,
                        sequence = thaw.sequence,
                        "appended the thaw that the last run committed and did not append"
                    );
                    appended.push(zone);
                }
                Ok(Waits::Holds | Waits::Not(_)) => {}
                Err(problem) => tracing::error!(
                    %zone,
                    %problem,
                    "the thaw that the running generation commits cannot be appended, and the \
                     zone stops"
                ),
            }
        }
        appended
    }

    /// Append the thaw `thaw` of zone `zone` that `generation` commits, where its journal waits
    /// for it: the journal is the one that the marks of the zone name, its last whole transaction
    /// is the freeze that the thaw follows, from the serial of the thaw, and the ledger knows
    /// nothing past the freeze. The same predicate reads the journal of a generation that waits
    /// ([`crate::command::journal::updates::thaw_pending`]). A torn frame after the freeze is the torn append of the
    /// thaw, and is cut first.
    fn append_waiting_thaw(
        &self,
        zone: &zone::ZoneId,
        thaw: &ThawRecord,
        generation: &crate::generation::ConfigGeneration,
    ) -> Result<Waits, String> {
        if let Some(problem) = hooks::thaw_append_fails() {
            return Err(problem);
        }
        hooks::before_thaw_append(self, zone);
        let Some(marks) = generation
            .journals
            .iter()
            .find(|marks| marks.zone == zone.as_str())
        else {
            return Ok(Waits::Not(
                "the generation marks no journal of the zone".to_string(),
            ));
        };
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        let (mut journal, reading) = zone_store::journal::Journal::open(&zones_dir, zone)
            .map_err(|error| error.to_string())?;
        if holds_thaw(&reading, marks, thaw) {
            return Ok(Waits::Holds);
        }
        let id = reading.header.id.octets();
        if !crate::command::journal::updates::thaw_pending(&reading, marks, thaw) {
            return Ok(Waits::Not(
                "the journal is not the one that the generation marks, or does not end in the \
                 freeze of the thaw"
                    .to_string(),
            ));
        }
        if self.knows_past(id, thaw.sequence.saturating_sub(1)) {
            return Ok(Waits::Not(
                "the ledger knows a transaction past the freeze".to_string(),
            ));
        }
        if journal.tail() == zone_store::journal::Tail::Short {
            journal.cut().map_err(|error| error.to_string())?;
        }
        let checksum = journal
            .append(&thaw.transaction())
            .map_err(|error| error.to_string())?;
        let place = state::JournalPlace {
            journal: id,
            sequence: thaw.sequence,
        };
        if let Err(error) = self.control.record_highest(place) {
            tracing::warn!(
                %zone,
                %error,
                "a thaw is appended, and the ledger did not take its place"
            );
        }
        let history = crate::command::journal::updates::history_step(
            crate::command::journal::updates::history_of(&reading),
            thaw.sequence,
            &checksum,
        );
        Ok(Waits::Appended(place, history, reading.header.base))
    }
}

impl ZonesHandle<'_> {
    /// The thaw that the running generation commits and the journal of its zone does not hold
    /// yet, with the zone and why. While one waits, no generation comes after the one that
    /// records it, so the record that the start appends it from stays the one that runs. It is
    /// read from the record of the running generation and the journal, so a process that did not
    /// make the thaw, and a start whose append failed, hold to it too. A journal that does not
    /// read holds no thaw. A route reads it to answer a repeat of a thaw whose append failed as
    /// the thaw answered it the first time.
    pub fn waiting_thaw(self) -> Result<Option<(zone::ZoneId, String)>, CommandError> {
        Ok(self
            .manager
            .waiting_thaw_record()?
            .map(|(zone, _, why)| (zone, why)))
    }

    /// [`ZonesHandle::waiting_thaw`], with what the next start does with it.
    ///
    /// # Errors
    ///
    /// The running generation or its journal did not read.
    pub fn thaw_waits(self) -> Result<Option<ThawWaits>, CommandError> {
        self.manager.thaw_waits()
    }
}

/// A thaw that waits, for the refusal of what cannot come before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThawWaits {
    pub zone: zone::ZoneId,
    /// Why it waits.
    pub why: String,
    /// The words for a thaw that the next start leaves too, and `None` where that start appends it.
    /// They can name a file of any zone.
    pub left: Option<String>,
}

/// What a person does after the correction that [`ThawWaits::left`] names, with the server stopped.
pub(in crate::command) const ONCE_APPENDED: &str =
    "Once a start appended the thaw, stop the server";

/// What a start here does with a thaw that no journal here holds
/// ([`StoppedHandle::unheld_thaws_of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnheldThaw {
    /// It appends the thaw after the freeze at this sequence.
    Appended(u64),
    /// It leaves the thaw until the facts of the signing are known again, for this reason.
    Left(String),
    /// It cannot append the thaw.
    Never,
}

impl ConfigManager {
    /// The thaw that waits ([`ZonesHandle::waiting_thaw`]), with what the next start does with it.
    pub(in crate::command) fn thaw_waits(&self) -> Result<Option<ThawWaits>, CommandError> {
        let Some((zone, why)) = self.zones().waiting_thaw()? else {
            return Ok(None);
        };
        let left = self
            .thaw_bar(&zone)
            .map(|bar| format!("a thaw of zone {zone} waits ({why}), and {bar}"));
        Ok(Some(ThawWaits { zone, why, left }))
    }

    /// [`ZonesHandle::waiting_thaw`], with the record of the thaw that waits.
    pub(in crate::command) fn waiting_thaw_record(
        &self,
    ) -> Result<Option<(zone::ZoneId, ThawRecord, String)>, CommandError> {
        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(None);
        };
        let Some(record) = self.recorded_generation(revision)? else {
            return Ok(None);
        };
        Ok(self
            .unheld_thaws(revision, &record)
            .into_iter()
            .next()
            .map(|(zone, thaw, _)| {
                let why = format!(
                    "revision {revision} thaws the zone, and its journal does not hold the thaw"
                );
                (zone, thaw.clone(), why)
            }))
    }
}

impl StoppedHandle<'_> {
    /// The thaws of the record of `revision` in the ledger of this manager that the journals of its
    /// state root do not hold, for a restore. After its files, the revision that a restore puts
    /// back is the running one, and a thaw of its record that its journal does not hold refuses the
    /// revision of the restore ([`ZonesHandle::waiting_thaw`]), so the restore checks before its
    /// mark with a manager over the journals here and the ledger that it puts in place.
    ///
    /// A thaw whose zone has no journal file here, as on a new machine, since an archive carries no
    /// journal, is passed over: the zone starts from its restored files, and the revision of the
    /// restore passes it ([`ConfigManager::no_waiting_thaw_for`]). Each other zone comes with what a
    /// start of `here` does, a manager over the same journals, the ledger of this node and its key
    /// files ([`ConfigManager::at_start`]). It cannot append another thaw, or one after a damaged
    /// tail, in another journal, or in a journal that does not read. The marks before the freeze are
    /// not read, as the append does not read them. A record that the ledger does not hold has no
    /// thaw.
    ///
    /// # Errors
    ///
    /// A read of the ledger that fails.
    pub fn unheld_thaws_of(
        self,
        revision: Revision,
        here: &ConfigManager,
    ) -> Result<Vec<(zone::ZoneId, UnheldThaw)>, CommandError> {
        let Some(record) = self.manager.recorded_generation(revision)? else {
            return Ok(Vec::new());
        };
        Ok(self
            .manager
            .unheld_thaws(revision, &record)
            .into_iter()
            .filter(|(zone, _, _)| self.manager.journal_here(zone))
            .map(|(zone, thaw, reading)| {
                let marks = record
                    .journals
                    .iter()
                    .find(|marks| marks.zone == zone.as_str());
                // The answer of the rules of the append alone: the journal ends in the freeze of
                // the thaw, whatever order the marks before it hold, as the append reads it (19f).
                let does = match (reading, marks) {
                    (Some(reading), Some(marks)) => here.at_start(&zone, thaw, marks, &reading),
                    _ => UnheldThaw::Never,
                };
                (zone, does)
            })
            .collect())
    }
}

impl ConfigManager {
    /// Whether a file stands at the journal of `zone` here, whatever it holds.
    fn journal_here(&self, zone: &zone::ZoneId) -> bool {
        std::fs::symlink_metadata(self.journal_path(zone)).is_ok()
    }

    /// What a start of this manager does with `thaw`, with `marks`, for the journal of `zone` as
    /// `reading` reads it, with nothing written. By the rules of
    /// [`ConfigManager::append_waiting_thaw`] it appends the thaw where the record of the running
    /// revision holds this very thaw with these marks, the journal ends in its freeze with no damaged
    /// frame after it (`thaw_pending`), and the ledger knows no transaction past the freeze. It
    /// leaves such a thaw where the facts of the signing are lost ([`ConfigManager::thaw_bar`]).
    fn at_start(
        &self,
        zone: &zone::ZoneId,
        thaw: &ThawRecord,
        marks: &crate::generation::ZoneMarks,
        reading: &zone::journal::Outline,
    ) -> UnheldThaw {
        match self.can_append(zone, thaw, marks, reading) {
            false => UnheldThaw::Never,
            true => self.thaw_bar(zone).map_or(
                UnheldThaw::Appended(thaw.sequence.saturating_sub(1)),
                UnheldThaw::Left,
            ),
        }
    }

    /// Whether the journal and the ledger here take `thaw`, the first part of
    /// [`ConfigManager::at_start`].
    fn can_append(
        &self,
        zone: &zone::ZoneId,
        thaw: &ThawRecord,
        marks: &crate::generation::ZoneMarks,
        reading: &zone::journal::Outline,
    ) -> bool {
        let Ok(Some(current)) = self.generations.current() else {
            return false;
        };
        let Ok(Some(record)) = self.recorded_generation(current) else {
            return false;
        };
        let same = record.thaws.iter().any(|ours| ours == thaw)
            && record
                .journals
                .iter()
                .any(|ours| ours.zone == zone.as_str() && ours == marks);
        same && !matches!(reading.end, zone::journal::End::Damaged { .. })
            && crate::command::journal::updates::thaw_pending(reading, marks, thaw)
            && !self.knows_past(reading.header.id.octets(), thaw.sequence.saturating_sub(1))
    }

    /// Whether the next start has a thaw to append to the journal of `id` for `revision`, the running one.
    /// One that no start appends says no, because the journal then has its own answer.
    ///
    /// # Errors
    ///
    /// A read of the ledger that fails.
    pub(in crate::command) fn owes_thaw(
        &self,
        id: &zone::ZoneId,
        revision: Revision,
    ) -> Result<bool, CommandError> {
        let Some(record) = self.recorded_generation(revision)? else {
            return Ok(false);
        };
        let marks = record.journals.iter().find(|own| own.zone == id.as_str());
        let mut unheld = self.unheld_thaws(revision, &record).into_iter();
        Ok(unheld.any(|(zone, thaw, reading)| {
            zone == *id
                && marks.zip(reading).is_some_and(|(marks, reading)| {
                    self.at_start(id, thaw, marks, &reading) != UnheldThaw::Never
                })
        }))
    }

    /// Each thaw of `record`, the record of `revision`, that the journal of its zone here does not
    /// hold, by [`ConfigManager::thaw_resolved`], with that journal as it reads, where it does. A
    /// journal that is missing or does not read holds no thaw, and so does a place that cannot be
    /// read through held directories ([`zone_store::journal::held`]), which no read waits on. One
    /// rule for a thaw that waits and for the check of a restore.
    fn unheld_thaws<'r>(
        &self,
        revision: Revision,
        record: &'r crate::generation::ConfigGeneration,
    ) -> Vec<(zone::ZoneId, &'r ThawRecord, Option<zone::journal::Outline>)> {
        let mut unheld = Vec::new();
        for thaw in &record.thaws {
            let Ok(zone) = zone::ZoneId::new(&thaw.zone) else {
                continue;
            };
            let Some(marks) = record
                .journals
                .iter()
                .find(|marks| marks.zone == zone.as_str())
            else {
                continue;
            };
            let reading = zone_store::journal::held::read(&self.roots.state.path, &zone)
                .ok()
                .flatten()
                .and_then(|bytes| zone::journal::outline(&bytes).ok());
            let held = reading.as_ref().is_some_and(|reading| {
                self.thaw_resolved(&zone, revision.value(), marks, thaw, reading)
            });
            if !held {
                unheld.push((zone, thaw, reading));
            }
        }
        unheld
    }

    /// Whether the thaw `thaw` that generation `revision` commits with the marks `marks` no
    /// longer waits on the journal of `reading`. The journal holds it, or the ledger records the
    /// journal as the current journal of the zone, which no recorded journal replaces, and either
    /// records a path of cuts and remakes from the journal of the thaw to it, or records it as a
    /// cut or a remake made while generation `revision` or a later one ran. A cut that keeps the
    /// thaw holds it under the id of the cut, and an explicit remake or cut of the zone ends the
    /// wait for good. A replacement that only the header of the file claims, a journal that the
    /// ledger does not record, and a journal that a later one replaces keep the wait.
    fn thaw_resolved(
        &self,
        zone: &zone::ZoneId,
        revision: u64,
        marks: &crate::generation::ZoneMarks,
        thaw: &ThawRecord,
        reading: &zone::journal::Outline,
    ) -> bool {
        if holds_thaw(reading, marks, thaw) {
            return true;
        }
        let file = reading.header.id.octets();
        let origin = marks.base.journal;
        if file == origin {
            return false;
        }
        let Ok(rows) = self.control.journals_of(zone.as_str(), &[file, origin]) else {
            return false;
        };
        let of_zone = |row: &&state::ZoneJournal| {
            row.row
                .zone
                .as_deref()
                .is_none_or(|other| other == zone.as_str())
        };
        // The file is the current journal: no journal of the zone that the ledger records
        // replaces it.
        if rows
            .iter()
            .filter(of_zone)
            .any(|row| row.replaces.is_some_and(|(from, _)| from == file))
        {
            return false;
        }
        let Some(current) = rows.iter().filter(of_zone).find(|row| row.journal == file) else {
            return false;
        };
        // A cut or a remake of the zone that the ledger records since the thaw: the operator made a
        // journal that the zone can use.
        if current.replaces.is_some()
            && current
                .first_revision
                .is_some_and(|made| made >= Revision::new(revision))
        {
            return true;
        }
        // A path back from the file to the journal of the thaw, every step a row of the ledger.
        let mut at = file;
        let mut seen = std::collections::HashSet::new();
        while seen.insert(at) {
            let Some(row) = rows.iter().filter(of_zone).find(|row| row.journal == at) else {
                return false;
            };
            let Some((from, _)) = row.replaces else {
                return false;
            };
            if from == origin {
                return true;
            }
            at = from;
        }
        false
    }

    /// [`ConfigManager::no_waiting_thaw`] for `payload`. The revision of a restore, an `Adopt`,
    /// passes a thaw of the revision that it puts back where no journal file of its zone stands
    /// here, as on a new machine: the zone starts from its restored files, and the revision that
    /// it records holds no thaw. Every other change, and an `Adopt` beside a journal,
    /// waits as before.
    pub(in crate::command) fn no_waiting_thaw_for(
        &self,
        payload: &Payload,
    ) -> Result<(), CommandError> {
        if matches!(payload, Payload::Adopt) && self.waiting_thaws_have_no_journal()? {
            return Ok(());
        }
        self.no_waiting_thaw()
    }

    /// Whether some thaw of the running revision waits, and the zone of each that waits has no
    /// journal file here.
    fn waiting_thaws_have_no_journal(&self) -> Result<bool, CommandError> {
        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(false);
        };
        let Some(record) = self.recorded_generation(revision)? else {
            return Ok(false);
        };
        let unheld = self.unheld_thaws(revision, &record);
        Ok(!unheld.is_empty() && unheld.iter().all(|(zone, _, _)| !self.journal_here(zone)))
    }

    /// Refuse a change while a thaw waits for the start ([`ZonesHandle::waiting_thaw`]). Where no
    /// start appends it before the facts of the signing are known again, the refusal says so.
    pub(in crate::command) fn no_waiting_thaw(&self) -> Result<(), CommandError> {
        let Some(ThawWaits { zone, why, left }) = self.thaw_waits()? else {
            return Ok(());
        };
        let problem = match left {
            Some(left) => format!("{left}. No change of the configuration comes before the thaw"),
            None => format!(
                "a thaw of zone {zone} waits for the start to append it ({why}), so no change of the \
                 configuration comes before it. Restart the server: the start appends the thaw"
            ),
        };
        Err(CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path,
            "configuration",
            problem,
        )))
    }
}

/// What a journal says of a thaw that a generation commits ([`ConfigManager::append_waiting_thaw`]).
enum Waits {
    /// The thaw is appended now, at this place, with the digest of the journal after it and the
    /// base in its header.
    Appended(state::JournalPlace, [u8; 32], u64),
    /// The journal holds the thaw already.
    Holds,
    /// The journal does not wait for the thaw, for this reason, and takes it not.
    Not(String),
}

/// Whether the journal of `reading` holds the thaw `thaw`, whose marks are `marks`: it is the
/// journal that the marks name, and it holds the transaction of the mark, or a prune moved its
/// base past it.
fn holds_thaw(
    reading: &zone::journal::Outline,
    marks: &crate::generation::ZoneMarks,
    thaw: &ThawRecord,
) -> bool {
    let id = reading.header.id.octets();
    id == marks.base.journal
        && thaw.mark(id).is_ok_and(|mark| {
            reading.header.base >= mark.sequence
                || reading
                    .frames
                    .iter()
                    .any(|frame| frame.sequence == mark.sequence && frame.checksum == mark.checksum)
        })
}

// The hooks of the thaws that the tests of this crate name here.
#[cfg(test)]
pub(in crate::command) use hooks::{
    FAIL_RUNNING_THAWS, FAIL_THAW_APPEND, REPLACE_BEFORE_THAW_APPEND, replace_journal_for_a_test,
};

/// The text of `document`, the `records.zone` of `read`, with the serial of its SOA record moved to
/// `serial` and nothing else changed ([`zone::Document::apply`]): the thaw with `--serial-bump` and
/// the rollback both move a serial this way. `None` where the zone holds no SOA record. A text that
/// `$INCLUDE` splits holds no whole zone to rewrite, and is the error.
pub(in crate::command) fn serial_moved(
    read: &zone::Zone,
    document: &zone::Document,
    serial: Serial,
) -> Result<Option<String>, zone::Rewrite> {
    let Some(old) = read
        .holds()
        .find(|record| matches!(record.rdata, dns_proto::RData::Soa(_)))
        .cloned()
    else {
        return Ok(None);
    };
    let mut new = old.clone();
    if let dns_proto::RData::Soa(soa) = &mut new.rdata {
        soa.serial = serial;
    }
    let mut change = zone::Change::default();
    change.removed = vec![old];
    change.added = vec![new];
    document.apply(&change).map(Some)
}

/// The problem of a plain thaw of `zone` whose edited zone `candidate` the row at `witness` of its
/// apex moves, for `cause`, from the frozen head `head`, with the serial `to` of `--serial-bump`.
fn behind_problem(
    zone: &zone::ZoneId,
    candidate: Option<&zone::Zone>,
    (to, witness, cause, head): (Serial, Option<Serial>, ThawCause, Serial),
) -> String {
    let serial = candidate.map_or(head, |candidate| candidate.soa().serial);
    let apex = candidate.map_or_else(String::new, |candidate| candidate.apex().to_string());
    let witness = witness.unwrap_or(serial);
    let why = match cause {
        // A candidate past the bound names the first serial and the bound, as the refusal of an
        // edit does.
        ThawCause::Bound { first } => format!(
            "the thaw would serve serial {serial}, at or past 2^31 from the first serial {first} \
             of {apex}, which served serial {witness}, and such a serial cannot serve"
        ),
        ThawCause::Row(_) | ThawCause::Head => format!(
            "{apex} served serial {witness}, and the thaw would serve serial {serial} after the \
             freeze at serial {head}, which a secondary that holds {witness} does not take"
        ),
    };
    let inside = match cause {
        ThawCause::Bound { first } => format!(" and less than 2^31 from {first}"),
        ThawCause::Row(_) | ThawCause::Head => String::new(),
    };
    format!(
        "{why}. Thaw it with `tadoru zone thaw {zone} --serial-bump`, which writes serial {to}, \
         or write a serial ahead of {witness}{inside}, such as {to}, in its SOA record and thaw it \
         again"
    )
}

/// The problem of a thaw of `zone` that no serial moves past the row of its apex in one frame from
/// the head `head`, for `stop`, with the first serial and the serial of the row, and its way out.
/// Where a serial one frame ahead of the head and of the row exists ([`zone::thaw_reaches`]), the
/// bound from the first serial is the cause, and a reset, a start and the thaw again are the way
/// out. Where none exists, a reset does not help, since it keeps the serial of the row: the thaw
/// runs with the server stopped, which holds no witness, and the next start moves the serial past
/// the row in more than one step. `Exhausted` then needs the reset first, for room. No text names a
/// cut or a remake, which do not drop a standing freeze.
fn thaw_stop_problem(
    zone: &zone::ZoneId,
    candidate: Option<&zone::Zone>,
    stop: zone::ThawStop,
    (first, witness, head): (Serial, Serial, Serial),
) -> String {
    let apex = candidate.map_or_else(String::new, |candidate| candidate.apex().to_string());
    let stopped_thaw = format!(
        "`tadoru zone thaw {zone} --serial-bump` with the server stopped, and start the server: \
         the start moves the serial past {witness} in more than one step"
    );
    let why = match stop {
        zone::ThawStop::Exhausted => format!(
            "{apex} served serial {witness}, the last serial inside 2^31 from its first serial \
             {first}, so no thaw can move past it"
        ),
        zone::ThawStop::OutOfReach => format!(
            "the zone is frozen at serial {head}, and {apex} served serial {witness}: no serial \
             lies one step ahead of {head} and ahead of {witness} inside 2^31 from the first \
             serial {first}, so no thaw can move past it in one frame"
        ),
    };
    let reset = format!("`tadoru zone witness reset {apex}`");
    let way_out = match (stop, zone::thaw_reaches(head, witness)) {
        (_, true) => format!(
            "Stop the server, run {reset} to start its history again on purpose, start the \
             server, and thaw again"
        ),
        (zone::ThawStop::Exhausted, false) => {
            format!("Stop the server, run {reset}, then run {stopped_thaw}")
        }
        (zone::ThawStop::OutOfReach, false) => format!("Stop the server, run {stopped_thaw}"),
    };
    format!("{why}. {way_out}")
}

/// [`refused`] in words that come from the files, the freeze and the serials of `zone` alone, so whoever
/// can view the zone can read them. The other refusals of a thaw can name another zone or its command.
fn own_refused(manager: &ConfigManager, zone: &zone::ZoneId, problem: &str) -> CommandError {
    match refused(manager, zone, problem) {
        CommandError::Invalid(error) => CommandError::Invalid(error.from_its_file()),
        other => other,
    }
}

/// The refusal of a thaw of `zone`, naming its `zone.toml` in the config root.
fn refused(manager: &ConfigManager, zone: &zone::ZoneId, problem: &str) -> CommandError {
    CommandError::Invalid(ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(settings::zones::META),
        "thaw",
        format!("zone {zone} takes no thaw: {problem}"),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A journal holds a thaw where it holds the frame of the thaw with the checksum of its mark,
    /// or where a prune moved its base past it. A frame at the sequence of the thaw with another
    /// checksum, a thaw at another time, holds none.
    #[test]
    fn a_journal_holds_a_thaw_only_with_its_checksum() {
        let thaw = ThawRecord {
            zone: "example-test".into(),
            sequence: 2,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1_000,
            command: [3; 16],
            bumped_from: None,
        };
        let id = zone::journal::JournalId::new([1; 16]);
        let journal = |thawed: zone::journal::Transaction, base: u64| {
            let mut bytes = Vec::new();
            zone::journal::Header {
                zone: zone::ZoneId::new("example-test").unwrap(),
                id,
                base,
                base_checksum: [0; 32],
                replacement: None,
            }
            .write(&mut bytes);
            if base == 0 {
                let freeze = zone::journal::Transaction::freeze(1, Serial::new(1), 900, [2; 16]);
                freeze.write(&mut bytes).unwrap();
                thawed.write(&mut bytes).unwrap();
            }
            zone::journal::outline(&bytes).unwrap()
        };
        let mark = thaw.mark(id.octets()).unwrap();
        let marks = crate::generation::ZoneMarks {
            zone: "example-test".into(),
            base: mark,
            head: mark,
        };
        assert!(holds_thaw(&journal(thaw.transaction(), 0), &marks, &thaw));
        let mut later = thaw.transaction();
        later.time = 1_001;
        assert!(
            !holds_thaw(&journal(later.clone(), 0), &marks, &thaw),
            "another thaw"
        );
        assert!(
            holds_thaw(&journal(later, 2), &marks, &thaw),
            "a base past the thaw"
        );
    }
}
