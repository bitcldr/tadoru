//! What a command touches, and whether the word that it comes on allows each thing.
//!
//! A command carries an [`Authority`], and the applier asks it here, under its lock, before the
//! ledger records anything. So a refused command has no row, no revision number and no file, and a
//! restart never finishes one: what the recovery finds was judged before its row was written.
//!
//! An account is judged in two steps. The first reads the names in the payload
//! ([`ConfigManager::ask_names`]). It is what the caller must have whatever the state is, so it comes
//! before a stored answer, an answer of no change, a stale tag and a frozen zone, each of which tells
//! something. The second builds the files that the command makes and compares them with those that run
//! ([`Locked::ask_rights`]), so no kind of change hides what it touches. The set that was judged is
//! the set that is staged.
//!
//! The word of the kernel and the server itself have every right that exists, so nothing is built
//! for them.
//!
//! What the applier does for itself inside the change of somebody is no touch of that person: it
//! can move the serial of a zone that the change touches already past the serial that the zone
//! served.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use dns_proto::Name;
use settings::zones::{META, Part, Placement, placement_of};
use state::Recorded;
use tadoru_core::rights::{Authority, Level, Section, Touched};
use tadoru_core::{Again, ChangeOrigin, CommandId, Revision};
use zone::ZoneId;

use super::downgrade::Built;
use super::{Command, CommandError, ConfigManager, Locked, Payload, ZonesHandle};
use crate::generation::{ConfigGeneration, FileSet, digest_of};

/// The file that will name who signs in. No build reads it yet, and its name is kept for that.
const SIGN_IN: &str = "sign-in.toml";

/// The settings of a file that an admin alone changes, whatever right on the section a caller has,
/// and whether each asks for a fresh proof of the person too.
const ADMIN_KEYS: [(&str, &str, bool); 2] = [
    (settings::server::FILE, "audit", false),
    (settings::node::FILE, "console_url", true),
];

/// Whether a command of `origin` can come on the word `authority`. Every origin is named, so a new
/// one says here whose word it takes. `released` says that the command is the release of a held plan
/// of a catalog zone, which a person asks for.
fn fits(origin: &ChangeOrigin, authority: &Authority, released: bool) -> bool {
    let person = matches!(authority, Authority::Account { .. } | Authority::Socket);
    match origin {
        ChangeOrigin::Api { .. } => person,
        ChangeOrigin::Catalog { .. } => person == released,
        ChangeOrigin::Filesystem
        | ChangeOrigin::DynamicUpdate { .. }
        | ChangeOrigin::Acme { .. }
        | ChangeOrigin::Witness { .. }
        | ChangeOrigin::Expiry { .. } => matches!(authority, Authority::Server),
        // Nothing makes a command of another node yet, so no word is right for one.
        ChangeOrigin::Cluster { .. } => false,
    }
}

/// Refuse a command of `origin` that does not come on the word `authority` ([`fits`]). It is a fault
/// of the code of this server, so no key keeps the refusal.
fn fitting(
    origin: &ChangeOrigin,
    authority: &Authority,
    released: bool,
) -> Result<(), CommandError> {
    match fits(origin, authority, released) {
        true => Ok(()),
        false => Err(CommandError::NotFit {
            origin: origin.label(),
        }),
    }
}

/// The first thing of `touched` that `authority` does not allow, or `Ok`. A section goes before a
/// zone, so a refusal names the part that everybody knows where it can.
fn ask(authority: &Authority, touched: &[Touched]) -> Result<(), CommandError> {
    let is_zone = |touched: &&Touched| matches!(touched, Touched::Zone(..));
    let parts = touched.iter().filter(|touched| !is_zone(touched));
    let zones = touched.iter().filter(is_zone);
    match parts
        .chain(zones)
        .find(|touched| !authority.allows(touched))
    {
        Some(missing) => Err(CommandError::NotAllowed {
            missing: missing.clone(),
        }),
        None => Ok(()),
    }
}

/// The highest level of each section: what a change needs whose effect nobody can tell.
fn everything() -> impl Iterator<Item = Touched> {
    Section::ALL.iter().filter_map(|section| {
        let highest = section.levels().last()?;
        Some(Touched::Section(*section, *highest))
    })
}

/// The files of one side of a comparison: their digests, and a way to read one.
struct Side<'a> {
    digests: BTreeMap<PathBuf, [u8; 32]>,
    source: Source<'a>,
}

enum Source<'a> {
    /// The record of a revision, and the directory that holds its files.
    Record(Box<ConfigGeneration>, PathBuf),
    Set(&'a FileSet),
}

/// A file that is there and does not read.
struct Unread;

/// The files that a source of the block lists reads.
#[derive(Default)]
struct Lists {
    named: BTreeSet<PathBuf>,
    /// A `blocking.toml` did not read, so each file can be one of them.
    unread: bool,
}

impl Lists {
    fn of(sides: &[&Side<'_>]) -> Self {
        let mut lists = Self::default();
        for side in sides {
            match side.read(Path::new(settings::blocking::FILE)) {
                Ok(Some(bytes)) => lists
                    .named
                    .extend(settings::blocking::list_paths_in(&bytes)),
                Ok(None) => {}
                Err(Unread) => lists.unread = true,
            }
        }
        lists
    }

    fn hold(&self, path: &Path) -> bool {
        self.named.contains(path)
    }

    /// Whether a source reads a file of zone `id`, or nobody can tell.
    fn hold_of(&self, id: &ZoneId) -> bool {
        let directory = Path::new(crate::ZONES_DIR).join(id.as_str());
        self.unread || self.named.iter().any(|list| list.starts_with(&directory))
    }
}

impl<'a> Side<'a> {
    fn of_record(record: ConfigGeneration, directory: PathBuf) -> Self {
        let digests = record
            .manifest
            .iter()
            .map(|entry| (entry.path.components().collect(), entry.digest))
            .collect();
        Self {
            digests,
            source: Source::Record(Box::new(record), directory),
        }
    }

    fn of_set(files: &'a FileSet) -> Self {
        let digests = files
            .iter()
            .map(|(path, (contents, _))| (path.clone(), digest_of(contents)))
            .collect();
        Self {
            digests,
            source: Source::Set(files),
        }
    }

    /// The bytes of the file at `path`, or `None` where this side holds none.
    fn read(&self, path: &Path) -> Result<Option<Cow<'_, [u8]>>, Unread> {
        match &self.source {
            Source::Set(files) => Ok(files
                .get(path)
                .map(|(contents, _)| Cow::Borrowed(contents.as_slice()))),
            Source::Record(record, directory) => record
                .manifest
                .iter()
                .find(|entry| entry.path.components().eq(path.components()))
                .map(|entry| super::read_recorded(directory, entry).map(Cow::Owned))
                .transpose()
                .map_err(|_| Unread),
        }
    }

    fn holds(&self, path: &Path) -> bool {
        self.digests.contains_key(path)
    }

    /// The apex of zone `id`, or `None` where this side holds no such zone.
    fn apex(&self, id: &ZoneId) -> Option<Result<Name<'static>, Unread>> {
        let meta = meta_of(id);
        let bytes = match self.read(&meta) {
            Ok(bytes) => bytes?,
            Err(unread) => return Some(Err(unread)),
        };
        let apex = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| toml::from_str::<settings::raw::Zone>(text).ok())
            .and_then(|raw| settings::zones::validate_meta(&raw, &meta).ok())
            .map(|meta| meta.apex().clone());
        Some(apex.ok_or(Unread))
    }

    /// The setting `key` of the file at `path`, or `None` where this side does not hold it.
    fn setting(&self, path: &Path, key: &str) -> Result<Option<toml::Value>, Unread> {
        let Some(bytes) = self.read(path)? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| Unread)?;
        let table: toml::Table = toml::from_str(text).map_err(|_| Unread)?;
        Ok(table.get(key).cloned())
    }
}

fn meta_of(id: &ZoneId) -> PathBuf {
    Path::new(crate::ZONES_DIR).join(id.as_str()).join(META)
}

/// The zone whose directory `path` names, with no file in it: how a route names a whole zone in the
/// command of a key.
fn whole_zone(path: &Path) -> Option<ZoneId> {
    let inside = path.strip_prefix(crate::ZONES_DIR).ok()?;
    let mut parts = inside.components();
    let id = parts.next()?.as_os_str().to_str()?;
    match parts.next() {
        None => ZoneId::new(id).ok(),
        Some(_) => None,
    }
}

/// What a caller must have for a change of zone `id`, beside the rights on its settings: `level` on
/// its apex as `side` holds it, and the right on the block lists where a source of `lists` reads a
/// file of the zone. With no apex that reads, the right on the section stands for the zone.
fn touch_zone(out: &mut Vec<Touched>, side: &Side<'_>, lists: &Lists, id: &ZoneId, level: Level) {
    out.push(match side.apex(id) {
        Some(Ok(apex)) => Touched::Zone(apex, level),
        Some(Err(Unread)) | None => Touched::Section(Section::Zones, level),
    });
    if lists.hold_of(id) {
        out.push(Touched::Section(Section::Blocking, Level::Modify));
    }
}

/// What a caller must have to change the file at `path`, which is no file of a zone: the right on its
/// part, and the right on the block lists too where a source reads it, whatever file it is.
fn touch_file(out: &mut Vec<Touched>, lists: &Lists, path: &Path) {
    let part = |section| Touched::Section(section, Level::Modify);
    let own = match path.to_str() {
        Some(settings::server::FILE) => Some(part(Section::Resolver)),
        Some(settings::node::FILE) => Some(part(Section::Node)),
        Some(settings::blocking::FILE) => Some(part(Section::Blocking)),
        Some(settings::clients::FILE) => Some(part(Section::Clients)),
        Some(SIGN_IN) => Some(Touched::AdminOnly { proof: true }),
        _ => None,
    };
    let list = lists.hold(path) || settings::is_list_file(path);
    // A file that nothing reads, such as a note beside `server.toml`. No section has it, so it takes
    // the right to change every one of them, which an operator has.
    if own.is_none() && !list {
        out.extend(
            Section::ALL
                .iter()
                .filter(|section| section.has(Level::Modify))
                .map(|section| part(*section)),
        );
    }
    out.extend(own);
    if list || lists.unread {
        out.push(part(Section::Blocking));
    }
}

/// What the names in `payload` say that it touches, with the apexes and the lists of `running`. A
/// rollback names nothing, and the second step knows. `None` for a payload that no account sends.
fn named(payload: &Payload, running: &Side<'_>, lists: &Lists) -> Option<Vec<Touched>> {
    let mut out = Vec::new();
    match payload {
        Payload::Set { path, .. }
        | Payload::Unset { path, .. }
        | Payload::ReplaceFile { path, .. }
        | Payload::ReplaceBytes { path, .. }
        | Payload::CreateFile { path, .. }
        | Payload::CreateBytes { path, .. }
        | Payload::DeleteFile { path } => {
            let deleted = matches!(payload, Payload::DeleteFile { .. });
            match placement_of(path) {
                Ok(Placement::Part(id, Part::Meta)) if deleted => {
                    touch_zone(&mut out, running, lists, &id, Level::Delete);
                }
                Ok(Placement::Part(_, Part::Meta)) => {
                    out.push(Touched::Section(Section::Zones, Level::Modify));
                }
                Ok(Placement::Part(id, Part::Records | Part::Included(_))) => {
                    touch_zone(&mut out, running, lists, &id, Level::Modify);
                }
                // The name of the directory of all zones, with no zone in it: how a route names a
                // zone that it makes in the command of a key.
                Err(_) if path == Path::new(crate::ZONES_DIR) => {
                    out.push(Touched::Section(Section::Zones, Level::Modify));
                }
                Ok(Placement::Elsewhere) | Err(_) => match whole_zone(path) {
                    Some(id) => {
                        let level = match deleted {
                            true => Level::Delete,
                            false => Level::Modify,
                        };
                        touch_zone(&mut out, running, lists, &id, level);
                    }
                    None => touch_file(&mut out, lists, path),
                },
            }
        }
        Payload::Batch(members) => {
            for member in members {
                out.extend(named(member, running, lists)?);
            }
        }
        Payload::ConvertZone(_) | Payload::CatalogSync { .. } => {
            out.push(Touched::Section(Section::Zones, Level::Modify));
        }
        Payload::Checkpoint { zone, .. } | Payload::Thaw { zone, .. } => {
            touch_zone(&mut out, running, lists, zone, Level::Modify);
        }
        Payload::Rollback { .. } => {}
        Payload::Adopt
        | Payload::ZoneUpdate { .. }
        | Payload::AcmeRecord(_)
        | Payload::RecordChange(_)
        | Payload::SerialMove { .. }
        | Payload::RecordExpiry { .. } => return None,
    }
    Some(out)
}

/// What differs between the files of `before` and those of `after`.
fn differing(before: &Side<'_>, after: &Side<'_>) -> Vec<Touched> {
    let lists = Lists::of(&[before, after]);
    let paths: BTreeSet<&PathBuf> = before.digests.keys().chain(after.digests.keys()).collect();
    let mut out = Vec::new();
    // Each zone with a file that differs, and whether its `zone.toml` does.
    let mut zones: BTreeMap<ZoneId, bool> = BTreeMap::new();
    for path in paths {
        if before.digests.get(path) == after.digests.get(path) {
            continue;
        }
        match placement_of(path) {
            Ok(Placement::Part(id, part)) => {
                *zones.entry(id).or_default() |= matches!(part, Part::Meta);
            }
            Ok(Placement::Elsewhere) | Err(_) => touch_file(&mut out, &lists, path),
        }
    }
    // The names that a changed `zone.toml` gives. No two zones of a set have one name, so a zone that
    // did not change gives none of them.
    let given: Vec<Name<'static>> = zones
        .iter()
        .filter(|(_, meta)| **meta)
        .filter_map(|(id, _)| after.apex(id)?.ok())
        .collect();
    for (id, meta) in &zones {
        if !meta {
            touch_zone(&mut out, before, &lists, id, Level::Modify);
            continue;
        }
        let stays = after.holds(&meta_of(id));
        if stays {
            out.push(Touched::Section(Section::Zones, Level::Modify));
        }
        // The name that the zone had goes where no zone has it after the change. A zone that got
        // another name is such a one, and one that moved to another id is not. A new `zone.toml` that
        // gives no name makes no revision: the check of the set refuses it and says why. One of a
        // revision that ran had a name, which nobody can tell where its files went.
        let fresh = matches!(after.source, Source::Set(_));
        let unnamed = fresh && matches!(after.apex(id), Some(Err(Unread)));
        match before.apex(id) {
            None => {}
            Some(_) if unnamed => {}
            Some(Ok(apex)) if given.contains(&apex) => {}
            Some(Ok(_) | Err(Unread)) => {
                touch_zone(&mut out, before, &lists, id, Level::Delete);
            }
        }
        // A file of the zone that a source reads, where the name of the zone stays.
        if lists.hold_of(id) {
            out.push(Touched::Section(Section::Blocking, Level::Modify));
        }
    }
    for (file, key, proof) in ADMIN_KEYS {
        let file = Path::new(file);
        if before.digests.get(file) == after.digests.get(file) {
            continue;
        }
        let same = match (before.setting(file, key), after.setting(file, key)) {
            (Ok(was), Ok(is)) => was == is,
            // A file that does not parse makes no revision: the check of the set refuses it with the
            // same parser, and its words say why.
            (Ok(_), Err(Unread)) => true,
            // Nobody can say what it was. Every build refuses the key, so no revision that ran held
            // it, and an operator keeps the way out of a damaged revision. The build that takes such
            // a setting asks for an admin here.
            (Err(Unread), Ok(is)) => is.is_none(),
            (Err(Unread), Err(Unread)) => true,
        };
        if !same {
            out.push(Touched::AdminOnly { proof });
        }
    }
    out
}

impl ConfigManager {
    /// The files of the revision that runs, by its record. `None` where none runs or no record of it
    /// reads.
    fn running_side(&self) -> Option<Side<'static>> {
        let current = self.generations.current().ok().flatten()?;
        self.recorded_side(current)
    }

    /// The files of `revision`, by its record in the ledger.
    fn recorded_side(&self, revision: Revision) -> Option<Side<'static>> {
        let record = self.recorded_generation(revision).ok().flatten()?;
        Some(Side::of_record(
            record,
            self.generations.directory(revision),
        ))
    }

    /// The first step: whether the word of `command` allows what the names in its payload touch. It
    /// builds nothing, so it comes before every answer that a state or the ledger gives.
    pub(in crate::command) fn ask_names(&self, command: &Command) -> Result<(), CommandError> {
        let released = matches!(
            command.payload,
            Payload::CatalogSync {
                release: Some(_),
                ..
            }
        );
        fitting(&command.origin, &command.authority, released)?;
        if !matches!(command.authority, Authority::Account { .. }) {
            return Ok(());
        }
        let empty = FileSet::new();
        let running = self.running_side().unwrap_or_else(|| Side::of_set(&empty));
        let Some(touched) = named(&command.payload, &running, &Lists::of(&[&running])) else {
            return Err(CommandError::NotFit {
                origin: command.origin.label(),
            });
        };
        ask(&command.authority, &touched)
    }

    /// Whether the word of `by` allows a change of the state of zone `id`: a freeze, a thaw, a
    /// checkpoint. The apex is the one that the running revision gives the id at this moment.
    pub(in crate::command) fn ask_zone(
        &self,
        (origin, authority): &(ChangeOrigin, Authority),
        id: &ZoneId,
    ) -> Result<(), CommandError> {
        fitting(origin, authority, false)?;
        if !matches!(authority, Authority::Account { .. }) {
            return Ok(());
        }
        let empty = FileSet::new();
        let running = self.running_side().unwrap_or_else(|| Side::of_set(&empty));
        let mut touched = Vec::new();
        touch_zone(
            &mut touched,
            &running,
            &Lists::of(&[&running]),
            id,
            Level::Modify,
        );
        ask(authority, &touched)
    }

    /// Whether `authority` allows the change from the running revision to `files`, for a step that
    /// has the files before its command: a thaw reads them from the configuration root.
    pub(in crate::command) fn ask_files(
        &self,
        authority: &Authority,
        files: &FileSet,
    ) -> Result<(), CommandError> {
        if !matches!(authority, Authority::Account { .. }) {
            return Ok(());
        }
        ask(authority, &self.touched_by(files, false))
    }

    /// Whether `authority` allows what the command of `row` did, before the answer of that row goes out
    /// for a repeat. A row that made a revision is judged by the records of the ledger: what the
    /// revision changed against the one before it. For a row that made none, the names that the caller
    /// was asked for are what it asked for, but for a rollback, which names nothing: `rollback`.
    pub(in crate::command) fn ask_stored(
        &self,
        authority: &Authority,
        row: &Recorded,
        rollback: bool,
    ) -> Result<(), CommandError> {
        if !matches!(authority, Authority::Account { .. }) {
            return Ok(());
        }
        let made = row.generation.is_some();
        if !made && !rollback {
            return Ok(());
        }
        let touched = row
            .revision
            .filter(|_| made)
            .and_then(|revision| self.touched_by_revision(revision, rollback))
            .unwrap_or_else(|| everything().collect());
        ask(authority, &touched)
    }

    /// What `revision` changed against the revision that it was made from. `None` where the ledger
    /// does not hold the record of both. A `rollback` touched each zone that has a journal, or whose
    /// serial it moved, with no other file of the zone: its record names them. It names no zone that
    /// waited for a move of its serial and waits still, which the rollback asked for too.
    fn touched_by_revision(&self, revision: Revision, rollback: bool) -> Option<Vec<Touched>> {
        let after = self.recorded_side(revision)?;
        let Source::Record(record, _) = &after.source else {
            return None;
        };
        let before = self.recorded_side(record.parent_revision?)?;
        let mut out = differing(&before, &after);
        if rollback {
            let lists = Lists::of(&[&before]);
            let marked = record.journals.iter().map(|marks| &marks.zone);
            let moved = record.moves.iter().map(|moved| &moved.zone);
            for named in marked.chain(&record.unmarked).chain(moved) {
                if let Ok(id) = ZoneId::new(named)
                    && before.holds(&meta_of(&id))
                {
                    touch_zone(&mut out, &before, &lists, &id, Level::Modify);
                }
            }
        }
        Some(out)
    }

    /// What the change from the running revision to `files` touches. `rollback` says that the change
    /// puts back an older revision, which takes the mark from the journal of each zone.
    fn touched_by(&self, files: &FileSet, rollback: bool) -> Vec<Touched> {
        let after = Side::of_set(files);
        let current = self.generations.current().ok().flatten();
        let Some(before) = current.and_then(|revision| self.recorded_side(revision)) else {
            return self.touched_from_unknown(current, &after);
        };
        let mut out = differing(&before, &after);
        if rollback {
            self.touched_journals(&mut out, &before, &after);
        }
        out
    }

    /// What a change to `after` touches where no record says what runs. Each file can differ, so it
    /// takes the highest level of each section. No revision that runs can hold a setting that an
    /// admin alone changes, because every build refuses its key, so an operator keeps the way out of
    /// a ledger that is damaged. The build that takes such a setting asks for an admin here. The
    /// one file of that kind can lie in the directory of the revision, as a file that nothing reads.
    fn touched_from_unknown(&self, current: Option<Revision>, after: &Side<'_>) -> Vec<Touched> {
        let mut out: Vec<Touched> = everything().collect();
        let sign_in = Path::new(SIGN_IN);
        let ran = match current {
            Some(revision) => {
                std::fs::symlink_metadata(self.generations.directory(revision).join(sign_in))
                    .map_or_else(
                        |error| error.kind() != std::io::ErrorKind::NotFound,
                        |_| true,
                    )
            }
            None => false,
        };
        if ran || after.holds(sign_in) {
            out.push(Touched::AdminOnly { proof: true });
        }
        for (file, key, proof) in ADMIN_KEYS {
            if matches!(after.setting(Path::new(file), key), Ok(Some(_))) {
                out.push(Touched::AdminOnly { proof });
            }
        }
        out
    }

    /// The zones of `after` whose state a rollback changes though no file of them differs. A
    /// generation that puts back other files marks no journal that the running one marks or that the
    /// ledger knows, so such a zone takes no update after it. And a zone that waits for a move of its
    /// serial gets it with the rollback.
    fn touched_journals(&self, out: &mut Vec<Touched>, before: &Side<'_>, after: &Side<'_>) {
        let lists = Lists::of(&[before]);
        let marked = |id: &ZoneId| match &before.source {
            Source::Record(record, _) => {
                record
                    .journals
                    .iter()
                    .any(|marks| marks.zone == id.as_str())
                    || record.unmarked.iter().any(|listed| listed == id.as_str())
            }
            Source::Set(_) => false,
        };
        let ids: BTreeSet<ZoneId> = after
            .digests
            .keys()
            .filter_map(|path| match placement_of(path) {
                Ok(Placement::Part(id, Part::Meta)) => Some(id),
                _ => None,
            })
            .collect();
        for id in ids {
            // A zone that the rollback makes again was asked for with its `zone.toml`.
            if before.holds(&meta_of(&id))
                && (marked(&id) || self.had_journal(&id) || self.witness_wait_of(&id).is_some())
            {
                touch_zone(out, before, &lists, &id, Level::Modify);
            }
        }
    }
}

impl ZonesHandle<'_> {
    /// [`ConfigManager::command_of`] for a repeat of a freeze, a thaw or a checkpoint of `zone` by a
    /// caller: the word of `by` is asked for the zone first, and then for what the command did, so a
    /// caller who lost a right gets no answer of before.
    pub fn command_of(
        self,
        id: &CommandId,
        zone: &ZoneId,
        by: &(ChangeOrigin, Authority),
    ) -> Result<Option<Recorded>, CommandError> {
        self.manager.ask_zone(by, zone)?;
        let row = self.manager.command_of(id)?;
        if let Some(row) = &row {
            self.manager.ask_stored(&by.1, row, false)?;
        }
        Ok(row)
    }
}

impl Locked<'_> {
    /// Both steps, under the lock that `self` holds: whether the word of `command` allows each thing
    /// that the command touches, against the revision that runs. The build of the files that it judged
    /// is given back, a refusal of the build included, and the caller stages it or refuses with it. So
    /// nothing is staged that was not judged. `None` where nothing was built.
    ///
    /// A command that does not build changes nothing. The names in its payload were asked, so its
    /// refusal can go out. A rollback names nothing, so the refusal of one is for a caller who could
    /// change every section.
    ///
    /// A repeat that the ledger answers is judged by what its first try did, and not by what the same
    /// change is now, so a caller who still has those rights gets the answer. `again` says which row
    /// answers, as the caller of this reads it next.
    pub(super) fn ask_rights(
        &self,
        command: &Command,
        again: Again,
        now: i64,
    ) -> Result<Built, CommandError> {
        self.ask_names(command)?;
        if !matches!(command.authority, Authority::Account { .. }) {
            return Ok(None);
        }
        if let Some(row) = self.control.answer_of(&command.id, again)? {
            self.ask_stored(
                &command.authority,
                &row,
                super::is_rollback(&command.payload),
            )?;
            return Ok(None);
        }
        // The names say all that a checkpoint touches. Its file comes from the journal of the zone.
        if matches!(command.payload, Payload::Checkpoint { .. }) {
            return Ok(None);
        }
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let syncing = matches!(command.payload, Payload::CatalogSync { .. });
        let lowered = match syncing {
            true => Some(self.lowered_sync(command)?),
            false => None,
        };
        let command = lowered.as_ref().unwrap_or(command);
        let rollback = super::is_rollback(&command.payload);
        let built = self.build_set(command, current, now);
        let touched = match &built {
            Ok(next) => self.touched_by(&next.files, rollback),
            Err(_) if rollback => everything().collect(),
            Err(_) => Vec::new(),
        };
        ask(&command.authority, &touched)?;
        // The stage builds the files of a sync again, from the same prepared batch under the same lock.
        Ok((!syncing).then_some(built))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "touched_tests.rs"]
mod tests;
