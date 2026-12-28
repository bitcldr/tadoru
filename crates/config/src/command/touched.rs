//! What a command touches, and whether the word that it comes on allows each thing.
//!
//! A command carries an [`Authority`], and the applier asks it here, under its lock, before the
//! ledger records anything. So a refused command has no row, no revision number and no file, and a
//! restart never finishes one: what the recovery finds was judged before its row was written. The
//! one exception is a grant that only the save finds ([`Locked::ask_grants`]). That refusal comes
//! after the row, which then says `failed`, and before the stage, so it leaves no file.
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

use super::By;
use dns_proto::Name;
use settings::zones::{META, Part, Placement, placement_of};
use state::Recorded;
use tadoru_core::rights::{Authority, Level, Section, Touched, Word};
use tadoru_core::{Again, ChangeOrigin, CommandId, Revision};
use zone::ZoneId;

mod early;
pub(in crate::command) mod wider;

use super::downgrade::Built;
use super::{Command, CommandError, ConfigManager, Locked, Payload, ZonesHandle};
use crate::generation::{ConfigGeneration, FileSet, digest_of};

/// The settings of a file that an admin alone changes, whatever right on the section a caller has,
/// and what each asks for beside the role.
const ADMIN_KEYS: [(&str, &str, Word); 2] = [
    (settings::server::FILE, AUDIT, Word::Role),
    (settings::node::FILE, CONSOLE_URL, Word::Proof),
];

/// The table that says how long the audit keeps who did what.
const AUDIT: &str = "audit";

/// The setting that says where a login at a provider comes back to.
const CONSOLE_URL: &str = "console_url";

/// What an admin alone changes, as the process published it for the running revision. No record and no
/// file on the disk vouches for it, so it says what runs where neither can.
struct InForce {
    audit: toml::Value,
    console_url: Option<toml::Value>,
    /// The digest of `sign-in.toml`, or `None` where the revision holds none.
    sign_in: Option<[u8; 32]>,
    /// Whether the revision holds a file under another spelling of that name. Which one is not known here,
    /// so no change is known to keep it.
    other_sign_in: bool,
}

impl InForce {
    /// Whether the setting `key` of [`ADMIN_KEYS`] is the one that a file with `written` gives.
    fn keeps(&self, key: &str, written: Option<toml::Value>) -> bool {
        let written = effective(key, written);
        match key == AUDIT {
            true => written.as_ref() == Some(&self.audit),
            false => written == self.console_url,
        }
    }

    /// Whether `after` holds the same `sign-in.toml`, and nothing else under its name.
    fn keeps_sign_in(&self, after: &Side<'_>) -> bool {
        let own = Path::new(settings::sign_in::FILE);
        let ours = |path: &&PathBuf| settings::sign_in::is_its_name(path);
        !self.other_sign_in
            && after.digest(own) == self.sign_in.as_ref()
            && after.digests.keys().filter(ours).all(|path| path == own)
    }
}

/// What the setting `key` of [`ADMIN_KEYS`] says where a file holds `written`. The audit has a default,
/// so a file that leaves its days out says the same as one that writes the default.
fn effective(key: &str, written: Option<toml::Value>) -> Option<toml::Value> {
    if key != AUDIT {
        return written;
    }
    let days = written.as_ref().and_then(|table| table.get("keep_days"));
    let default = || i64::from(settings::audit::Audit::default().keep_days()).into();
    Some(days.cloned().unwrap_or_else(default))
}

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
        | ChangeOrigin::Expiry { .. }
        | ChangeOrigin::Signing { .. } => matches!(authority, Authority::Server),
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

/// How long the rights of an account hold for a change, from the read of them until the change has the
/// lock of the applier. It is the time that a request waits for a change.
pub const RIGHTS_LAST: std::time::Duration = std::time::Duration::from_secs(20);

/// Refuse a word whose rights were read too long ago ([`RIGHTS_LAST`]). A writer asks it once, right
/// after it takes the lock, so a change that is under way does not end half way.
pub(in crate::command) fn in_time(authority: &Authority) -> Result<(), CommandError> {
    match authority.is_past(RIGHTS_LAST, std::time::Instant::now()) {
        true => Err(CommandError::TooLate),
        false => Ok(()),
    }
}

/// The first thing of `touched` that `authority` does not allow, or `Ok`. A section goes before a
/// zone, so a refusal names the part that everybody knows where it can. For an administrator, a refusal for a
/// word names the strongest one that the change needs, so a person gives one proof and not two. Nobody else
/// can give a word that is enough, so no other caller hears of it.
fn ask(authority: &Authority, touched: &[Touched]) -> Result<(), CommandError> {
    let is_zone = |touched: &&Touched| matches!(touched, Touched::Zone(..));
    let parts = touched.iter().filter(|touched| !is_zone(touched));
    let zones = touched.iter().filter(is_zone);
    match parts
        .chain(zones)
        .find(|touched| !authority.allows(touched))
    {
        Some(missing) => {
            let words = touched.iter().filter_map(|touched| match touched {
                Touched::AdminOnly { needs } => Some(*needs),
                Touched::Section(..) | Touched::Zone(..) => None,
            });
            let is_admin = authority.allows(&Touched::AdminOnly { needs: Word::Role });
            Err(CommandError::NotAllowed {
                missing: match (missing, words.max()) {
                    (Touched::AdminOnly { .. }, Some(needs)) if is_admin => {
                        Touched::AdminOnly { needs }
                    }
                    _ => missing.clone(),
                },
            })
        }
        None => Ok(()),
    }
}

/// What an admin lacks for a setting that needs `needs`, in the words of a refusal.
pub(in crate::command) const fn needs_said(needs: Word) -> &'static str {
    match needs {
        Word::Role => {
            "this change needs an admin: it changes a setting that an admin alone changes"
        }
        Word::Proof => {
            "this change needs an admin and a fresh proof of who they are: it changes a setting that decides who \
             gets in"
        }
        Word::ProofByPhone => {
            "this change needs an admin and a fresh proof with a code of their phone: it asks more accounts for a \
             second factor. A recovery code is not enough"
        }
    }
}

/// Whether `authority` allows a sync of a catalog zone at all, before anything of its plan or of a try
/// before it goes out. What the plan touches is judged with the command.
pub(in crate::command) fn ask_sync(authority: &Authority) -> Result<(), CommandError> {
    match authority {
        Authority::Account { .. } => ask(
            authority,
            &[Touched::Section(Section::Zones, Level::Modify)],
        ),
        Authority::Socket | Authority::Server => Ok(()),
    }
}

/// The highest level of each section: what a change needs whose effect nobody can tell.
fn everything() -> impl Iterator<Item = Touched> {
    Section::ALL.iter().filter_map(|section| {
        let highest = section.levels().last()?;
        Some(Touched::Section(*section, *highest))
    })
}

/// Whether the word of `by` allows a change of the records or of the state of zone `id` as `snapshot`
/// holds it. It reads the snapshot alone, so a route asks it for the snapshot that its answer comes from,
/// and nothing of the zone goes out before the question. An id that the snapshot does not hold takes the
/// right on the section, as a new zone does. A caller without the right on the zone hears of the zone alone,
/// and not that a block list lies in it.
pub fn ask_in(
    snapshot: &settings::Snapshot,
    (origin, authority, _): &By,
    id: &ZoneId,
) -> Result<(), CommandError> {
    fitting(origin, authority, false)?;
    if !matches!(authority, Authority::Account { .. }) {
        return Ok(());
    }
    ask(
        authority,
        &[match apex_in(snapshot, id) {
            Some(apex) => Touched::Zone(apex, Level::Modify),
            None => Touched::Section(Section::Zones, Level::Modify),
        }],
    )?;
    // The lists after the zone, because a refusal for them says that the zone is there.
    let directory = Path::new(crate::ZONES_DIR).join(id.as_str());
    let mut lists = snapshot
        .blocking
        .sources()
        .iter()
        .filter_map(|source| source.list_path());
    match lists.any(|list| list.starts_with(&directory)) {
        true => ask(
            authority,
            &[Touched::Section(Section::Blocking, Level::Modify)],
        ),
        false => Ok(()),
    }
}

/// The apex of zone `id` in `snapshot`: a zone of an operator, a secondary and a catalog among them, a
/// stub zone, or the local root.
pub fn apex_in(snapshot: &settings::Snapshot, id: &ZoneId) -> Option<Name<'static>> {
    let zones = snapshot.zones.iter();
    zones
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .find(|zone| zone.id() == id)
        .map(|zone| zone.apex().clone())
        .or_else(|| {
            let mut stubs = snapshot.stubs.iter();
            stubs
                .find(|stub| stub.id() == id)
                .map(|stub| stub.apex().clone())
        })
        .or_else(|| {
            let root = snapshot.local_root.as_ref();
            root.filter(|root| root.id() == id).map(|_| Name::root())
        })
}

/// The files of one side of a comparison: their digests, and a way to read one.
pub(super) struct Side<'a> {
    digests: BTreeMap<PathBuf, [u8; 32]>,
    source: Source<'a>,
}

enum Source<'a> {
    /// The record of a revision, and the directory that holds its files.
    Record(Box<ConfigGeneration>, PathBuf),
    Set(&'a FileSet),
}

/// A file that is there and does not read.
pub(super) struct Unread;

/// The files that a source of the block lists reads.
#[derive(Default)]
pub(super) struct Lists {
    named: BTreeSet<PathBuf>,
    /// A `blocking.toml` did not read, so each file can be one of them.
    unread: bool,
}

impl Lists {
    pub(super) fn of(sides: &[&Side<'_>]) -> Self {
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

    /// Whether each `blocking.toml` read.
    pub(super) fn read(&self) -> bool {
        !self.unread
    }

    pub(super) fn hold(&self, path: &Path) -> bool {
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

    /// The digest of the file at `path`, where this side holds one.
    pub(super) fn digest(&self, path: &Path) -> Option<&[u8; 32]> {
        self.digests.get(path)
    }

    /// The digest of each file.
    pub(super) fn digests(&self) -> &BTreeMap<PathBuf, [u8; 32]> {
        &self.digests
    }

    /// The zones that the revision thawed, though no file of them has to differ. The moves of serials in
    /// the record say nothing here: a record also holds the moves of an earlier revision that are not in
    /// the configuration root yet, and a row names the `records.zone` of each move of its own.
    pub(super) fn thawed(&self) -> BTreeSet<ZoneId> {
        let Source::Record(record, _) = &self.source else {
            return BTreeSet::new();
        };
        let ids = record.thaws.iter().map(|thaw| &thaw.zone);
        ids.filter_map(|id| ZoneId::new(id).ok()).collect()
    }

    /// The revision that this one was made from.
    pub(super) fn parent(&self) -> Option<Revision> {
        match &self.source {
            Source::Record(record, _) => record.parent_revision,
            Source::Set(_) => None,
        }
    }

    fn holds(&self, path: &Path) -> bool {
        self.digests.contains_key(path)
    }

    /// The apex of zone `id`, or `None` where this side holds no such zone.
    pub(super) fn apex(&self, id: &ZoneId) -> Option<Result<Name<'static>, Unread>> {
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
        setting_in(&bytes, key)
    }
}

/// The setting `key` of a file with `bytes`.
fn setting_in(bytes: &[u8], key: &str) -> Result<Option<toml::Value>, Unread> {
    let text = std::str::from_utf8(bytes).map_err(|_| Unread)?;
    let table: toml::Table = toml::from_str(text).map_err(|_| Unread)?;
    Ok(table.get(key).cloned())
}

pub(super) fn meta_of(id: &ZoneId) -> PathBuf {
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
        // The whole name, because a volume can take another spelling for the file, and a directory there
        // keeps the file away.
        _ if settings::sign_in::is_its_name(path) => {
            Some(Touched::AdminOnly { needs: Word::Proof })
        }
        Some(settings::server::FILE) => Some(part(Section::Resolver)),
        Some(settings::node::FILE) => Some(part(Section::Node)),
        Some(settings::blocking::FILE) => Some(part(Section::Blocking)),
        Some(settings::clients::FILE) => Some(part(Section::Clients)),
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

/// What a caller must be able to view to make the block lists read the file at `path`, which no source of
/// the revision before reads: the search and the read of a list show its lines. The file of a zone takes
/// the right on every zone, because the word for one zone would say that the zone is there.
///
/// A path in another case can be another file on the disk, so it is judged by the file that it can be. A
/// file that no part owns takes each of them, as a read of its change does, whether it is there or not:
/// the answer does not say so, and somebody can make it later. So does a path outside ASCII, which some
/// file systems take for another one. A list of its own under `blocklists/` takes nothing more.
fn touch_source(out: &mut Vec<Touched>, path: &Path) {
    let view = |section| Touched::Section(section, Level::View);
    let text = path.to_string_lossy();
    let path = PathBuf::from(text.to_ascii_lowercase());
    let part = match placement_of(&path) {
        Ok(Placement::Part(..)) | Err(_) => Some(Section::Zones),
        Ok(Placement::Elsewhere) => super::parts::section_of(&path),
    };
    match part.filter(|_| text.is_ascii()) {
        Some(Section::Blocking) => {}
        Some(section) => out.push(view(section)),
        None => out.extend(super::parts::WITH_FILES.map(view)),
    }
}

/// Whether `side` is the files of a change, and not of a revision that was made.
fn fresh_set(side: &Side<'_>) -> bool {
    matches!(side.source, Source::Set(_))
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
    differing_from(before, after, None)
}

/// [`differing`], with what is in force, for a `before` with a file that does not read.
fn differing_from(before: &Side<'_>, after: &Side<'_>, in_force: Option<&InForce>) -> Vec<Touched> {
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
    // A new source of the block lists. A stored answer whose older `blocking.toml` went holds no line of a
    // file, and its first try was asked for the sources, so nothing is asked again.
    let blocking = Path::new(settings::blocking::FILE);
    if before.digests.get(blocking) != after.digests.get(blocking) {
        let was = Lists::of(&[before]);
        let sources = Lists::of(&[after]);
        let new = sources.named.difference(&was.named);
        for path in new.filter(|_| fresh_set(after) || was.read()) {
            touch_source(&mut out, path);
        }
    }
    for (file, key, needs) in ADMIN_KEYS {
        let file = Path::new(file);
        if before.digests.get(file) == after.digests.get(file) {
            continue;
        }
        let same = match (before.setting(file, key), after.setting(file, key)) {
            (Ok(was), Ok(is)) => effective(key, was) == effective(key, is),
            // A file that does not parse makes no revision: the check of the set refuses it with the
            // same parser, and its words say why.
            (Ok(_), Err(Unread)) => true,
            // What is in force says what it was, so an operator keeps the way out of a damaged revision.
            // Where nothing does, each change can be one of this setting.
            (Err(Unread), Ok(is)) if fresh_set(after) => {
                in_force.is_some_and(|in_force| in_force.keeps(key, is))
            }
            // An answer of before was asked for it at its first try.
            (Err(Unread), Ok(is)) => is.is_none(),
            (Err(Unread), Err(Unread)) => true,
        };
        if !same {
            out.push(Touched::AdminOnly { needs });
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
    pub(super) fn recorded_side(&self, revision: Revision) -> Option<Side<'static>> {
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

    /// Whether the word of `by` allows a change of the records or of the state of zone `id`: a change of
    /// records, a freeze, a thaw, a checkpoint. The apex is the one that the published revision gives
    /// the id at this moment ([`ask_in`]). A manager that published nothing, as with the server stopped,
    /// reads the record of the running revision.
    pub(in crate::command) fn ask_zone(&self, by: &By, id: &ZoneId) -> Result<(), CommandError> {
        let published = self.live.as_ref().map(|live| live.snapshot());
        if let Some(published) = published
            .filter(|published| published.revision != settings::live::Live::NOTHING_PUBLISHED)
        {
            return ask_in(&published, by, id);
        }
        let (origin, authority, _) = by;
        fitting(origin, authority, false)?;
        if !matches!(authority, Authority::Account { .. }) {
            return Ok(());
        }
        let empty = FileSet::new();
        let running = self.running_side().unwrap_or_else(|| Side::of_set(&empty));
        let mut touched = Vec::new();
        let lists = Lists::of(&[&running]);
        touch_zone(&mut touched, &running, &lists, id, Level::Modify);
        // The zone first and the lists after it, as from the snapshot.
        touched
            .iter()
            .try_for_each(|one| ask(authority, std::slice::from_ref(one)))
    }

    /// [`ConfigManager::ask_zone`] under the lock of the applier, for a step that reads the files of the
    /// running revision. A publish that failed leaves the snapshot of the revision before it, which can
    /// give the id another name, or not name a list that lies in the zone now. So where the two are not
    /// one revision, it takes the right on every zone and on the lists.
    pub(in crate::command) fn ask_zone_held(
        &self,
        by: &By,
        id: &ZoneId,
    ) -> Result<(), CommandError> {
        self.ask_zone(by, id)?;
        let Some(live) = &self.live else {
            return Ok(());
        };
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let published = live.revision();
        match published == settings::live::Live::NOTHING_PUBLISHED || current == Some(published) {
            true => Ok(()),
            false => ask(
                &by.1,
                &[
                    Touched::Section(Section::Zones, Level::Modify),
                    Touched::Section(Section::Blocking, Level::Modify),
                ],
            ),
        }
    }

    /// Whether the word of `by` allows the change that `row`, the row of a key, keeps, before that row
    /// says anything. A caller has one set of keys for all zones, so the row can be of another zone than
    /// the request names, or of a zone that had another name then: the ledger names the zone, and the
    /// revision that the change read gives its apex ([`ConfigManager::apex_at`]). Where one of them does
    /// not say, it takes the right on the section.
    pub(in crate::command) fn ask_record_row(
        &self,
        by: &By,
        row: &state::RecordChange,
    ) -> Result<(), CommandError> {
        let section = Touched::Section(Section::Zones, Level::Modify);
        let authority = &by.1;
        if authority.allows(&section) {
            return Ok(());
        }
        let zones = self.control.zones_of(row.command()).unwrap_or_default();
        let apex = |zone: &String| self.apex_at(row.revision(), &ZoneId::new(zone).ok()?);
        let mut touched: Vec<Touched> = zones
            .iter()
            .map(|zone| match apex(zone) {
                Some(apex) => Touched::Zone(apex, Level::Modify),
                None => section.clone(),
            })
            .collect();
        if touched.is_empty() {
            touched.push(section);
        }
        ask(authority, &touched)
    }

    /// The apex that `revision` gave zone `id`. The files of a revision go after ten later ones, and its
    /// record stays, while the answer of a key is promised for a day. So where the file does not read, the
    /// `zone.toml` that runs gives the apex, where the two records hold the same bytes of it.
    fn apex_at(&self, revision: Revision, id: &ZoneId) -> Option<Name<'static>> {
        let then = self.recorded_side(revision)?;
        if let Ok(apex) = then.apex(id)? {
            return Some(apex);
        }
        let now = self.running_side()?;
        let meta = meta_of(id);
        let same = then.digests.get(&meta)? == now.digests.get(&meta)?;
        same.then(|| now.apex(id)?.ok()).flatten()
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
        self.touch_wider(&mut out, Some(&before), &after, None);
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
        let in_force = current.and_then(|revision| self.in_force(revision));
        let mut out = differing_from(&before, &after, in_force.as_ref());
        self.touch_wider(&mut out, Some(&before), &after, current);
        if rollback {
            self.touched_journals(&mut out, &before, &after);
        }
        out
    }

    /// What this process published, where that is the revision `current`.
    fn in_force(&self, current: Revision) -> Option<InForce> {
        let live = self.live.as_ref()?.snapshot();
        let url = live.node.console_url();
        (live.revision == current).then(|| InForce {
            audit: i64::from(live.server.audit().keep_days()).into(),
            console_url: url.map(|url| url.as_str().into()),
            sign_in: live.sign_in.digest().copied(),
            other_sign_in: live.sign_in.has_other_spelling(),
        })
    }

    /// What a change to `after` touches where no record says what runs. Each file can differ, so it
    /// takes the highest level of each section.
    ///
    /// What the process published says the rest, so where that stays, an operator keeps the way out of a
    /// ledger that is damaged. Nothing else can say it of `sign-in.toml` and of `console_url`: the
    /// directory of the revision has no record that vouches for it, so a file that is gone there is not
    /// known to be absent. Where nothing was published, each of them takes a proved admin. For the days of the
    /// audit alone, the directory still stands in.
    fn touched_from_unknown(&self, current: Option<Revision>, after: &Side<'_>) -> Vec<Touched> {
        let mut out: Vec<Touched> = everything().collect();
        let in_force = current.and_then(|revision| self.in_force(revision));
        if !in_force
            .as_ref()
            .is_some_and(|in_force| in_force.keeps_sign_in(after))
        {
            out.push(Touched::AdminOnly { needs: Word::Proof });
        }
        for (file, key, needs) in ADMIN_KEYS {
            // The check of the set refuses a file that does not parse.
            let Ok(is) = after.setting(Path::new(file), key) else {
                continue;
            };
            let same = match &in_force {
                Some(in_force) => in_force.keeps(key, is),
                None if key == AUDIT => {
                    let ran = current.and_then(|revision| {
                        let file = self.generations.directory(revision).join(file);
                        effective(key, setting_in(&std::fs::read(file).ok()?, key).ok()?)
                    });
                    ran.is_some() && ran == effective(key, is)
                }
                None => false,
            };
            if !same {
                out.push(Touched::AdminOnly { needs });
            }
        }
        self.touch_wider(&mut out, None, after, current);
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
        by: &By,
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
