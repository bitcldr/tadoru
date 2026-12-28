//! The change of the kind of a zone: a primary to a stub, a stub to a primary, a stub from one
//! source of its servers to the other, and each of them to a secondary and back. A secondary made a
//! primary takes the records of the copy that the applier holds, read under its lock. A zone is
//! its apex, so a convert keeps the apex and the
//! row of its serial witness, and is the deletion of the old zone and the making of the new one in
//! one revision. Where the id of the zone holds a trace of a journal, the zone moves to a new id
//! in the same revision, and the trace stays under the old id.
//!
//! The payload holds the request. The applier turns it into the files of the revision under its
//! lock (`ConfigManager::convert_step`), from the `zone.toml` of the running revision, so the
//! keys that go over come from the file that runs and from nothing that the request says.

use std::ops::Range;
use std::path::{Path, PathBuf};

use super::hand_edit::{Running, doubted, frozen, kind_of_meta, refusal, unreplayed};
use super::stub_trace::Trace;
use super::zone_files::freeze::Held;
use super::{CommandError, ConfigManager, Payload};
use crate::command::journal::book::ZoneBook;
use settings::edit::{set_in_text, unset_in_text};
use settings::error::{ConfigError, Rule};
use tadoru_core::Revision;

/// A change of the kind of zone `zone`, or of the source of a stub, as `POST
/// /api/zones/{id}/convert` asks for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvertZone {
    /// The id that the zone leaves.
    pub zone: zone::ZoneId,
    /// The new id of the zone, or `None` where it keeps its id. An id equal to `zone` names no
    /// move.
    pub to: Option<zone::ZoneId>,
    /// The kind, and for a stub the source, of the zone after the change.
    pub target: Target,
    /// The text of the new `records.zone`: the defaults of `[zones]` for a primary, and the
    /// servers for a static stub. `None` for a learned stub, which holds no `records.zone`.
    pub records: Option<String>,
    /// Each file of the old directory that the running revision records, as `DELETE
    /// /api/zones/{id}` takes them. The applier refuses a list that is not those files.
    pub files: Vec<PathBuf>,
}

/// The kind of a zone after a convert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A primary, with the serial scheme of the request where it names one.
    Primary { serial: Option<zone::SerialScheme> },
    /// A stub whose servers are in `records.zone`.
    StaticStub,
    /// A stub that learns its servers from these primaries, each as `zone.toml` writes it.
    LearnedStub { primaries: Vec<String> },
    /// A secondary that takes its records from these primaries, each as `zone.toml` writes it.
    Secondary { primaries: Vec<String> },
}

/// The keys of the old `zone.toml`, other than `name` and `kind`, in the order of the file: those
/// that went over to the new file and those that were dropped. A table counts as one key.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConvertLists {
    pub carried: Vec<String>,
    pub dropped: Vec<String>,
}

/// What a zone is before a convert, from its `zone.toml` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Primary,
    StaticStub,
    LearnedStub,
    Secondary,
}

/// Why the zone of a `zone.toml` takes no convert, or not this one: the words of a `409
/// zone-kind`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoPair(pub String);

/// The keys of a member of a catalog zone that this server produces.
const CATALOG_KEYS: [&str; 4] = [
    "catalog",
    "catalog_groups",
    "catalog_leaving",
    "catalog_epoch",
];

/// What zone `id`, whose old `zone.toml` reads as `meta`, is before a convert, or why it takes no
/// convert: a kind with no pair (a catalog zone, a local root, or any word this does not name), a
/// member of a secondary catalog, whose sync writes its `zone.toml`, or a secondary that a catalog
/// zone of this server lists, converted into a stub (`to_stub`), which holds no key of a member and
/// so leaves its catalog. Between a primary and a secondary the keys of a member go over, so the
/// zone keeps its catalog and its label. The applier and the API both judge by it, so a kind that
/// takes no convert is the same refusal on both sides. A `kind` that is not a text is refused too:
/// the callers read that first, in the words of a file that does not read.
pub fn convert_source(
    id: &zone::ZoneId,
    meta: &toml::Table,
    to_stub: bool,
) -> Result<Source, NoPair> {
    let kind = match meta.get("kind") {
        None => settings::zones::KIND,
        Some(toml::Value::String(kind)) => kind.as_str(),
        Some(_) => return Err(NoPair(format!("zone {id} names its kind with no text"))),
    };
    let source = match kind {
        settings::zones::KIND => Source::Primary,
        settings::zones::STUB if meta.contains_key("primaries") => Source::LearnedStub,
        settings::zones::STUB => Source::StaticStub,
        settings::zones::SECONDARY => Source::Secondary,
        other => {
            let which = match other {
                settings::zones::CATALOG => String::from("a catalog zone"),
                settings::zones::LOCAL_ROOT => String::from("the local root"),
                other => format!("a zone of the kind {other:?}"),
            };
            return Err(NoPair(format!(
                "zone {id} is {which}, and a convert takes a primary, a stub or a secondary. \
                 Delete the zone and make it again as the kind you want"
            )));
        }
    };
    if source == Source::Secondary
        && let Some(member_of) = meta.get("member_of")
    {
        let of = member_of
            .as_str()
            .map_or_else(|| member_of.to_string(), str::to_owned);
        return Err(NoPair(format!(
            "zone {id} is a member of the secondary catalog {of}, whose sync writes its \
             zone.toml, so no convert changes it"
        )));
    }
    if to_stub
        && source == Source::Secondary
        && let Some(key) = CATALOG_KEYS.into_iter().find(|key| meta.contains_key(*key))
    {
        return Err(NoPair(format!(
            "zone {id} holds {key}, a key of a member of a catalog zone, and a stub holds no such \
             key, so a convert into a stub takes it out of that catalog. Take the zone out of its \
             catalog with PATCH /api/zones/{id} first, then convert it"
        )));
    }
    Ok(source)
}

impl ConvertZone {
    /// The id of the zone after the change.
    pub fn arrives_at(&self) -> &zone::ZoneId {
        self.to.as_ref().unwrap_or(&self.zone)
    }

    /// The new id, where the convert moves the zone.
    fn moved_to(&self) -> Option<&zone::ZoneId> {
        self.to.as_ref().filter(|to| **to != self.zone)
    }

    /// The files that the new zone writes: its `zone.toml`, and its `records.zone` where it holds
    /// one. A primary always holds one: a primary made of a secondary takes the text that the
    /// applier makes from the copy, which no payload carries.
    pub(super) fn written(&self) -> Vec<PathBuf> {
        let directory = Path::new(crate::ZONES_DIR).join(self.arrives_at().as_str());
        let mut written = vec![directory.join(settings::zones::META)];
        if self.records.is_some() || matches!(self.target, Target::Primary { .. }) {
            written.push(directory.join(settings::zones::RECORDS));
        }
        written
    }

    /// The files of the old directory that the revision deletes: each one where the zone moves,
    /// and each one that the new zone does not write where it keeps its id.
    pub(super) fn deleted(&self) -> Vec<PathBuf> {
        let written = self.written();
        self.files
            .iter()
            .filter(|path| self.moved_to().is_some() || !written.contains(path))
            .cloned()
            .collect()
    }

    /// The identity of the request, into a hash: the id, each part of the target, the records,
    /// each file and the new id, each field with its length, an empty list included.
    pub(super) fn hash(&self, hasher: &mut sha2::Sha256) {
        use sha2::Digest as _;
        let field = |bytes: &[u8], hasher: &mut sha2::Sha256| super::ids::field(bytes, hasher);
        hasher.update(b"convert-zone");
        field(self.zone.as_str().as_bytes(), hasher);
        match &self.target {
            Target::Primary { serial } => {
                hasher.update(b"primary");
                field(serial.map_or("", serial_word).as_bytes(), hasher);
            }
            Target::StaticStub => hasher.update(b"static-stub"),
            Target::LearnedStub { primaries } | Target::Secondary { primaries } => {
                hasher.update(match &self.target {
                    Target::Secondary { .. } => b"secondary".as_slice(),
                    _ => b"learned-stub".as_slice(),
                });
                hasher.update((primaries.len() as u64).to_le_bytes());
                for primary in primaries {
                    field(primary.as_bytes(), hasher);
                }
            }
        }
        field(self.records.as_deref().unwrap_or("").as_bytes(), hasher);
        hasher.update([u8::from(self.records.is_some())]);
        hasher.update((self.files.len() as u64).to_le_bytes());
        for path in &self.files {
            field(path.as_os_str().as_encoded_bytes(), hasher);
        }
        field(
            self.to.as_ref().map_or("", |to| to.as_str()).as_bytes(),
            hasher,
        );
        hasher.update([u8::from(self.to.is_some())]);
    }

    /// The words of the row of the command.
    pub(super) fn summary(&self) -> String {
        let kind = match &self.target {
            Target::Primary { .. } => "a primary",
            Target::StaticStub => "a static stub",
            Target::LearnedStub { .. } => "a learned stub",
            Target::Secondary { .. } => "a secondary zone",
        };
        match self.moved_to() {
            Some(to) => format!("convert zone {} into {kind} at the id {to}", self.zone),
            None => format!("convert zone {} into {kind}", self.zone),
        }
    }
}

/// The word of `serial` in `zone.toml`.
fn serial_word(serial: zone::SerialScheme) -> &'static str {
    match serial {
        zone::SerialScheme::Increment => "increment",
        zone::SerialScheme::UnixTime => "unixtime",
        zone::SerialScheme::Date => "date",
    }
}

impl ConfigManager {
    /// The step of a convert under the lock of the applier, against the running revision
    /// `current`: the change of each file of the revision, as one batch, and the keys of the old
    /// `zone.toml` that went over and that were dropped. It writes nothing. It refuses in this
    /// order: a zone that does not run, a record or a `zone.toml` that does not read, a kind that
    /// takes no convert ([`convert_source`]), the same kind with the same source, a secondary with
    /// no copy in `book` made a primary, the freeze state of a primary that the zone leaves, a new
    /// id that a zone holds, and the trace of a journal under either id. The checks of every
    /// revision follow on the files.
    pub(super) fn convert_step(
        &self,
        convert: &ConvertZone,
        current: Option<Revision>,
        book: &ZoneBook,
    ) -> Result<(Payload, ConvertLists), CommandError> {
        let id = &convert.zone;
        let directory = Path::new(crate::ZONES_DIR).join(id.as_str());
        let meta = directory.join(settings::zones::META);
        let not_there = || {
            CommandError::Missing(ConfigError::invalid(
                &self.roots.config.path.join(&directory),
                "id",
                format!("no zone {id} runs, so there is no zone to convert"),
            ))
        };
        // 1. The old zone, by the record of the running revision alone.
        let revision = current.ok_or_else(not_there)?;
        let parent = match self.recorded_generation(revision) {
            Ok(Some(parent)) => parent,
            Ok(None) => return Err(refusal(self, id, &unread_record("has none"))),
            Err(error) => {
                let why = format!("does not read ({error})");
                return Err(refusal(self, id, &unread_record(&why)));
            }
        };
        if !parent.manifest.iter().any(|entry| entry.path == meta) {
            return Err(not_there());
        }
        let unread_meta = |why: &str| {
            refusal(
                self,
                id,
                &format!(
                    "the zone.toml of zone {id} in the running revision does not read ({why}), so \
                     nothing says which keys go over. Roll back to a revision that verifies, or \
                     restore from a backup"
                ),
            )
        };
        let bytes = match self.file_of(revision, &meta) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Err(unread_meta("the record names it and it is not there")),
            Err(error) => return Err(unread_meta(&error.to_string())),
        };
        let text = std::str::from_utf8(&bytes).map_err(|error| unread_meta(&error.to_string()))?;
        let table: toml::Table = text
            .parse()
            .map_err(|error: toml::de::Error| unread_meta(error.message()))?;
        if let Running::Unread(why) = kind_of_meta(&bytes) {
            return Err(unread_meta(&why));
        }
        // The kind, before the refusals of a secondary, so a kind with no pair is never answered
        // as one of them.
        let to_stub = matches!(
            convert.target,
            Target::StaticStub | Target::LearnedStub { .. }
        );
        let from = convert_source(id, &table, to_stub).map_err(|NoPair(words)| {
            CommandError::Invalid(
                ConfigError::invalid(&self.roots.config.path.join(&meta), "kind", words)
                    .with_rule(Rule::ZoneKind),
            )
        })?;
        let mut recorded: Vec<&Path> = parent
            .manifest
            .iter()
            .map(|entry| entry.path.as_path())
            .filter(|path| path.starts_with(&directory))
            .collect();
        let mut asked: Vec<&Path> = convert.files.iter().map(PathBuf::as_path).collect();
        recorded.sort_unstable();
        asked.sort_unstable();
        if recorded != asked {
            return Err(refusal(
                self,
                id,
                &format!(
                    "the files of zone {id} in the request are not the files that the running \
                     revision records for it. Read the zone again, then convert it"
                ),
            ));
        }
        // 2. The kind and the source.
        if let Some(words) = same_kind(id, &convert.target, from) {
            return Err(CommandError::Invalid(
                ConfigError::invalid(&self.roots.config.path.join(&meta), "kind", words)
                    .with_rule(Rule::SameKind),
            ));
        }
        // 2b. The records of a secondary made a primary: the copy that the book holds, read under
        // the lock, with no ZONEMD at its apex, which the records of a primary no longer match.
        let promoted =
            matches!(convert.target, Target::Primary { .. }) && from == Source::Secondary;
        let mismatch = match (&convert.target, from) {
            (Target::Primary { .. }, Source::Secondary) | (Target::Secondary { .. }, _) => {
                convert.records.is_some()
            }
            (Target::Primary { .. } | Target::StaticStub, _) => convert.records.is_none(),
            (Target::LearnedStub { .. }, _) => false,
        };
        if mismatch {
            return Err(refusal(
                self,
                id,
                &format!(
                    "the request does not match zone {id}: the records of the new zone come from \
                     the request for a primary made of a stub and for a static stub alone. Read \
                     the zone again, then convert it"
                ),
            ));
        }
        let records = match promoted {
            true => Some(self.promoted_records(id, convert.arrives_at(), &table, &meta, book)?),
            false => convert.records.clone(),
        };
        let moved_to = convert.moved_to();
        // 3. The freeze state of a primary that the zone leaves, before the trace, as for every
        // writer. A stub meets none: a freeze state under its id is a trace of step 5, and no
        // refusal of a stub names a thaw.
        if from == Source::Primary {
            let what = "takes no change of its kind";
            match self.files_held(id) {
                Held::Frozen(_) => {
                    return Err(frozen(
                        self,
                        id,
                        &format!(
                            "zone {id} is frozen: thaw it first with tadoru zone thaw {id}, then \
                             convert it"
                        ),
                    ));
                }
                Held::Doubted(way_out) => {
                    return Err(refusal(self, id, &doubted(id, what, &way_out)));
                }
                Held::Stopped(_) => {
                    return Err(refusal(self, id, &self.says_stopped_in_freeze(id, what)));
                }
                Held::Unread(why) if self.holds_witness() => {
                    return Err(refusal(self, id, &unreplayed(id, what, &why)));
                }
                Held::Unread(why) if moved_to.is_none() => {
                    return Err(refusal(
                        self,
                        id,
                        &format!(
                            "zone {id} {what}: its journal does not say whether the zone is frozen \
                             ({why}). Bring its journal back first, for example with tadoru zone \
                             journal cut or tadoru zone journal remake"
                        ),
                    ));
                }
                Held::Unread(_) | Held::Free => {}
            }
        }
        // 4. A new id that a zone of the running revision holds.
        if let Some(to) = moved_to {
            let there = Path::new(crate::ZONES_DIR).join(to.as_str());
            if parent
                .manifest
                .iter()
                .any(|entry| entry.path.starts_with(&there))
            {
                return Err(CommandError::Exists(ConfigError::invalid(
                    &self.roots.config.path.join(&there),
                    "id",
                    format!("zone {to} exists already. Choose another id for the zone"),
                )));
            }
        }
        // 5. The trace of a journal, under the id that the zone leaves and under the new one.
        self.convert_trace(id, moved_to)?;
        // 6. The new `zone.toml`, from the text that runs.
        let file = self.roots.config.path.join(&meta);
        let (new_meta, lists) = converted_text(&file, text, &table, from, &convert.target)?;
        // 7. The files of the revision.
        let arrives = Path::new(crate::ZONES_DIR).join(convert.arrives_at().as_str());
        let write = |path: PathBuf, content: String| match parent
            .manifest
            .iter()
            .any(|entry| entry.path == path)
        {
            true => Payload::ReplaceFile { path, content },
            false => Payload::CreateFile { path, content },
        };
        let mut members: Vec<Payload> = convert
            .deleted()
            .into_iter()
            .map(|path| Payload::DeleteFile { path })
            .collect();
        members.push(write(arrives.join(settings::zones::META), new_meta));
        if let Some(records) = records {
            members.push(write(arrives.join(settings::zones::RECORDS), records));
        }
        Ok((Payload::Batch(members), lists))
    }

    /// Before the stage of a convert into a secondary, under the lock of the applier: delete the
    /// copy that an earlier secondary at the id where it arrives left, such as a secondary made a
    /// primary and back before the deletion that the refresh task asks for. The row of the serial
    /// witness stays with the apex, so a start would judge that copy `Same` and serve it for the new
    /// secondary, under other primaries too. A crash after the delete and before the flip leaves the
    /// revision before, which uses no copy at the id, or a start that finishes the convert, which
    /// finds no copy. A delete that fails refuses the convert, which names the directory of the
    /// zone. Any other payload passes.
    pub(super) fn left_copy_removed(&self, payload: &Payload) -> Result<(), CommandError> {
        let Payload::ConvertZone(convert) = payload else {
            return Ok(());
        };
        if !matches!(convert.target, Target::Secondary { .. }) {
            return Ok(());
        }
        let id = convert.arrives_at();
        match self.remove_left_copy(id) {
            Ok(_) => Ok(()),
            Err(error) => Err(CommandError::ZoneState(ConfigError::invalid(
                &self
                    .roots
                    .config
                    .path
                    .join(crate::ZONES_DIR)
                    .join(id.as_str()),
                "zone",
                format!(
                    "the copy that an earlier secondary zone {id} left on the state root could not \
                     be deleted ({error}), and the new secondary would serve it after a restart. \
                     Make the directory of the zone on the state root writable, then convert again"
                ),
            ))),
        }
    }

    /// The text of the `records.zone` of the secondary `id` made a primary at the id `at`, from
    /// the copy that `book` holds at `id`: the records of the zone that the copy serves, one
    /// lifetime for each set, the SOA of the copy as it is, and no ZONEMD at the apex. No copy, or a
    /// copy of another apex than the `name` of `table`, the old `zone.toml` at `meta`, is
    /// `zone-unloaded`, and a copy that its primary signs is `zone-signed`, each with no setting.
    /// Records that do not read name the new `records.zone`, under `at`.
    fn promoted_records(
        &self,
        id: &zone::ZoneId,
        at: &zone::ZoneId,
        table: &toml::Table,
        meta: &Path,
        book: &ZoneBook,
    ) -> Result<String, CommandError> {
        let file = self.roots.config.path.join(meta);
        let apex = table
            .get("name")
            .and_then(toml::Value::as_str)
            .and_then(|name| dns_proto::Name::from_text(name));
        let held = book
            .held_copy(id)
            .filter(|held| apex.as_ref() == Some(held.copy().zone().apex()));
        let Some(held) = held else {
            let mut error = ConfigError::invalid(
                &file,
                "kind",
                format!(
                    "zone {id} is a secondary zone that holds no copy yet, so there are no records \
                     to make a primary of. Wait for its first transfer, or delete it and make a \
                     primary"
                ),
            )
            .with_rule(Rule::ZoneUnloaded);
            error.setting = None;
            return Err(CommandError::Invalid(error));
        };
        // An export has the records of the zone alone, and a parent with a DS set then has no zone that
        // a validator takes.
        if held.copy().zone().is_signed_copy() {
            let mut error = ConfigError::invalid(
                &file,
                "kind",
                format!(
                    "zone {id} holds a signed copy, and a primary made of it has no signature. \
                     A resolver that validates and still has the DS record of the zone refuses each \
                     answer of that primary. So delete the DS record of the zone at the parent zone. \
                     From the moment when each server of the parent zone no longer has it, wait 7 \
                     days, or the TTL of that record and 3 days where that is longer. Do this also \
                     where the parent zone shows no DS record now and an old one went less than that \
                     time ago. Then turn signing off at the primary with a newer serial, wait for \
                     that copy here, and convert again"
                ),
            )
            .with_rule(Rule::ZoneSigned);
            error.setting = None;
            return Err(CommandError::Invalid(error));
        }
        let records = Path::new(crate::ZONES_DIR)
            .join(at.as_str())
            .join(settings::zones::RECORDS);
        let zone = held.copy().zone().without_apex_zonemd().map_err(|error| {
            CommandError::Invalid(ConfigError::invalid(
                &self.roots.config.path.join(&records),
                "zones",
                error.to_string(),
            ))
        })?;
        Ok(zone.export())
    }

    /// Step 5 of [`ConfigManager::convert_step`]: refuse where the look of the trace of a journal
    /// finds one under `id` and the zone keeps its id, finds one under the new id `moved_to`, or
    /// fails under either. A trace under `id` with a new id stays there, and the convert passes.
    fn convert_trace(
        &self,
        id: &zone::ZoneId,
        moved_to: Option<&zone::ZoneId>,
    ) -> Result<(), CommandError> {
        let refuse = |at: &zone::ZoneId, problem: String| {
            CommandError::Invalid(
                ConfigError::invalid(
                    &self
                        .roots
                        .config
                        .path
                        .join(crate::ZONES_DIR)
                        .join(at.as_str()),
                    "id",
                    problem,
                )
                .with_rule(Rule::ZoneJournal),
            )
        };
        let failed = |at: &zone::ZoneId, why: &str| {
            refuse(
                at,
                format!(
                    "the look for a journal under the id {at} failed ({why}), so nothing says \
                     whether a journal is there. Try again once the ledger and the state root \
                     read"
                ),
            )
        };
        // History that no zone is tied to counts under every id, so it names no other id either.
        let untied = |at: &zone::ZoneId, what: &str| {
            refuse(
                at,
                format!(
                    "the id {at} keeps {what}. Such history counts under every id alike. Put the \
                     journal file of that journal back in the state root, whose header ties it to \
                     its zone, then convert again"
                ),
            )
        };
        match (self.journal_trace(id), moved_to) {
            (Some(Trace::Failed(why)), _) => return Err(failed(id, &why)),
            (Some(Trace::Untied(what)), _) => return Err(untied(id, &what)),
            (Some(Trace::Found(what)), None) => {
                return Err(refuse(
                    id,
                    format!(
                        "zone {id} keeps {what} under its id, which the new zone would take. Name \
                         a new id for the zone: the journal stays under {id}"
                    ),
                ));
            }
            (Some(Trace::Found(_)) | None, _) => {}
        }
        let Some(to) = moved_to else {
            return Ok(());
        };
        match self.journal_trace(to) {
            Some(Trace::Failed(why)) => Err(failed(to, &why)),
            Some(Trace::Untied(what)) => Err(untied(to, &what)),
            Some(Trace::Found(what)) => Err(refuse(
                to,
                format!(
                    "the id {to} keeps {what}, which a zone made there would take. Choose another \
                     id"
                ),
            )),
            None => Ok(()),
        }
    }
}

/// The words of a convert where the record of the running revision does not read, for `why`.
fn unread_record(why: &str) -> String {
    format!(
        "the record of the running revision {why}, so nothing says what the zone is. Roll back to \
         a revision that verifies, or restore from a backup"
    )
}

/// The refusal of a convert of zone `id` where the record of the running revision does not read,
/// for the gates of a hand edit, which judge the zone that a convert leaves by that record alone.
pub(super) fn unread_record_refusal(manager: &ConfigManager, id: &zone::ZoneId) -> CommandError {
    refusal(manager, id, &unread_record("cannot be read"))
}

/// The new `zone.toml` of a zone that is `from` and becomes `target`, from `text`, the old
/// `zone.toml` that reads as `table`, at the path `file`: `kind` and the keys of the request
/// written, each dropped key taken out, and the rest of the text, its comments included, as it
/// was. With it, the keys that went over and the keys that were dropped, in the order of the file.
fn converted_text(
    file: &Path,
    text: &str,
    table: &toml::Table,
    from: Source,
    target: &Target,
) -> Result<(String, ConvertLists), CommandError> {
    let goes_over = |key: &str| goes_over(from, target, key);
    let document = settings::toml_text::spanned(text)
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    let mut keys: Vec<(usize, &str, bool)> = Vec::new();
    for (key, item) in document.as_table().iter() {
        let (found, _) = document
            .as_table()
            .get_key_value(key)
            .ok_or_else(|| unplaced(file, key))?;
        let mut spans = Vec::new();
        pieces(file, found, item, &mut spans)?;
        let first = spans.iter().map(|span| span.start).min().unwrap_or(0);
        let whole = !matches!(item, toml_edit::Item::Value(value) if !value.is_inline_table());
        keys.push((first, key, whole));
    }
    keys.sort_unstable();
    let mut lists = ConvertLists::default();
    let mut changed = text.to_string();
    for (_, key, whole) in keys {
        if key == "name" || key == "kind" {
            continue;
        }
        if goes_over(key) {
            lists.carried.push(key.to_string());
            continue;
        }
        lists.dropped.push(key.to_string());
        changed = match whole {
            true => remove_item(file, &changed, key)?,
            false => unset_in_text(file, &changed, key, None)?,
        };
    }
    let mut expected = table.clone();
    expected.retain(|key, _| key == "name" || key == "kind" || goes_over(key));
    let mut set = |key: &str, value: toml::Value| -> Result<(), CommandError> {
        let written: toml_edit::Value = match &value {
            toml::Value::String(word) => word.as_str().into(),
            toml::Value::Array(items) => {
                toml_edit::Value::Array(items.iter().filter_map(toml::Value::as_str).collect())
            }
            _ => return Err(unplaced(file, key)),
        };
        changed = set_in_text(file, &changed, key, &written.to_string())?;
        expected.insert(key.to_string(), value);
        Ok(())
    };
    let kind = kind_word(target);
    let was = match from {
        Source::Primary => settings::zones::KIND,
        Source::StaticStub | Source::LearnedStub => settings::zones::STUB,
        Source::Secondary => settings::zones::SECONDARY,
    };
    if was != kind {
        set("kind", toml::Value::String(kind.to_string()))?;
    }
    match target {
        Target::LearnedStub { primaries } | Target::Secondary { primaries } => set(
            "primaries",
            toml::Value::Array(primaries.iter().cloned().map(toml::Value::String).collect()),
        )?,
        Target::Primary {
            serial: Some(serial),
        } => set(
            "serial",
            toml::Value::String(serial_word(*serial).to_string()),
        )?,
        Target::Primary { serial: None } | Target::StaticStub => {}
    }
    // The new text reads back to the keys that go over and the keys of the request, and to no
    // other.
    let read: Result<toml::Table, _> = changed.parse();
    if read.ok().as_ref() != Some(&expected) {
        return Err(CommandError::Invalid(ConfigError::invalid(
            file,
            "kind",
            "could not be written with the keys of the new kind alone, and the file is left as it is",
        )));
    }
    Ok((changed, lists))
}

/// The word of `kind` in the `zone.toml` of a zone of the kind `target`.
fn kind_word(target: &Target) -> &'static str {
    match target {
        Target::Primary { .. } => settings::zones::KIND,
        Target::StaticStub | Target::LearnedStub { .. } => settings::zones::STUB,
        Target::Secondary { .. } => settings::zones::SECONDARY,
    }
}

/// Whether the key `key` of the old `zone.toml` of a zone that is `from` goes over to the new one
/// of the kind `target`. `enabled` always does. `dnssec` and `rebind_protection` between two stubs.
/// The keys of the queries, the NOTIFY and the transfers of a zone between a primary and a
/// secondary, which both serve them, and the keys of a member of a catalog zone of this server,
/// which both take, so the zone keeps its catalog and its label. `primaries` between a learned
/// stub and a secondary, with the value of the request. Every other key is dropped: a primary made
/// a stub leaves its catalog, and [`convert_source`] refuses a secondary made a stub that holds
/// one of the keys of a member.
fn goes_over(from: Source, target: &Target, key: &str) -> bool {
    let stub = |source: Source| matches!(source, Source::StaticStub | Source::LearnedStub);
    let to_stub = matches!(target, Target::StaticStub | Target::LearnedStub { .. });
    let to_secondary = matches!(target, Target::Secondary { .. });
    let to_primary = matches!(target, Target::Primary { .. });
    match key {
        "enabled" => true,
        "dnssec" | "rebind_protection" => stub(from) && to_stub,
        "query_from" | "notify" | "notify_key" | "transfer" | "catalog" | "catalog_groups"
        | "catalog_leaving" | "catalog_epoch" => {
            (from == Source::Primary && to_secondary) || (from == Source::Secondary && to_primary)
        }
        "primaries" => {
            (from == Source::LearnedStub && to_secondary)
                || (from == Source::Secondary && matches!(target, Target::LearnedStub { .. }))
        }
        _ => false,
    }
}

/// The words of a `same-kind` of zone `id`, which is `from`, converted to `target`, or `None`
/// where the kind or the source changes.
fn same_kind(id: &zone::ZoneId, target: &Target, from: Source) -> Option<String> {
    let kind = match (target, from) {
        (Target::Primary { .. }, Source::Primary) => "a primary",
        (Target::StaticStub, Source::StaticStub) => "a static stub",
        (Target::LearnedStub { .. }, Source::LearnedStub) => "a learned stub",
        (Target::Secondary { .. }, Source::Secondary) => {
            return Some(format!(
                "zone {id} is a secondary zone already. Change its primaries with PATCH \
                 /api/zones/{id}, and a move to a new id alone is no convert"
            ));
        }
        _ => return None,
    };
    Some(format!(
        "zone {id} is {kind} already. A convert changes the kind of a zone or the source of a \
         stub, and a move to a new id alone is no convert"
    ))
}

/// The refusal of a key of `file` that the parser gave no place.
fn unplaced(file: &Path, key: &str) -> CommandError {
    CommandError::Invalid(ConfigError::invalid(
        file,
        key,
        "has no place in the file that the parser gave",
    ))
}

/// The byte range of each part of the item `item` under the key `key`: each key and its value, a
/// value of many lines whole, and each header of a table or of an entry of an array of tables, its
/// sub-tables included. A key of a dotted name is its last part, so each line of a dotted name
/// that is split by other keys is found: the parser gives the earlier parts one place, their
/// first.
fn pieces(
    file: &Path,
    key: &toml_edit::Key,
    item: &toml_edit::Item,
    out: &mut Vec<Range<usize>>,
) -> Result<(), CommandError> {
    let place = |span: Option<Range<usize>>| span.ok_or_else(|| unplaced(file, key.get()));
    let table = |table: &toml_edit::Table, out: &mut Vec<Range<usize>>| {
        if !table.is_implicit() && !table.is_dotted() {
            out.push(place(table.span())?);
        }
        for (name, _) in table.iter() {
            if let Some((child, item)) = table.get_key_value(name) {
                pieces(file, child, item, out)?;
            }
        }
        Ok::<(), CommandError>(())
    };
    match item {
        toml_edit::Item::None => {}
        toml_edit::Item::Value(value) => {
            out.push(place(key.span())?.start..place(value.span())?.end);
        }
        toml_edit::Item::Table(inner) => table(inner, out)?,
        toml_edit::Item::ArrayOfTables(array) => {
            for inner in array.iter() {
                table(inner, out)?;
            }
        }
    }
    Ok(())
}

/// What one line of a text is to the removal of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Line {
    /// A line of the item that goes.
    Item,
    /// A line of a key or a table that stays.
    Kept,
    /// A line that holds only blanks.
    Blank,
    /// A comment line outside every key and table.
    Comment,
}

/// `text` with the item at the top key `key` taken out whole, in each form that TOML writes it: a
/// table and its sub-tables, each entry of an array of tables, each dotted key, and an inline
/// table. Each line of the item goes, by the place that the parser gave it. A comment line goes
/// only where the nearest line above it and the nearest line below it that are neither blank nor
/// a comment both belong to the item. Every other line stays byte for byte, and what is left reads
/// back to the same keys, other than `key`. A text that does not hold `key` comes back as it is.
pub(super) fn remove_item(file: &Path, text: &str, key: &str) -> Result<String, CommandError> {
    let document = settings::toml_text::spanned(text)
        .map_err(|error| ConfigError::invalid(file, "content", error.to_string()))?;
    let root = document.as_table();
    if !root.contains_key(key) {
        return Ok(text.to_string());
    }
    let refused = |why: &str| CommandError::Invalid(ConfigError::invalid(file, key, why));
    let mut starts = vec![0];
    starts.extend(text.match_indices('\n').map(|(at, _)| at + 1));
    if starts.last() == Some(&text.len()) {
        starts.pop();
    }
    let line_of = |at: usize| starts.partition_point(|start| *start <= at) - 1;
    let mut lines: Vec<Line> = starts
        .iter()
        .enumerate()
        .map(|(at, start)| {
            let end = starts.get(at + 1).copied().unwrap_or(text.len());
            let line = text[*start..end].trim_start_matches('\u{feff}').trim();
            match line.is_empty() {
                true => Line::Blank,
                false if line.starts_with('#') => Line::Comment,
                // Each line of a key or a table is marked below, so this is overwritten.
                false => Line::Kept,
            }
        })
        .collect();
    for (name, item) in root.iter() {
        let (found, _) = root
            .get_key_value(name)
            .ok_or_else(|| unplaced(file, name))?;
        let mut spans = Vec::new();
        pieces(file, found, item, &mut spans)?;
        let mark = match name == key {
            true => Line::Item,
            false => Line::Kept,
        };
        for span in spans {
            let (first, last) = (line_of(span.start), line_of(span.end.saturating_sub(1)));
            // Nothing but blanks, or the earlier parts of a dotted name, before an item on its
            // first line, and nothing but blanks and a comment after it on its last line.
            let before = text[starts[first]..span.start]
                .trim_start_matches('\u{feff}')
                .trim();
            let end = starts.get(last + 1).copied().unwrap_or(text.len());
            let after = text[span.end..end].trim();
            if mark == Line::Item
                && (!(before.is_empty() || before.ends_with('.'))
                    || !(after.is_empty() || after.starts_with('#')))
            {
                return Err(refused(
                    "shares its line with something else, so it cannot be taken out alone",
                ));
            }
            for line in &mut lines[first..=last] {
                *line = mark;
            }
        }
    }
    let content = |line: &Line| matches!(line, Line::Item | Line::Kept);
    let mut cut: Vec<bool> = lines.iter().map(|line| *line == Line::Item).collect();
    for at in 0..lines.len() {
        if lines[at] != Line::Comment {
            continue;
        }
        let above = lines[..at].iter().rev().find(|line| content(line));
        let below = lines[at + 1..].iter().find(|line| content(line));
        cut[at] = above == Some(&Line::Item) && below == Some(&Line::Item);
    }
    let mut changed = String::with_capacity(text.len());
    for (at, start) in starts.iter().enumerate() {
        let end = starts.get(at + 1).copied().unwrap_or(text.len());
        if !cut[at] {
            changed.push_str(&text[*start..end]);
        } else if at == 0 && text.starts_with('\u{feff}') {
            // A byte order mark belongs to the file, not to its first line.
            changed.push('\u{feff}');
        }
    }
    let before: toml::Table = text.parse().map_err(|_| refused("does not read"))?;
    let after: Result<toml::Table, _> = changed.parse();
    let mut expected = before;
    expected.remove(key);
    if after.ok() != Some(expected) {
        return Err(refused(
            "could not be taken out alone, and the file is left as it is",
        ));
    }
    Ok(changed)
}

/// The text that the row of a convert keeps beside what its files changed: a `[convert]` table
/// with the keys that went over and the keys that were dropped, which the reader of the changes
/// leaves alone.
pub(super) fn lists_text(lists: &ConvertLists) -> Result<String, ConfigError> {
    #[derive(serde::Serialize)]
    struct Row<'a> {
        convert: &'a ConvertLists,
    }
    toml::to_string(&Row { convert: lists }).map_err(|error| {
        ConfigError::invalid(
            Path::new("changes"),
            "convert",
            format!("could not be written down: {error}"),
        )
    })
}

/// The keys that a convert carried and dropped, from the row of its command, or `None` where the
/// row is of no convert, or keeps no lists.
pub fn convert_lists(row: &state::Recorded) -> Option<ConvertLists> {
    #[derive(serde::Deserialize)]
    struct Row {
        convert: Option<ConvertLists>,
    }
    let text = row.changes.as_deref()?;
    toml::from_str::<Row>(text).ok()?.convert
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
