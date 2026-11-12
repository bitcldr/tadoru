//! The records of a zone file to merge into a zone that exists, and the edit of the planner for
//! them (`11-console-parity/01-zone-editing.md`, "The import into a zone that exists", reviews
//! ZE-A-003 and ZE-A-015).
//!
//! [`RecordImport::read`] reads and checks the file alone, before any lock: the reader of a master
//! file with the apex as its origin, at most [`MAX_IMPORT_RECORDS`] records, the SOA records and
//! the records turned off skipped, and every rule of a record change that the file decides alone.
//! [`Edit::of_import`] makes the edit of the planner under the lock, with the notes of the file
//! resolved against the zone. The name stays apart from the import of a whole zone in `config`.

use std::collections::{HashMap, HashSet};

use dns_proto::{Name, RecordType, Ttl};

use crate::master::{self, Files, Problem};
use crate::{
    Add, Edit, EditLine, EditList, Expiry, Item, Lists, Note, NoteField, RecordComment, RecordKey,
    Replace, RequestError, Sent, Zone, key_of,
};

/// The most records that the file of a merge holds, the skipped ones and the ANAME lines counted.
/// The bound of the work before the lock. The cap of the change is the real limit
/// ([`crate::MAX_CHANGE_RECORDS`] and [`crate::MAX_CHANGE_OCTETS`]).
pub const MAX_IMPORT_RECORDS: usize = 10_000;

/// The most lines of the edit of a merge: an add, a replace item and a note for each record.
const MAX_IMPORT_LINES: usize = 3 * MAX_IMPORT_RECORDS;

/// The records of a zone file to merge into a zone, read and checked alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordImport {
    adds: Vec<Imported>,
    skipped: usize,
    replace: bool,
}

/// One record that the merge adds, with the line where it starts and its notes in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    line: usize,
    add: Add,
    comment: Option<RecordComment>,
    expiry: Option<Expiry>,
}

/// Why a file is no merge, before the lock. A detail enum, not the crate error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportRefusal {
    /// An `$INCLUDE` line, which names a file on the machine that the file came from.
    #[error(
        "line {line}: an $INCLUDE names a file on the machine this file came from. Write the \
         records of that file in place of the line"
    )]
    Include { line: usize },
    /// A line that does not read, with the problem of the reader.
    #[error("line {line}: {problem}")]
    Line { line: usize, problem: Problem },
    /// The line where the file passes [`MAX_IMPORT_RECORDS`] records, the skipped ones and the
    /// ANAME lines counted.
    #[error("line {line}: the file passes the {limit} records that one import holds")]
    TooManyRecords { line: usize, limit: usize },
    /// A file that holds no record at all, not even one that the merge skips.
    #[error("the file holds no record")]
    NoRecord,
    /// An ANAME, which a change of records does not take (ADR-095 Decision 3).
    #[error("line {line}: an ANAME is no record that a change of records takes")]
    Aname { line: usize },
    /// A rule of a change of records that the file breaks alone, at the line of the file where
    /// the line of the change came from, where one did.
    #[error("{}{error}", line.map(|line| format!("line {line}: ")).unwrap_or_default())]
    Request {
        line: Option<usize>,
        error: RequestError,
    },
}

impl ImportRefusal {
    /// The rule token of the refusal: `invalid-import` for a file that is no import,
    /// `too-many-records`, `aname`, or the rule of the change of records, such as `comment-form`.
    /// `None` for a rule of the change that has no token, a defect of this build here.
    pub fn rule(&self) -> Option<&'static str> {
        match self {
            Self::Include { .. } | Self::Line { .. } | Self::NoRecord => Some("invalid-import"),
            Self::TooManyRecords { .. } => Some("too-many-records"),
            Self::Aname { .. } => Some("aname"),
            Self::Request { error, .. } => error.rule(),
        }
    }

    /// The line of the file that the refusal names, where one does.
    pub fn line(&self) -> Option<usize> {
        match self {
            Self::Include { line }
            | Self::Line { line, .. }
            | Self::TooManyRecords { line, .. }
            | Self::Aname { line } => Some(*line),
            Self::Request { line, .. } => *line,
            Self::NoRecord => None,
        }
    }
}

/// The line of the file of each line of the edit of a merge, list by list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportLines {
    add: Vec<usize>,
    replace: Vec<usize>,
    notes: Vec<usize>,
}

impl ImportLines {
    /// The line of the file where `line` of the edit came from: the record of an add or of a
    /// note, and the first record of its set for a replace item. `None` past its list, and for the
    /// lists that a merge does not fill.
    pub fn line_of(&self, line: EditLine) -> Option<usize> {
        let lines = match line.list() {
            EditList::Add => &self.add,
            EditList::Replace => &self.replace,
            EditList::Notes => &self.notes,
            EditList::Remove | EditList::TurnOff | EditList::TurnOn | EditList::SetTtl => {
                return None;
            }
        };
        lines.get(line.index()).copied()
    }
}

impl RecordImport {
    /// Read `text`, a zone file to merge into the zone at `apex`, and check it alone.
    ///
    /// The origin is the apex, and `$TTL` and `$ORIGIN` read as in `records.zone`. Each record
    /// takes the lifetime that the reader gives it: its own, or that of `$TTL`, or the last one
    /// stated (RFC 1035 section 5.1). The mark `;expires=` is read whatever the zone says, and the
    /// zone judges it under the lock (`expiry-off`). The steps, in order:
    ///
    /// 1. A backslash right before a line end or at the very end, as for every new text
    ///    (ADR-173, ADR-174), and every refusal of the reader, at its line. `$INCLUDE` is
    ///    [`ImportRefusal::Include`], and the record past [`MAX_IMPORT_RECORDS`] is
    ///    [`ImportRefusal::TooManyRecords`].
    /// 2. The first ANAME, [`ImportRefusal::Aname`]. A file with no record at all,
    ///    [`ImportRefusal::NoRecord`].
    /// 3. Each SOA record and each record turned off is skipped and counted, with its notes: the
    ///    zone keeps its own SOA, and a merge adds served records alone. A `;refreshed=` mark gives
    ///    no time, as for any add of the API (ADR-156 point 1).
    /// 4. The rules of a change of records that the file decides alone, on its adds, on a replace
    ///    item for each set they name where `replace` is set, and on a note for each record with a
    ///    comment or an expiry time: `comment-form`, `expiry-time`, `named-twice`, `two-lifetimes`
    ///    and `replaces-itself`, at the line of the file. The comment of every record that the
    ///    merge adds is checked, so the answer is the file's alone, whatever the zone holds.
    pub fn read(text: &str, apex: &Name<'_>, replace: bool) -> Result<Self, ImportRefusal> {
        if let Some((line, problem)) = master::new_text_refusal(text) {
            return Err(ImportRefusal::Line { line, problem });
        }
        let files = Files::for_import(text, MAX_IMPORT_RECORDS);
        let file = master::read_files(&files, apex).map_err(|in_file| {
            let line = in_file.refused.line;
            match in_file.refused.problem {
                Problem::IncludeName { .. }
                | Problem::IncludeMissing { .. }
                | Problem::IncludeLoop { .. }
                | Problem::IncludeDepth { .. }
                | Problem::TooManyFiles { .. } => ImportRefusal::Include { line },
                Problem::TooManyRecords { limit } => ImportRefusal::TooManyRecords { line, limit },
                problem => ImportRefusal::Line { line, problem },
            }
        })?;
        if let Some(line) = file.first_aname {
            return Err(ImportRefusal::Aname { line });
        }
        if file.records.is_empty() && file.off.is_empty() {
            return Err(ImportRefusal::NoRecord);
        }
        let mut comments: HashMap<usize, RecordComment> = file.comments.into_iter().collect();
        let expiries: HashMap<usize, Expiry> = file.expiries.into_iter().collect();
        let mut skipped = file.off.len();
        let mut adds = Vec::with_capacity(file.records.len());
        for (at, record) in file.records.into_iter().enumerate() {
            if record.record_type() == RecordType::SOA {
                skipped += 1;
                continue;
            }
            let line = file.lines.get(at).copied().unwrap_or(0);
            let ttl = record.ttl;
            adds.push(Imported {
                line,
                add: Add {
                    item: Item::new(record.name, record.rdata),
                    lifetime: Some(ttl),
                },
                comment: comments.remove(&at),
                expiry: expiries.get(&at).copied(),
            });
        }
        let import = Self {
            adds,
            skipped,
            replace,
        };
        // The notes of the file as a record new to the zone takes them: each field that the file
        // gives, set.
        import.edit(|imported| imported.noted(Absent::Keep))?;
        Ok(import)
    }

    /// The records that the merge adds, in the order of the file.
    pub fn adds(&self) -> &[Imported] {
        &self.adds
    }

    /// How many records of the file the merge skips: the SOA records and the records turned off.
    pub fn skipped(&self) -> usize {
        self.skipped
    }

    /// How many records the merge adds.
    pub fn len(&self) -> usize {
        self.adds.len()
    }

    /// Whether the merge adds no record, as a file of skipped records alone.
    pub fn is_empty(&self) -> bool {
        self.adds.is_empty()
    }

    /// Whether each set that the file names takes the records of the file.
    pub fn replace(&self) -> bool {
        self.replace
    }

    /// The edit of the merge, with the note that `note` gives each record, and the line of the
    /// file of each line of the edit. The adds go in the order of the file, a replace item for
    /// each set in the order of its first record, and the notes in the order of their records.
    fn edit(
        &self,
        note: impl Fn(&Imported) -> Option<Note>,
    ) -> Result<(Edit, ImportLines), ImportRefusal> {
        let mut lists = Lists::default();
        let mut lines = ImportLines::default();
        let mut sets: HashSet<(Vec<u8>, RecordType)> = HashSet::new();
        for imported in &self.adds {
            let item = &imported.add.item;
            lists.add.push(Sent {
                item: imported.add.clone(),
                text: Zone::master_line(&item.record(imported.add.lifetime.unwrap_or(Ttl::ZERO))),
            });
            lines.add.push(imported.line);
            if self.replace && sets.insert((key_of(item.owner()), item.record_type())) {
                lists.replace.push(Replace {
                    owner: item.owner().clone(),
                    rtype: item.record_type(),
                });
                lines.replace.push(imported.line);
            }
            if let Some(note) = note(imported) {
                lists.notes.push(note);
                lines.notes.push(imported.line);
            }
        }
        match Edit::within(lists, MAX_IMPORT_LINES) {
            Ok(edit) => Ok((edit, lines)),
            Err(error) => Err(ImportRefusal::Request {
                line: error.line().and_then(|line| lines.line_of(line)),
                error,
            }),
        }
    }
}

/// What the note of a record does to a field that the file does not give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Absent {
    Keep,
    Clear,
}

impl Imported {
    /// The line of the file where the record starts.
    pub fn line(&self) -> usize {
        self.line
    }

    /// The record as the merge adds it: its item, and the lifetime that the file gives it.
    pub fn add(&self) -> &Add {
        &self.add
    }

    /// The comment of the record in the file.
    pub fn comment(&self) -> Option<&RecordComment> {
        self.comment.as_ref()
    }

    /// The expiry time of the record in the file.
    pub fn expiry(&self) -> Option<Expiry> {
        self.expiry
    }

    /// The note of this record: each field that the file gives, set, and each field that it does
    /// not give as `absent` says. `None` where both fields keep, which writes no note.
    fn noted(&self, absent: Absent) -> Option<Note> {
        fn missing<T>(absent: Absent) -> NoteField<T> {
            match absent {
                Absent::Keep => NoteField::Keep,
                Absent::Clear => NoteField::Clear,
            }
        }
        let comment = match &self.comment {
            Some(comment) => NoteField::Set(comment.as_str().to_owned()),
            None => missing(absent),
        };
        let expires_at = match self.expiry {
            Some(expiry) => NoteField::Set(expiry.get()),
            None => missing(absent),
        };
        match (&comment, &expires_at) {
            (NoteField::Keep, NoteField::Keep) => None,
            _ => Some(Note {
                item: self.add.item.clone(),
                comment,
                expires_at,
            }),
        }
    }
}

impl Edit {
    /// The edit of the planner for `import` into `zone`, with the notes of the file resolved
    /// against the zone, and the line of the file of each of its lines. The planner and the
    /// engine then judge it as any record change, at [`Zone::edit`].
    ///
    /// The note of each record that the merge adds:
    ///
    /// - A record that the zone does not serve takes the comment and the expiry time that the file
    ///   gives it.
    /// - Without `replace`, a record that the zone serves keeps its own notes, whatever the file
    ///   says. One exception: in a zone without `record_expiry`, a record with an expiry time in
    ///   the file gets a note that sets it, so the planner refuses it with `expiry-off`, in its
    ///   order of rules (review ZI-P-002). So a mark that the zone cannot hold is refused whatever
    ///   the zone serves.
    /// - With `replace`, a record that the zone serves takes the notes of the file, and each field
    ///   that the file does not give is cleared. So each named set ends as the file states it.
    ///
    /// The checks of the request alone ran in [`RecordImport::read`] on the same lines, and these
    /// notes change no field that they checked, so a refusal here is a defect of this build.
    pub fn of_import(
        import: &RecordImport,
        zone: &Zone,
    ) -> Result<(Edit, ImportLines), ImportRefusal> {
        // The records that the zone serves at the names of the file, read once (review ZI-P-003).
        let mut owners: HashMap<Vec<u8>, &Name<'static>> = HashMap::new();
        for imported in &import.adds {
            let owner = imported.add.item.owner();
            owners.entry(key_of(owner)).or_insert(owner);
        }
        let served: HashSet<RecordKey> = owners
            .values()
            .flat_map(|owner| zone.held_at(owner))
            .map(crate::record_key)
            .collect();
        let expiry_off = !zone.record_expiry();
        import.edit(|imported| {
            let held = served.contains(&imported.add.item.key());
            match (held, import.replace) {
                (false, _) => imported.noted(Absent::Keep),
                (true, true) => imported.noted(Absent::Clear),
                (true, false) => imported.expiry.filter(|_| expiry_off).map(|expiry| Note {
                    item: imported.add.item.clone(),
                    comment: NoteField::Keep,
                    expires_at: NoteField::Set(expiry.get()),
                }),
            }
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
