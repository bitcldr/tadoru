//! A master file as it was written, with each record mapped to the lines that hold it
//! (`09-authoritative-zones/04-zone-files.md`).
//!
//! The reader builds the records of a zone, and on request a [`Document`] beside them: the text of
//! [`crate::Files::START`], the span of each entry in it, whether the entry wrote its owner, the
//! origin in force at it, and what the entry holds. [`Document::apply`] writes a change of the
//! zone back into the text, with every other line kept as it was. The reader builds one only when
//! a caller asks, because it holds the text and a second copy of every record.

use core::fmt::Write as _;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::num::NonZeroU64;
use std::ops::Range;

use dns_proto::{Name, RData, Record, Soa, Ttl};

use crate::master::{EXPIRES, REFRESHED};
use crate::update::{Identity, identity};
use crate::{Change, Notes, RecordComment, RecordKey, record_key};

/// A master file as it was written, with each record mapped to the lines that hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The text of [`crate::Files::START`], byte for byte.
    text: String,
    /// The entries of that text that hold a record, an ANAME or a record turned off, in the order
    /// of the text.
    entries: Vec<Entry>,
    /// Whether the text holds an `$INCLUDE` line. The records of an included file have no entry
    /// here, so a change to such a zone cannot be mapped onto this text alone.
    includes: bool,
    /// The origin in force at the end of the text, where an added record goes last.
    end_origin: Option<Name<'static>>,
    /// The line end of the text, CRLF where its first line ends so, which an added line takes.
    line_end: &'static str,
    /// Whether the zone has `record_expiry`, so a word of a comment that starts `;expires=` reads
    /// as a mark after a `;refreshed=` mark (ADR-334 point 1).
    record_expiry: bool,
}

/// One entry of the text: one record, on one line or on the lines that parentheses join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The byte range of the entry, from the start of its first line to the end of its last, the
    /// line end included where the text has one. A comment on the last line is inside it, and a
    /// comment or a blank line of its own is not.
    pub(crate) span: Range<usize>,
    /// Whether the entry named its owner, or took the owner of the entry before it.
    pub(crate) owner_written: bool,
    /// The origin in force at the entry, which a relative owner written here reads against.
    pub(crate) origin: Name<'static>,
    /// The words of the entry that `apply` changes in place.
    pub(crate) words: Words,
    pub(crate) held: Held,
}

/// The words of an entry that [`Document::apply`] changes in place, by their bytes in the text, so
/// it never cuts the text of an entry again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Words {
    /// Where the lifetime of the entry comes from.
    pub(crate) lifetime: Lifetime,
    /// The byte where the first word after the owner starts: the lifetime, the class or the type.
    /// A lifetime written out goes in here.
    pub(crate) after_owner: usize,
    /// The serial word of a SOA, and `None` for any other entry.
    pub(crate) serial: Option<Range<usize>>,
    /// The comment on the last line of the entry, where it has one.
    pub(crate) comment: Option<Comment>,
    /// The byte after the last word, `(` or `)` of the last line of the entry, before the blanks
    /// and the line end after it. A mark of a line with no comment goes here (rule 5).
    pub(crate) words_end: usize,
}

/// The comment on the last line of an entry, by its bytes in the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Comment {
    /// From the `;` that opens the comment to the end of its line, the line end left out.
    pub(crate) span: Range<usize>,
    /// The byte after the last word, `(` or `)` of the line, where the blanks before the comment
    /// start. An escaped blank is part of its word, so it stays before this byte.
    pub(crate) after_words: usize,
    /// The `;refreshed=` mark that opens the comment, where it opens with one (ADR-156).
    pub(crate) mark: Option<Mark>,
    /// The `;expires=` mark of the comment, first or right after the `;refreshed=` mark, which
    /// only a read of a zone with `record_expiry` gives (ADR-334 point 1).
    pub(crate) expiry: Option<Mark<crate::Expiry>>,
}

/// A mark of a comment and its time: `;refreshed=<time>` that opens it, the time of the record of
/// its entry (ADR-156), or `;expires=<time>`, its expiry time (ADR-334).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mark<T = crate::Refreshed> {
    /// The bytes of the mark, from its `;` to the end of its time.
    pub(crate) span: Range<usize>,
    /// The time, in the range of a mark.
    pub(crate) time: T,
}

/// Where the lifetime of an entry comes from, as the reader finds it (RFC 1035 section 5.1, RFC
/// 2308 section 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lifetime {
    /// The entry states its lifetime in the word of these bytes.
    Stated(Range<usize>),
    /// The entry takes the lifetime of `$TTL`.
    Every,
    /// The entry takes the last lifetime that an entry above it stated, with no `$TTL` before it.
    Last,
}

/// What [`Document::apply`] does to each entry, and where each added record goes.
struct Plan<'c> {
    /// The entries that a removal takes out.
    gone: Vec<bool>,
    /// The entries whose set takes a new lifetime, by their place.
    retimed: HashMap<usize, Ttl>,
    /// The SOA entries whose serial alone changes, by their place.
    serials: HashMap<usize, u32>,
    /// The added records by the entry they go after, or `None` for the end of the text.
    added: HashMap<Option<usize>, Vec<&'c Record<'static>>>,
    /// The `;off` lines added, by the entry they go after, or `None` for the end of the text.
    off: HashMap<Option<usize>, Vec<&'c Record<'static>>>,
    /// The entries of records turned off that take the mark `;off ` in place.
    marked: Vec<bool>,
    /// The `;off` entries of records turned on that lose the mark in place.
    unmarked: Vec<bool>,
    /// The entries whose `;refreshed=` mark rule 5 sets, changes or takes away, with the time that
    /// their record ends with, none for a clear.
    marks: HashMap<usize, Option<NonZeroU64>>,
    /// The time of each added record of the change, by its identity.
    times: HashMap<Identity, NonZeroU64>,
    /// The notes that the change gives each record, by its identity, none for a clear (rule 11).
    notes: HashMap<RecordKey, Option<&'c Notes>>,
}

impl<'c> Plan<'c> {
    /// The time of the added `record`, none where the change gives it none.
    fn time_of(&self, record: &Record<'_>) -> Option<NonZeroU64> {
        self.times.get(&identity(record)).copied()
    }

    /// The notes that the change gives `record`, `Some(None)` for a clear, or `None` where no note
    /// names it. Each note that a line takes goes into `placed`.
    fn note_of(
        &self,
        record: &Record<'_>,
        placed: &mut HashSet<RecordKey>,
    ) -> Option<Option<&'c Notes>> {
        if self.notes.is_empty() {
            return None;
        }
        let key = record_key(record);
        let notes = *self.notes.get(&key)?;
        placed.insert(key);
        Some(notes)
    }
}

/// The notes of `change` by the identity of their record, for rule 11. A note of the SOA, one
/// identity twice, and an expiry time in a text of a zone without `record_expiry`, whose reader
/// reads the mark as comment text, give [`Rewrite::Canonical`]: no line holds them.
fn notes_of(change: &Change, on: bool) -> Result<HashMap<RecordKey, Option<&Notes>>, Rewrite> {
    let mut notes = HashMap::with_capacity(change.notes.len());
    for noted in &change.notes {
        let expiry = noted.notes.as_ref().and_then(Notes::expiry);
        if noted.record.record_type() == dns_proto::RecordType::SOA || (expiry.is_some() && !on) {
            return Err(Rewrite::Canonical);
        }
        if notes
            .insert(record_key(&noted.record), noted.notes.as_ref())
            .is_some()
        {
            return Err(Rewrite::Canonical);
        }
    }
    Ok(notes)
}

/// What one entry of the file holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Held {
    /// A record that the zone serves.
    Record(Record<'static>),
    /// An ANAME, which has no wire form (`03-aname.md`).
    Aname(crate::Aname),
    /// A record turned off, an `;off` line (ADR-069). Its owner passes to no line below, and its
    /// lifetime does not count as stated.
    Off(Record<'static>),
}

impl Held {
    pub(crate) fn owner(&self) -> &Name<'static> {
        match self {
            Self::Record(record) | Self::Off(record) => &record.name,
            Self::Aname(aname) => &aname.owner,
        }
    }
}

/// Why [`Document::apply`] gives no text. The caller then writes the zone whole with
/// [`crate::Zone::export`], and says that the layout of the file was not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rewrite {
    /// The change does not map onto the text: a removed record that no entry holds, or a zone
    /// that `$INCLUDE` splits, whose included records the text does not hold.
    Canonical,
}

/// The mark of a record turned off (ADR-069).
const MARK: &str = ";off ";

/// The time of each added record of `change`, by its identity. A time of a record that `change`
/// does not add and a time on a SOA give [`Rewrite::Canonical`]: no line can hold it (rule 5). A
/// time past the last moment of a mark is no `Refreshed`, so no change carries one.
fn times_of(change: &Change) -> Result<HashMap<Identity, NonZeroU64>, Rewrite> {
    let added: std::collections::HashSet<Identity> = change.added.iter().map(identity).collect();
    let mut times = HashMap::with_capacity(change.times.len());
    for (record, time) in &change.times {
        let id = identity(record);
        if !added.contains(&id) || record.record_type() == dns_proto::RecordType::SOA {
            return Err(Rewrite::Canonical);
        }
        times.insert(id, NonZeroU64::from(*time));
    }
    Ok(times)
}

/// What the reader finds of the `;refreshed=` marks of a zone, for the fuzz targets `zone_read`
/// and `zone_rewrite` alone (ADR-156).
#[cfg(fuzzing)]
#[derive(Debug)]
pub struct MarksSeen {
    /// The place and the time of each mark, as the records of the zone carry them.
    pub refreshed: Vec<(usize, u64)>,
    /// The served records, in the order of the text: the places of `refreshed` and `entries`.
    pub records: Vec<Record<'static>>,
    /// For each entry of `records.zone` that holds a served record: its place among the records,
    /// the bytes of its comment, and the bytes and the time of its mark.
    pub entries: Vec<(usize, Option<Range<usize>>, Option<(Range<usize>, u64)>)>,
}

/// The marks of `files`, as [`MarksSeen`] holds them, or `None` where the files do not read, or
/// where an `$INCLUDE` reads another file, so that the entries of the document are not all the
/// records.
#[cfg(fuzzing)]
pub fn marks_for_fuzzing(files: &crate::Files<'_>, apex: &Name<'_>) -> Option<MarksSeen> {
    let (file, document) = crate::master::read_document(files, apex).ok()?;
    if file.split {
        return None;
    }
    let mut entries = Vec::new();
    for entry in &document.entries {
        if let Held::Record(_) = entry.held {
            let comment = entry.words.comment.as_ref();
            let mark = comment
                .and_then(|comment| comment.mark.as_ref())
                .map(|mark| (mark.span.clone(), mark.time.get()));
            entries.push((
                entries.len(),
                comment.map(|comment| comment.span.clone()),
                mark,
            ));
        }
    }
    let refreshed = file
        .refreshed
        .iter()
        .map(|(at, time)| (*at, time.get()))
        .collect();
    Some(MarksSeen {
        refreshed,
        records: file.records,
        entries,
    })
}

/// Each entry of `records.zone` that holds a record, served or turned off, with the bytes of the
/// entry, for the oracle of the comment of a record (ADR-334 point 1). `None` where the files do
/// not read, or where an `$INCLUDE` reads another file, as for [`marks_for_fuzzing`].
#[cfg(fuzzing)]
pub fn entries_for_fuzzing(
    files: &crate::Files<'_>,
    apex: &Name<'_>,
) -> Option<Vec<(Record<'static>, Range<usize>)>> {
    let (file, document) = crate::master::read_document(files, apex).ok()?;
    if file.split {
        return None;
    }
    let entries = document
        .entries
        .iter()
        .filter_map(|entry| match &entry.held {
            Held::Record(record) | Held::Off(record) => Some((record.clone(), entry.span.clone())),
            Held::Aname(_) => None,
        })
        .collect();
    Some(entries)
}

/// An owner as a set compares it, in any case.
fn owner_key(name: &Name<'_>) -> Vec<u8> {
    name.wire().to_ascii_lowercase()
}

impl Document {
    /// A document of `text` with no entry yet, of a zone with `record_expiry` set to `on`.
    pub(crate) fn new(text: &str, on: bool) -> Self {
        let crlf = text
            .split_once('\n')
            .is_some_and(|(line, _)| line.ends_with('\r'));
        Self {
            text: text.to_owned(),
            entries: Vec::new(),
            includes: false,
            end_origin: None,
            line_end: if crlf { "\r\n" } else { "\n" },
            record_expiry: on,
        }
    }

    /// Add the next entry of the text.
    pub(crate) fn push(&mut self, entry: Entry) {
        self.entries.push(entry);
    }

    /// What each entry holds, with the line of the text that the entry starts on, in the order of
    /// the text. The line of an entry that opens with `(` before its owner is the line of the `(`.
    pub(crate) fn lines(&self) -> impl Iterator<Item = (usize, &Held)> {
        let text = self.text.as_bytes();
        let mut line = 1;
        let mut counted = 0;
        self.entries.iter().map(move |entry| {
            let start = entry.span.start.min(text.len());
            let between = text.get(counted..start).unwrap_or_default();
            line += between.iter().filter(|&&byte| byte == b'\n').count();
            counted = counted.max(start);
            (line, &entry.held)
        })
    }

    /// Note an `$INCLUDE` line of the text.
    pub(crate) fn include(&mut self) {
        self.includes = true;
    }

    /// Note the origin in force where the text ends.
    pub(crate) fn end(&mut self, origin: Name<'static>) {
        self.end_origin = Some(origin);
    }

    /// The text with `change` applied, every line that the change does not touch byte for byte, but
    /// for rule 10.
    ///
    /// Rule 1: a removed record loses its entry, the lines of its span. A comment on a line of its
    /// own above it stays, because it can describe the next entry as well.
    ///
    /// Rule 2: an entry that took its owner from a removed entry gets its owner written out,
    /// relative to the origin in force there. So does an entry that would take its owner from an
    /// added line of another case. Otherwise a record moves to another owner.
    ///
    /// Rule 3: an added record goes after the last entry of its owner and type, or after the last
    /// entry of its owner, or at the end of the text. Its owner is written relative to the origin
    /// in force at that place, and its lifetime and class are written. Its data is the text form
    /// of a type of the text list of the reader and the generic form of any other, as the export
    /// writes it, with every name inside absolute.
    ///
    /// Rule 4: a SOA that `change` removes and adds again with another serial alone keeps its
    /// entry, and the serial word changes in place. A SOA in the generic form has no serial word,
    /// so it is removed and added as rules 1 and 3 say.
    ///
    /// Rule 5: the `;refreshed=` mark of a record follows its time in `change` (ADR-156 point 5).
    /// A record that `change` adds alone, which an entry already holds exactly, its lifetime
    /// included, is a change of its time: the entry stays, and its mark is set, changed or taken
    /// away to the time of the record in `change.times`, none for a clear. So does a removal and an
    /// add again of the same record. A record of rule 6, and a record turned on in place by rule 9,
    /// take the time of their added record, and lose the mark where `change.times` gives none: the
    /// checkpoint gives every time (A2b-4 of `10-dynamic-updates-later.md`). An added record of
    /// rule 3 with a time ends its line with the mark.
    ///
    /// The mark changes its time word in place, and it goes as rule 9 takes it away. On a comment
    /// with no mark, `refreshed=<time>` goes right after the `;`, with a blank after it only where
    /// the rest of the comment is not empty and starts with no blank (a space, a tab or a CR). On
    /// a line with no comment, ` ;refreshed=<time>` goes right after the last word, `(` or `)` of
    /// the line. A time that no added record of `change` names, a time on a SOA, and a time past
    /// the last moment of a mark give [`Rewrite::Canonical`]. So does a time for a comment with no
    /// mark that has a later word, a word that blanks delimit, starting `;refreshed=`: a mark in
    /// front of it would make that word a second mark.
    ///
    /// Rule 6: a record that `change` removes and adds again with another lifetime alone keeps its
    /// entry, and its lifetime word changes in place. An entry that took its lifetime from `$TTL`
    /// or from the line above gets one written after its owner. A removal and an add again of the
    /// record with the same lifetime is no new lifetime: its entry keeps its lifetime as written,
    /// and its mark follows rule 5.
    ///
    /// Rule 7: an entry that takes the last lifetime stated above it, with no `$TTL` in force,
    /// gets its own lifetime written out wherever the text above it now states another, or none:
    /// after a removal, an add or a new lifetime above it. So it keeps its lifetime. It stops at
    /// the next entry that states one.
    ///
    /// Rule 8: an entry that took its owner from the entry above gets its owner written out where
    /// a removal leaves an `;off` line right above it, because the reader refuses a line there
    /// that takes the owner of another (ADR-069). An `;off` entry takes rule 7 as a record does: it
    /// gets its inherited lifetime written out where the text above it now states another. It
    /// passes no owner and no lifetime on, as the reader reads it.
    ///
    /// Rule 9: a record that `change` turns off, written on one line with no parenthesis, takes
    /// the mark `;off ` at the start of its line, and the rest of the line stays: its comment less
    /// a `;refreshed=` mark, its names as written, and a lifetime that it takes from `$TTL`. A
    /// comment that is the mark alone goes with the blanks before it, back to the end of the last
    /// word. Otherwise the `;` and the rest of the comment stay (ADR-156). Where it took its owner from the
    /// line above, the owner is written after the mark, and where rule 7 asks, its lifetime. A
    /// record that it turns on loses the mark and the blanks before it in the same way. The record
    /// is the one of the list by its identity: its owner in any case, its type and its canonical
    /// data, and not its lifetime (`07-zone-types.md`). Where the record turned off or on is not
    /// the one of the text as written, or spans more than one line, its entry goes and a line of
    /// the record goes in its place, written as an added record is. A record removed off alone
    /// loses its `;off` line, and one added off alone gets an `;off` line after the last entry of
    /// its owner, or at the end of the text. An `;off` line passes no owner and no lifetime on, so
    /// rules 7 and 8 hold for the lines below it. After a checkpoint the order of a set and of the
    /// records turned off is the order of the file.
    ///
    /// Rule 10: each backslash right before a CRLF line end, which escapes the CR, is written as
    /// `\013` in the text that `apply` gives, on a line that the change touches or not (ADR-174
    /// point 5, review RECA-001). The word keeps byte 13, so the text reads as the same records.
    /// Every other byte stays.
    ///
    /// Rule 11: the notes of a record follow `change.notes` (ADR-334 point 4). A line that holds
    /// the record after the change, served or off, takes the notes that a note gives it, or loses
    /// them for a clear: its comment and its `;expires=` mark are set, changed or taken away in
    /// place, after its time mark ([`Document::note`]). A line that the change writes for a record,
    /// by rules 3 and 9, takes the notes of its note, or else those of the line of the same
    /// identity that the change takes out, as the replay keeps them. A note of the SOA, a note of a
    /// record that the text does not hold after the change, an expiry time in a text of a zone
    /// without `record_expiry`, and a comment that would read as a second mark after a mark give
    /// [`Rewrite::Canonical`].
    ///
    /// The records go in the order of `change`, and an added line ends as the lines of the text
    /// end. A change that does not map gives [`Rewrite::Canonical`]: a removed record that no
    /// entry holds, and any change to a text that it cannot keep the meaning of. That is a zone
    /// that `$INCLUDE` splits, and a text whose last byte is a backslash that escapes nothing,
    /// which a line added after it would join.
    pub fn apply(&self, change: &Change) -> Result<String, Rewrite> {
        if self.includes || ends_in_escape(&self.text) {
            return Err(Rewrite::Canonical);
        }
        let plan = self.plan(change)?;
        // The notes of the lines that go, for the lines of the same records that go in (rule 11),
        // and the notes that a line took.
        let carried = self.carried(&plan);
        let mut placed: HashSet<RecordKey> = HashSet::new();

        let mut out = String::with_capacity(self.text.len());
        let mut cursor = 0;
        // The owner that an entry with none written would take here, as the text so far gives it.
        let mut last: Option<&Name<'static>> = None;
        // The last lifetime that the text so far states, which an entry of `Lifetime::Last` takes.
        let mut stated: Option<Ttl> = None;
        // Whether the text so far ends in an `;off` line and no line of a record after it.
        let mut off_above = false;
        for (at, entry) in self.entries.iter().enumerate() {
            out.push_str(self.slice(cursor..entry.span.start)?);
            cursor = entry.span.end;
            let gone = plan.gone.get(at).copied().unwrap_or(false);
            let marked = plan.marked.get(at).copied().unwrap_or(false);
            let unmarked = plan.unmarked.get(at).copied().unwrap_or(false);
            if let (Held::Off(record), true) = (&entry.held, unmarked) {
                // Rule 9: the mark and the blanks before it go, and the line is a record that
                // names its owner. Rule 7 holds for its lifetime as for any record.
                let line = self.slice(entry.span.clone())?;
                let blanks = line.len() - line.trim_start_matches([' ', '\t']).len();
                if !line[blanks..].starts_with(MARK) {
                    return Err(Rewrite::Canonical);
                }
                let mut edits = vec![(
                    entry.span.start..entry.span.start + blanks + MARK.len(),
                    String::new(),
                )];
                let insert = entry.words.after_owner..entry.words.after_owner;
                match &entry.words.lifetime {
                    Lifetime::Stated(_) => stated = Some(record.ttl),
                    Lifetime::Last if stated != Some(record.ttl) => {
                        edits.push((insert, format!("{} ", record.ttl.seconds())));
                        stated = Some(record.ttl);
                    }
                    Lifetime::Last | Lifetime::Every => {}
                }
                let time = self.time_after(entry, plan.marks.get(&at));
                match plan.note_of(record, &mut placed) {
                    Some(notes) => edits.extend(self.note(entry, time, notes)?),
                    None => edits.extend(self.mark(entry, time)?),
                }
                self.write_entry(&mut out, entry, edits)?;
                last = Some(&record.name);
                off_above = false;
            } else if let (Held::Record(record), true) = (&entry.held, marked) {
                // Rule 9: the mark at the start of the line, with the owner after it where the line
                // took it from the line above. The line passes no owner and no lifetime on.
                let mut mark = String::from(MARK);
                if !entry.owner_written {
                    write_owner(&mut mark, &record.name, &entry.origin)?;
                }
                let mut edits = vec![(entry.span.start..entry.span.start, mark)];
                if entry.words.lifetime == Lifetime::Last && stated != Some(record.ttl) {
                    let insert = entry.words.after_owner..entry.words.after_owner;
                    edits.push((insert, format!("{} ", record.ttl.seconds())));
                }
                // A record turned off has no time, and the reader refuses a mark on an `;off`
                // line (ADR-156). Rule 5 never names such an entry.
                match plan.note_of(record, &mut placed) {
                    Some(notes) => edits.extend(self.note(entry, None, notes)?),
                    None => edits.extend(self.unmark(entry)?),
                }
                self.write_entry(&mut out, entry, edits)?;
                off_above = true;
            } else if let Held::Off(record) = &entry.held {
                if !gone {
                    let mut edits: Vec<(Range<usize>, String)> = Vec::new();
                    if entry.words.lifetime == Lifetime::Last && stated != Some(record.ttl) {
                        let insert = entry.words.after_owner..entry.words.after_owner;
                        edits.push((insert, format!("{} ", record.ttl.seconds())));
                    }
                    if let Some(notes) = plan.note_of(record, &mut placed) {
                        edits.extend(self.note(entry, None, notes)?);
                    }
                    self.write_entry(&mut out, entry, edits)?;
                    off_above = true;
                }
            } else if !gone {
                let mut edits: Vec<(Range<usize>, String)> = Vec::new();
                let owner = entry.held.owner();
                let inherits = !off_above && last.is_some_and(|last| last.eq_exact(owner));
                off_above = false;
                if !entry.owner_written && !inherits {
                    let mut written = String::new();
                    write_owner(&mut written, owner, &entry.origin)?;
                    edits.push((entry.span.start..entry.span.start, written));
                }
                last = Some(owner);
                let ttl = match &entry.held {
                    Held::Record(record) | Held::Off(record) => record.ttl,
                    Held::Aname(aname) => aname.ttl,
                };
                let insert = entry.words.after_owner..entry.words.after_owner;
                match (plan.retimed.get(&at), &entry.words.lifetime) {
                    (Some(new), Lifetime::Stated(word)) => {
                        edits.push((word.clone(), new.seconds().to_string()));
                        stated = Some(*new);
                    }
                    (Some(new), _) => {
                        edits.push((insert, format!("{} ", new.seconds())));
                        stated = Some(*new);
                    }
                    (None, Lifetime::Stated(_)) => stated = Some(ttl),
                    (None, Lifetime::Last) if stated != Some(ttl) => {
                        edits.push((insert, format!("{} ", ttl.seconds())));
                        stated = Some(ttl);
                    }
                    (None, Lifetime::Last | Lifetime::Every) => {}
                }
                if let Some(serial) = plan.serials.get(&at) {
                    let word = entry.words.serial.clone().ok_or(Rewrite::Canonical)?;
                    edits.push((word, serial.to_string()));
                }
                let noted = match &entry.held {
                    Held::Record(record) => plan.note_of(record, &mut placed),
                    Held::Aname(_) | Held::Off(_) => None,
                };
                match (noted, plan.marks.get(&at)) {
                    (Some(notes), mark) => {
                        let time = self.time_after(entry, mark);
                        edits.extend(self.note(entry, time, notes)?);
                    }
                    (None, Some(time)) => edits.extend(self.mark(entry, *time)?),
                    (None, None) => {}
                }
                self.write_entry(&mut out, entry, edits)?;
            }
            for record in plan.added.get(&Some(at)).into_iter().flatten() {
                let end =
                    self.end_of(&plan, &carried, &mut placed, record, plan.time_of(record))?;
                write_record(&mut out, record, &entry.origin, self.line_end, "", &end)?;
                last = Some(&record.name);
                stated = Some(record.ttl);
                off_above = false;
            }
            for record in plan.off.get(&Some(at)).into_iter().flatten() {
                let end = self.end_of(&plan, &carried, &mut placed, record, None)?;
                write_record(&mut out, record, &entry.origin, self.line_end, MARK, &end)?;
                off_above = true;
            }
        }
        out.push_str(self.slice(cursor..self.text.len())?);
        let end = self.end_origin.as_ref().ok_or(Rewrite::Canonical)?;
        for record in plan.added.get(&None).into_iter().flatten() {
            let ending = self.end_of(&plan, &carried, &mut placed, record, plan.time_of(record))?;
            write_record(&mut out, record, end, self.line_end, "", &ending)?;
        }
        for record in plan.off.get(&None).into_iter().flatten() {
            let ending = self.end_of(&plan, &carried, &mut placed, record, None)?;
            write_record(&mut out, record, end, self.line_end, MARK, &ending)?;
        }
        // A note that no line took is of a record that the text does not hold after the change.
        if placed.len() != plan.notes.len() {
            return Err(Rewrite::Canonical);
        }
        // The text did not end in a lone backslash, so where it does now, a comment of a note on
        // its last line ends so. The line takes its line end, so a later `apply` takes the text
        // (review NW-A-002).
        if ends_in_escape(&out) {
            out.push_str(self.line_end);
        }
        Ok(with_crlf_escapes_written(out))
    }

    /// The time that the record of `entry` ends with after the change: the time of rule 5 where
    /// `mark` gives one, none for a clear, and the time of its mark where `mark` is `None`.
    fn time_after(&self, entry: &Entry, mark: Option<&Option<NonZeroU64>>) -> Option<NonZeroU64> {
        match mark {
            Some(time) => *time,
            None => {
                let comment = entry.words.comment.as_ref();
                let mark = comment.and_then(|comment| comment.mark.as_ref());
                mark.map(|mark| NonZeroU64::from(mark.time))
            }
        }
    }

    /// The notes of each record whose entry the change takes out, or writes anew, by its identity
    /// (rule 11). A line of the same record that goes in keeps them, as the replay keeps the notes
    /// of a record removed and added again, and a SOA written anew keeps the comment of the SOA
    /// ([`carried_key`]). Empty where no line goes in.
    fn carried(&self, plan: &Plan<'_>) -> HashMap<RecordKey, Notes> {
        if plan.added.is_empty() && plan.off.is_empty() {
            return HashMap::new();
        }
        let gone = self
            .entries
            .iter()
            .zip(&plan.gone)
            .filter(|(_, gone)| **gone);
        gone.filter_map(|(entry, _)| {
            let (Held::Record(record) | Held::Off(record)) = &entry.held else {
                return None;
            };
            let comment = entry.words.comment.as_ref()?;
            let text = self
                .comment_text(comment)
                .and_then(|range| self.text.get(range))
                .and_then(RecordComment::new);
            let expiry = comment.expiry.as_ref().map(|mark| mark.time);
            Some((carried_key(record), Notes::new(text, expiry)?))
        })
        .collect()
    }

    /// The end of a line that the change writes for `record`, after its data: its time mark of
    /// `time`, then its notes, those that the change gives it or those that `carried` holds for it.
    fn end_of(
        &self,
        plan: &Plan<'_>,
        carried: &HashMap<RecordKey, Notes>,
        placed: &mut HashSet<RecordKey>,
        record: &Record<'_>,
        time: Option<NonZeroU64>,
    ) -> Result<String, Rewrite> {
        let notes = match plan.note_of(record, placed) {
            Some(notes) => notes,
            None if carried.is_empty() => None,
            None => carried.get(&carried_key(record)),
        };
        let tail = self.tail(time, notes)?;
        Ok(match tail.is_empty() {
            true => tail,
            false => format!(" {tail}"),
        })
    }

    /// The comment of a line whose record ends with `time` and `notes`, from its `;`, as the
    /// export writes it: the time mark, the `;expires=` mark after one blank, then the comment
    /// after one blank, or `; <comment>` where the line has no mark. Empty where the line has
    /// none of them. After a mark, a comment with a word that would read as a mark gives
    /// [`Rewrite::Canonical`]: the export writes such a word as `; refreshed=`, and the checkpoint
    /// that writes it warns (decision 269).
    fn tail(&self, time: Option<NonZeroU64>, notes: Option<&Notes>) -> Result<String, Rewrite> {
        let expiry = notes.and_then(Notes::expiry);
        let marked = time.is_some() || expiry.is_some();
        let mut tail = String::new();
        if let Some(time) = time {
            tail.push_str(REFRESHED);
            tail.push_str(&crate::civil::moment_text(time.get()));
        }
        if let Some(expiry) = expiry {
            if !tail.is_empty() {
                tail.push(' ');
            }
            tail.push_str(EXPIRES);
            tail.push_str(&crate::civil::moment_text(expiry.get()));
        }
        if let Some(comment) = notes.and_then(Notes::comment) {
            tail.push_str(if marked { " " } else { "; " });
            tail.push_str(self.as_written(comment, marked)?);
        }
        Ok(tail)
    }

    /// The text of `comment` on a line with a mark where `marked`, or with none. After a mark, a
    /// word of it that starts `;refreshed=`, or `;expires=` in a zone with `record_expiry`, would
    /// read as a mark, and gives [`Rewrite::Canonical`].
    fn as_written<'t>(&self, comment: &'t RecordComment, marked: bool) -> Result<&'t str, Rewrite> {
        match marked {
            false => Ok(comment.as_str()),
            true => match comment.after_a_mark(self.record_expiry) {
                Cow::Borrowed(text) => Ok(text),
                Cow::Owned(_) => Err(Rewrite::Canonical),
            },
        }
    }

    /// The bytes of the comment of the record of `comment`: the text after its marks, with the
    /// blanks of a comment at both ends left out, as the reader keeps it. `None` where only blanks
    /// are left.
    fn comment_text(&self, comment: &Comment) -> Option<Range<usize>> {
        let after = match (&comment.mark, &comment.expiry) {
            (_, Some(expiry)) => expiry.span.end,
            (Some(mark), None) => mark.span.end,
            (None, None) => comment.span.start + 1,
        };
        let bytes = self.text.as_bytes().get(after..comment.span.end)?;
        let lead = bytes
            .iter()
            .take_while(|byte| crate::master::comment_blank(byte));
        let start = after + lead.count();
        let trail = bytes
            .iter()
            .rev()
            .take_while(|byte| crate::master::comment_blank(byte));
        let end = comment.span.end - trail.count();
        (start < end).then_some(start..end)
    }

    /// The edit that gives the line of `entry` the notes `notes`, where its record ends with the
    /// time `time` after the change, or `None` where the line already holds them (rule 11).
    ///
    /// Where the time and the expiry time stay, a new comment takes the place of the old one, and
    /// the blanks around it stay. Where the time and the comment stay, a new expiry time changes
    /// the time word of its mark. Otherwise the comment of the line is written anew from its `;`,
    /// as [`Document::tail`] gives it, and the blanks before the `;` stay. A line with no note and
    /// no time left loses its comment back to the end of its last word, and a line with no comment
    /// takes the new one after one blank.
    fn note(
        &self,
        entry: &Entry,
        time: Option<NonZeroU64>,
        notes: Option<&Notes>,
    ) -> Result<Option<(Range<usize>, String)>, Rewrite> {
        let comment = entry.words.comment.as_ref();
        let had_time = self.time_after(entry, None);
        let had_expiry = comment.and_then(|comment| comment.expiry.as_ref());
        let had_text = comment.and_then(|comment| self.comment_text(comment));
        let (expiry, text) = (
            notes.and_then(Notes::expiry),
            notes.and_then(Notes::comment),
        );
        let old = had_text
            .clone()
            .map(|range| self.slice(range))
            .transpose()?;
        let same_text = old == text.map(RecordComment::as_str);
        let same_expiry = had_expiry.map(|mark| mark.time) == expiry;
        if time == had_time {
            if same_text && same_expiry {
                return Ok(None);
            }
            if let (true, Some(mark), Some(expiry)) = (same_text, had_expiry, expiry) {
                let word = mark.span.start + EXPIRES.len()..mark.span.end;
                return Ok(Some((word, crate::civil::moment_text(expiry.get()))));
            }
            if let (true, Some(range), Some(text), Some(comment)) =
                (same_expiry, had_text, text, comment)
            {
                let marked = time.is_some() || expiry.is_some();
                let mut written = self.as_written(text, marked)?.to_owned();
                // Right after the `;`, a text that starts `refreshed=` or `expires=` would read
                // as a mark, so a blank goes before it.
                let glued = range.start == comment.span.start + 1;
                if glued
                    && [REFRESHED, EXPIRES]
                        .iter()
                        .any(|mark| written.starts_with(&mark[1..]))
                {
                    written.insert(0, ' ');
                }
                return Ok(Some((range, written)));
            }
        }
        let tail = self.tail(time, notes)?;
        Ok(match (comment, tail.is_empty()) {
            (Some(comment), true) => Some((comment.after_words..comment.span.end, String::new())),
            (Some(comment), false) => Some((comment.span.clone(), tail)),
            (None, true) => None,
            (None, false) => {
                let at = entry.words.words_end;
                Some((at..at, format!(" {tail}")))
            }
        })
    }

    /// The edit that takes the `;refreshed=` mark of `entry` away, or `None` where it has none
    /// (ADR-156). Where the mark is all that the comment holds, the comment goes with the blanks
    /// before it, back to the end of the last word. Where an `;expires=` mark follows it, the mark
    /// goes with the blanks after it, so the `;expires=` mark opens the comment (ADR-334 point 1).
    /// Otherwise the mark goes after its `;`, and the `;` and the rest of the comment stay.
    fn unmark(&self, entry: &Entry) -> Result<Option<(Range<usize>, String)>, Rewrite> {
        let Some((comment, mark)) = entry
            .words
            .comment
            .as_ref()
            .and_then(|comment| Some((comment, comment.mark.as_ref()?)))
        else {
            return Ok(None);
        };
        let rest = self.slice(mark.span.end..comment.span.end)?;
        if rest.trim_matches([' ', '\t', '\r']).is_empty() {
            return Ok(Some((comment.after_words..comment.span.end, String::new())));
        }
        if let Some(expiry) = &comment.expiry {
            return Ok(Some((mark.span.start..expiry.span.start, String::new())));
        }
        Ok(Some((mark.span.start + 1..mark.span.end, String::new())))
    }

    /// The edit that rule 5 makes to the `;refreshed=` mark of `entry`, so its record ends with
    /// `time`, or none for a clear, or `None` where the line already says so.
    fn mark(
        &self,
        entry: &Entry,
        time: Option<NonZeroU64>,
    ) -> Result<Option<(Range<usize>, String)>, Rewrite> {
        let comment = entry.words.comment.as_ref();
        let Some(time) = time else {
            return self.unmark(entry);
        };
        let text = crate::civil::moment_text(time.get());
        if let Some(mark) = comment.and_then(|comment| comment.mark.as_ref()) {
            if NonZeroU64::from(mark.time) == time {
                return Ok(None);
            }
            return Ok(Some((
                mark.span.start + REFRESHED.len()..mark.span.end,
                text,
            )));
        }
        if let Some(comment) = comment {
            let after = comment.span.start + 1;
            let rest = self.slice(after..comment.span.end)?;
            // A later word of the comment that starts `;refreshed=` is a comment while the comment
            // has no mark, and a second mark once one opens it, which the reader refuses. So such
            // a comment takes no mark here (the zone_rewrite fuzz target found it). The words are
            // those of the reader, which a CR delimits too (review B2N-001).
            if crate::master::has_a_mark_word(rest.as_bytes()) {
                return Err(Rewrite::Canonical);
            }
            // In a zone with the key, a word `;expires=` after a time mark would read as the
            // `;expires=` mark, or be refused there (ADR-334 point 1), so such a comment takes no
            // time mark either. A comment that the mark opens holds no such word.
            let expires = crate::master::EXPIRES;
            if self.record_expiry
                && comment.expiry.is_none()
                && crate::master::has_word(rest.as_bytes(), expires)
            {
                return Err(Rewrite::Canonical);
            }
            // An `;expires=` mark opens the comment, and the time mark goes before it (ADR-334).
            if comment.expiry.is_some() {
                let at = comment.span.start;
                return Ok(Some((at..at, format!("{REFRESHED}{text} "))));
            }
            let blank = match rest.as_bytes().first() {
                Some(byte) if !crate::master::comment_blank(byte) => " ",
                _ => "",
            };
            let edit = format!("{}{text}{blank}", &REFRESHED[1..]);
            return Ok(Some((after..after, edit)));
        }
        let at = entry.words.words_end;
        Ok(Some((at..at, format!(" {REFRESHED}{text}"))))
    }

    /// The span of `entry` with `edits` made in it, each a range of the text and what replaces it.
    fn write_entry(
        &self,
        out: &mut String,
        entry: &Entry,
        mut edits: Vec<(Range<usize>, String)>,
    ) -> Result<(), Rewrite> {
        edits.sort_by_key(|(range, _)| range.start);
        let mut cursor = entry.span.start;
        for (range, text) in edits {
            out.push_str(self.slice(cursor..range.start)?);
            out.push_str(&text);
            cursor = range.end;
        }
        out.push_str(self.slice(cursor..entry.span.end)?);
        Ok(())
    }

    /// What `change` does to each entry: the entries it removes, the entries whose lifetime or
    /// serial alone it changes, and the entry that each added record goes after.
    fn plan<'c>(&self, change: &'c Change) -> Result<Plan<'c>, Rewrite> {
        // The added records by their owner as written, their type and their data, so a record
        // removed and added again with another lifetime is a new lifetime of its entry.
        let mut adds: HashMap<(Vec<u8>, u16, Vec<u8>), Vec<usize>> = HashMap::new();
        for (at, record) in change.added.iter().enumerate().rev() {
            let (owner, rtype, data, _) = identity(record);
            adds.entry((owner, rtype, data)).or_default().push(at);
        }
        let mut taken = vec![false; change.added.len()];
        let mut holding: HashMap<Identity, Vec<usize>> = HashMap::new();
        let mut holding_off: HashMap<Identity, Vec<usize>> = HashMap::new();
        for (at, entry) in self.entries.iter().enumerate().rev() {
            match &entry.held {
                Held::Record(record) => holding.entry(identity(record)).or_default().push(at),
                Held::Off(record) => holding_off.entry(identity(record)).or_default().push(at),
                Held::Aname(_) => {}
            }
        }
        let mut plan = Plan {
            gone: vec![false; self.entries.len()],
            retimed: HashMap::new(),
            serials: HashMap::new(),
            added: HashMap::new(),
            off: HashMap::new(),
            marked: vec![false; self.entries.len()],
            unmarked: vec![false; self.entries.len()],
            marks: HashMap::new(),
            times: times_of(change)?,
            notes: notes_of(change, self.record_expiry)?,
        };
        // Rule 9: a record turned on is the added record of the same identity, its owner in any
        // case, its type and its canonical data, whatever its lifetime. It loses the mark in place
        // where it is the record as written, and goes in the place of the `;off` line otherwise.
        let mut turned_on: Vec<(usize, &'c Record<'static>)> = Vec::new();
        for record in &change.off_removed {
            let at = holding_off
                .get_mut(&identity(record))
                .and_then(Vec::pop)
                .ok_or(Rewrite::Canonical)?;
            let key = crate::record_key(record);
            let again = change
                .added
                .iter()
                .zip(&taken)
                .position(|(added, taken)| !taken && crate::record_key(added) == key);
            let Some((index, added)) =
                again.and_then(|index| change.added.get(index).map(|a| (index, a)))
            else {
                if let Some(slot) = plan.gone.get_mut(at) {
                    *slot = true;
                }
                continue;
            };
            if let Some(slot) = taken.get_mut(index) {
                *slot = true;
            }
            if identity(added) == identity(record) {
                if let Some(slot) = plan.unmarked.get_mut(at) {
                    *slot = true;
                }
                plan.marks.insert(at, plan.time_of(added));
            } else {
                if let Some(slot) = plan.gone.get_mut(at) {
                    *slot = true;
                }
                turned_on.push((at, added));
            }
        }
        // The `;off` lines added, taken by the record removed of the same identity, which is turned
        // off in its place.
        let mut off_added: Vec<Option<&'c Record<'static>>> =
            change.off_added.iter().map(Some).collect();
        let mut off_at: Vec<(Option<usize>, &'c Record<'static>)> = Vec::new();
        for record in &change.removed {
            let id = identity(record);
            let at = holding
                .get_mut(&id)
                .and_then(Vec::pop)
                .ok_or(Rewrite::Canonical)?;
            let key = crate::record_key(record);
            if let Some(slot) = off_added
                .iter_mut()
                .find(|slot| slot.is_some_and(|off| crate::record_key(off) == key))
                && let Some(off) = slot.take()
            {
                let in_place = identity(off) == id && self.one_line(at);
                if in_place {
                    if let Some(slot) = plan.marked.get_mut(at) {
                        *slot = true;
                    }
                } else {
                    if let Some(slot) = plan.gone.get_mut(at) {
                        *slot = true;
                    }
                    off_at.push((Some(at), off));
                }
                continue;
            }
            let (owner, rtype, data, _) = id;
            let again = adds.get_mut(&(owner, rtype, data)).and_then(Vec::pop);
            if let Some(again) = again.and_then(|again| change.added.get(again).map(|a| (again, a)))
            {
                let (index, added) = again;
                // A new lifetime keeps the line, and the line takes the time of the added record,
                // or none (A2b-4). The same record again is rule 5, a set or a clear.
                if added.ttl != record.ttl {
                    plan.retimed.insert(at, added.ttl);
                }
                plan.marks.insert(at, plan.time_of(added));
                if let Some(slot) = taken.get_mut(index) {
                    *slot = true;
                }
                continue;
            }
            let has_serial = self
                .entries
                .get(at)
                .is_some_and(|entry| entry.words.serial.is_some());
            if let Some(index) =
                Self::serial_of(record, &change.added, &taken).filter(|_| has_serial)
            {
                if let Some((slot, RData::Soa(soa))) = taken
                    .get_mut(index)
                    .zip(change.added.get(index).map(|a| &a.rdata))
                {
                    *slot = true;
                    plan.serials.insert(at, soa.serial);
                }
                continue;
            }
            if let Some(slot) = plan.gone.get_mut(at) {
                *slot = true;
            }
        }
        for (index, record) in change.added.iter().enumerate() {
            if taken.get(index).copied().unwrap_or(true) {
                continue;
            }
            if let Some(at) = holding.get_mut(&identity(record)).and_then(Vec::pop) {
                plan.marks.insert(at, plan.time_of(record));
                if let Some(slot) = taken.get_mut(index) {
                    *slot = true;
                }
            }
        }
        let left = change
            .added
            .iter()
            .zip(&taken)
            .filter(|(_, taken)| !**taken)
            .map(|(record, _)| record);
        plan.added = self.places(left);
        for (at, record) in turned_on {
            plan.added.entry(Some(at)).or_default().push(record);
        }
        for (at, record) in off_at {
            plan.off.entry(at).or_default().push(record);
        }
        for record in off_added.into_iter().flatten() {
            plan.off
                .entry(self.last_of(&record.name))
                .or_default()
                .push(record);
        }
        Ok(plan)
    }

    /// Whether the entry at `at` is one line with no parenthesis, which the mark `;off ` can
    /// turn off in place: an `;off` line is one line, and the reader reads its record alone.
    fn one_line(&self, at: usize) -> bool {
        self.entries
            .get(at)
            .and_then(|entry| self.text.get(entry.span.clone()))
            .is_some_and(|line| {
                let line = line.trim_end_matches(['\r', '\n']);
                !line.contains(['\n', '(', ')'])
            })
    }

    /// The last entry of `owner`, in any case and of any kind, or `None` where the text holds none.
    fn last_of(&self, owner: &Name<'_>) -> Option<usize> {
        let owner = owner_key(owner);
        self.entries
            .iter()
            .rposition(|entry| owner_key(entry.held.owner()) == owner)
    }

    /// The added SOA that `removed` becomes with another serial alone: the same owner as written,
    /// the same lifetime, and every other field the same in its bytes, the case of a name included.
    fn serial_of(removed: &Record<'_>, added: &[Record<'static>], taken: &[bool]) -> Option<usize> {
        let RData::Soa(before) = &removed.rdata else {
            return None;
        };
        added.iter().zip(taken).position(|(record, taken)| {
            let RData::Soa(after) = &record.rdata else {
                return false;
            };
            let same = RData::Soa(Soa {
                serial: before.serial,
                ..after.clone()
            });
            let wire = |rdata: &RData<'_>| {
                let mut bytes = Vec::new();
                rdata.write(&mut bytes);
                bytes
            };
            !taken
                && record.name.eq_exact(&removed.name)
                && record.ttl == removed.ttl
                && after.serial != before.serial
                && wire(&same) == wire(&removed.rdata)
        })
    }

    /// The added records by the entry they go after, or `None` for the end of the text.
    fn places<'c>(
        &self,
        added: impl Iterator<Item = &'c Record<'static>>,
    ) -> HashMap<Option<usize>, Vec<&'c Record<'static>>> {
        let mut by_type: HashMap<(Vec<u8>, Option<u16>), usize> = HashMap::new();
        let mut by_owner: HashMap<Vec<u8>, usize> = HashMap::new();
        for (at, entry) in self.entries.iter().enumerate() {
            let owner = owner_key(entry.held.owner());
            let rtype = match &entry.held {
                Held::Record(record) => Some(record.record_type().value()),
                Held::Aname(_) => None,
                // An added record goes beside the served records, as it did before the document
                // held `;off` lines.
                Held::Off(_) => continue,
            };
            by_type.insert((owner.clone(), rtype), at);
            by_owner.insert(owner, at);
        }
        let mut places: HashMap<Option<usize>, Vec<&'c Record<'static>>> = HashMap::new();
        for record in added {
            let owner = owner_key(&record.name);
            let rtype = Some(record.record_type().value());
            let at = by_type
                .get(&(owner.clone(), rtype))
                .or_else(|| by_owner.get(&owner))
                .copied();
            places.entry(at).or_default().push(record);
        }
        places
    }

    /// The text of `span`, which the reader cut out of this text.
    fn slice(&self, span: Range<usize>) -> Result<&str, Rewrite> {
        self.text.get(span).ok_or(Rewrite::Canonical)
    }
}

/// The key by which [`Document::carried`] holds the notes of `record`: its identity, and for a SOA
/// its owner and type alone. The zone carries the comment of its SOA to each new SOA, whose serial
/// gives it another identity, so a SOA written anew by rule 3 keeps the comment of the line that
/// went (ADR-334 point 1, review NW-002).
fn carried_key(record: &Record<'_>) -> RecordKey {
    match record.record_type() {
        dns_proto::RecordType::SOA => (
            crate::key_of(&record.name),
            record.record_type(),
            Vec::new(),
        ),
        _ => record_key(record),
    }
}

/// Write `owner` relative to `origin` in front of an entry that took its owner from the line above,
/// whose first line starts with a space or a tab.
fn write_owner(out: &mut String, owner: &Name<'_>, origin: &Name<'_>) -> Result<(), Rewrite> {
    crate::export::relative(out, owner, origin).map_err(|_| Rewrite::Canonical)
}

/// `text` with the backslash of each escape of a CR right before an LF written as `\013`, and every
/// other byte as it was (ADR-174, review ECP-001). The CR stays as the blank of the CRLF line end,
/// and the word keeps byte 13, so the text reads as the same records. The server then writes no
/// text that a new text is refused for: neither the lines that it keeps nor a line that its own
/// rewrite makes so, as where a mark goes after a word that ends in an escaped CR.
fn with_crlf_escapes_written(text: String) -> String {
    let mut escapes = crate::master::crlf_escapes(&text).peekable();
    if escapes.peek().is_none() {
        return text;
    }
    let mut out = String::with_capacity(text.len() + 3);
    let mut from = 0;
    for escape in escapes {
        // The byte of an escape is a backslash, one byte of ASCII, so each cut is on a char boundary.
        out.push_str(text.get(from..escape.at).unwrap_or_default());
        out.push_str("\\013");
        from = escape.at + 1;
    }
    out.push_str(text.get(from..).unwrap_or_default());
    out
}

/// Whether `text` ends in a backslash that no backslash before it escapes, with no line end after
/// it. The reader takes it as the end of a word, and a line end written after it would be escaped.
fn ends_in_escape(text: &str) -> bool {
    let escapes = text.bytes().rev().take_while(|byte| *byte == b'\\').count();
    escapes % 2 == 1
}

/// One added record on a line of its own, which ends in `line_end`: `mark`, which is `;off ` for a
/// record turned off and empty for any other, the owner relative to `origin`, the lifetime, the
/// class and the type, then the data as the export writes it, and `end`, its marks and its comment
/// (rules 5 and 11).
fn write_record(
    out: &mut String,
    record: &Record<'_>,
    origin: &Name<'_>,
    line_end: &str,
    mark: &str,
    end: &str,
) -> Result<(), Rewrite> {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push_str(line_end);
    }
    let mut line = || -> core::fmt::Result {
        out.push_str(mark);
        crate::export::relative(out, &record.name, origin)?;
        let (ttl, rtype) = (record.ttl.seconds(), record.record_type());
        write!(out, " {ttl} IN {rtype} ")?;
        crate::export::write_data(out, record)?;
        out.push_str(end);
        out.push_str(line_end);
        Ok(())
    };
    line().map_err(|_| Rewrite::Canonical)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::Change;
    use crate::master::{File, Files, read_document};
    use dns_proto::Name;

    fn apex() -> Name<'static> {
        Name::from_text("home.arpa").unwrap()
    }

    fn read(text: &str) -> (File, Document) {
        read_document(&Files::one(text), &apex()).unwrap()
    }

    /// The text of each entry, whether it wrote its owner, and the type it holds, or `ANAME`.
    fn spans(document: &Document) -> Vec<(&str, bool, String)> {
        let held = |held: &Held| match held {
            Held::Record(record) => record.record_type().to_string(),
            Held::Aname(_) => String::from("ANAME"),
            Held::Off(record) => format!("off {}", record.record_type()),
        };
        let text = |entry: &Entry| document.text.get(entry.span.clone()).unwrap();
        let entries = document.entries.iter();
        entries
            .map(|entry| (text(entry), entry.owner_written, held(&entry.held)))
            .collect()
    }

    /// Each entry spans the whole lines of its record: from the start of its first line, its
    /// indent included, to its line end, a comment on its last line included. A comment or a blank
    /// line of its own, and a directive, is no entry. Parentheses join lines into one entry, a `(`
    /// on a line before the first word included, and the last line of the text is an entry with no
    /// line end.
    #[test]
    fn each_entry_spans_the_lines_of_its_record() {
        let text = "; the zone\n$TTL 300\n@ IN SOA ns admin (\n  1 ; serial\n  3600 600 604800 300 )\n\
                    \n  IN NS ns.example.org. ; the server\nwww IN A 192.0.2.1\n; next\n\
                    \tIN AAAA 2001:db8::1\n(; open\nmail IN A 192.0.2.25 )\n\
                    $ORIGIN lab.home.arpa.\nnas 60 IN ANAME lb.example.net.\ntxt IN TXT \"a ; b ( c\"";
        let (_, document) = read(text);
        let soa = "@ IN SOA ns admin (\n  1 ; serial\n  3600 600 604800 300 )\n";
        let expected = [
            (soa, true, "SOA"),
            ("  IN NS ns.example.org. ; the server\n", false, "NS"),
            ("www IN A 192.0.2.1\n", true, "A"),
            ("\tIN AAAA 2001:db8::1\n", false, "AAAA"),
            ("(; open\nmail IN A 192.0.2.25 )\n", true, "A"),
            ("nas 60 IN ANAME lb.example.net.\n", true, "ANAME"),
            ("txt IN TXT \"a ; b ( c\"", true, "TXT"),
        ];
        let expected = expected.map(|(span, written, held)| (span, written, String::from(held)));
        assert_eq!(spans(&document), expected);
        let origins: Vec<String> = document
            .entries
            .iter()
            .map(|entry| entry.origin.to_string())
            .collect();
        let (home, lab) = ("home.arpa.", "lab.home.arpa.");
        assert_eq!(origins, [home, home, home, home, home, lab, lab]);
        assert!(!document.includes);
    }

    /// Hold the document of `text` to the text. The spans go up through the text without overlap,
    /// each from the start of a line to the end of one. The text with every span taken out holds no
    /// record, so no record sits outside its entry. And the text of each span, read alone against
    /// the origin of its entry, with its owner written in front where it took one, holds the one
    /// record or ANAME of its entry, its owner in the same case.
    fn hold(text: &str) {
        let (file, document) = read(text);
        assert_eq!(
            document.entries.len(),
            file.records.len() + file.anames.len() + file.off.len(),
            "{text:?}"
        );
        let mut outside = String::new();
        let mut after = 0;
        for entry in &document.entries {
            let Range { start, end } = entry.span.clone();
            assert!(after <= start && start < end, "{text:?}: {start}..{end}");
            let bytes = text.as_bytes();
            assert!(
                start == 0 || bytes.get(start - 1) == Some(&b'\n'),
                "{text:?}"
            );
            assert!(
                end == text.len() || bytes.get(end - 1) == Some(&b'\n'),
                "{text:?}"
            );
            outside.push_str(text.get(after..start).unwrap());
            after = end;

            let (owner, ttl) = match &entry.held {
                Held::Record(record) | Held::Off(record) => (&record.name, record.ttl),
                Held::Aname(aname) => (&aname.owner, aname.ttl),
            };
            let written = match entry.owner_written {
                true => String::new(),
                false => format!("{owner} "),
            };
            let span = text.get(start..end).unwrap();
            let alone = format!(
                "$ORIGIN {}\n$TTL {}\n{written}{span}",
                entry.origin,
                ttl.seconds()
            );
            let (one, _) = read(&alone);
            let got = match &entry.held {
                Held::Record(_) => format!("{:?}", one.records),
                Held::Aname(_) => format!("{:?}", one.anames),
                Held::Off(_) => format!("{:?}", one.off),
            };
            let want = match &entry.held {
                Held::Record(record) | Held::Off(record) => format!("{:?}", [record]),
                Held::Aname(aname) => format!("{:?}", [aname]),
            };
            assert_eq!(got, want, "{alone:?}");
        }
        outside.push_str(text.get(after..).unwrap());
        let (left, _) = read(&outside);
        let left = (left.records.len(), left.anames.len(), left.off.len());
        assert_eq!(left, (0, 0, 0), "{outside:?}");
    }

    /// Texts written by hand, each with a layout that a span can miss.
    #[test]
    fn the_entries_hold_every_record_of_the_text() {
        let texts = [
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
            "$TTL 300\r\n@ IN SOA ns admin 1 3600 600 604800 300\r\n IN NS ns\r\nns IN A 192.0.2.1\r\n",
            "@ 300 IN SOA ns admin 1 3600 600 604800 300\n\n; a comment\n IN NS ns\n IN MX 10 mail\n\
             mail IN A 192.0.2.25\n IN AAAA 2001:db8::25\n$ORIGIN lab.home.arpa.\n@ IN TXT \"x\"\n",
            "$TTL 1h\n@ IN SOA ns admin ( 1 ; one\n 3600 ; two\n 600 604800 300 )\n@ IN NS ns\n\
             www IN ANAME lb.example.net.\n IN ANAME lb.example.org.\nns IN A 192.0.2.1",
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n(\nwww IN A 192.0.2.1 )\n\
             ( ; note\n IN AAAA 2001:db8::1 )\n",
            "$TTL 300\r\n@ IN SOA ns admin 1 3600 600 604800 300\r\nwww IN A 192.0.2.1\r\n\
             (\r\n IN AAAA 2001:db8::1 )\r\n",
            "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\n;off www IN A 192.0.2.9\n\
             \t;off www 60 IN TXT \"a ; b\" ; note\r\nwww IN A 192.0.2.1\n;off x IN A 192.0.2.2",
        ];
        for text in texts {
            hold(text);
        }
    }

    /// The next number of a small generator, so a test of many layouts runs the same every time.
    fn next(state: &mut u64) -> usize {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(*state >> 33).unwrap_or(0)
    }

    /// One text of the generator: a `$TTL`, a SOA, and up to seven records.
    fn layout(seed: u64) -> String {
        layout_of(seed).0
    }

    /// One text of the generator, and each record it holds as a line of its own with its owner
    /// absolute and its lifetime stated, as the reader of 6184ce7 reads the text, or as BIND
    /// reads it where that reader refused it.
    ///
    /// The SOA stands on one line, over three with the serial on a line of its own, or after an NS
    /// line whose owner it takes. Each record writes its owner or takes the one above, states its
    /// lifetime or not, and holds an address, a quoted string with `;` and `(` inside, or an MX. A
    /// `(` stands before the owner, on its own line or on the line of the owner, after the class,
    /// or nowhere, with a comment inside it or not, or alone on an indented line before the rest of
    /// an entry that takes the owner above. The lines end in LF or CRLF, and the last one has a
    /// line end or not.
    ///
    /// A blank or a CR after a `(` at the start of its line marks the entry indented, apart from a
    /// first word that can be no lifetime, class or type, which is the owner, as BIND reads it
    /// (`04-zone-files.md`). The reader of 6184ce7 refused such an entry with a written owner.
    fn layout_of(seed: u64) -> (String, Vec<String>) {
        let mut state = seed;
        let mut pick = |count: usize| next(&mut state) % count;
        let eol = ["\n", "\r\n"][pick(2)];
        let soa = "ns admin 1 3600 600 604800 300";
        let mut lines = vec![format!("home.arpa. 300 IN SOA {soa}")];
        let mut text = format!("$TTL 300{eol}");
        match pick(3) {
            0 => text.push_str(&format!("@ IN SOA {soa}{eol}")),
            1 => text.push_str(&format!(
                "@ IN SOA ns admin ({eol} 1 ; serial{eol} 3600 600 604800 300 ){eol}"
            )),
            _ => {
                text.push_str(&format!("@ IN NS ns{eol} IN SOA {soa}{eol}"));
                lines.insert(0, String::from("home.arpa. 300 IN NS ns"));
            }
        }
        let mut owner_now = String::from("home.arpa.");
        for at in 0..=pick(7) {
            let mut owner = match pick(3) {
                0 => String::new(),
                1 => String::from("www"),
                _ => format!("h{at}"),
            };
            let ttl = ["", "60 "][pick(2)];
            let data = match pick(3) {
                0 => format!("A 192.0.2.{at}"),
                1 => format!("TXT \"a;b({at}\""),
                _ => format!("MX 10 mail{at}"),
            };
            let note = ["", "; note", " ; note"][pick(3)];
            let place = pick(5);
            if place == 3 {
                owner.clear();
            }
            if !owner.is_empty() {
                owner_now = format!("{owner}.home.arpa.");
            }
            let written = match owner.is_empty() {
                true => String::from(" "),
                false => format!("{owner} "),
            };
            let entry = match place {
                0 => format!("({note}{eol}{written}{ttl}IN {data} ){eol}"),
                1 => format!("{written}{ttl}IN ({note}{eol} {data} ){eol}"),
                // An indented `(` marks the entry indented, whatever the next line starts with.
                3 => format!(" ({note}{eol}{ttl}IN {data} ){eol}"),
                4 => format!("( {written}{ttl}IN {data} ){eol}"),
                _ => format!("{written}{ttl}IN {data}{eol}"),
            };
            text.push_str(&entry);
            let seconds = if ttl.is_empty() { "300" } else { "60" };
            lines.push(format!("{owner_now} {seconds} IN {data}"));
        }
        if pick(2) == 0 {
            text.truncate(text.trim_end_matches(['\r', '\n']).len());
        }
        (text, lines)
    }

    /// The same rules over 300 layouts of the generator, which hold each layout it can make.
    #[test]
    fn the_entries_hold_every_record_of_each_layout() {
        let layouts: Vec<String> = (0..300).map(layout).collect();
        for text in &layouts {
            hold(text);
        }
        let made = |part: &str| layouts.iter().any(|text| text.contains(part));
        let parts = [
            "(\n",
            "(\r\n ",
            "( ; note\n ",
            "(; note\n",
            "IN (\r\n",
            "\r\n ",
            "\n ",
            "TXT \"a;b(",
            " 1 ; serial",
            " IN SOA",
            " (\nIN ",
            " (; note\r\n",
            "( ; note\nwww ",
            "(\r\nh",
            "( www ",
            "(  IN ",
        ];
        for part in parts {
            assert!(made(part), "no layout holds {part:?}");
        }
        assert!(layouts.iter().any(|text| !text.ends_with('\n')));
    }

    /// The reader of the records gives each layout the records that the generator wrote, as the
    /// reader of 6184ce7 read them, and as BIND reads the layouts that reader refused: a written
    /// owner after a `(` at the start of its line and a blank. The document changes nothing of
    /// what it reads.
    #[test]
    fn each_layout_reads_as_it_did_before() {
        for seed in 0..300 {
            let (text, lines) = layout_of(seed);
            let got = crate::master::read_files(&Files::one(&text), &apex()).unwrap();
            let written = format!("$TTL 300\n{}\n", lines.join("\n"));
            let expected = crate::master::read_files(&Files::one(&written), &apex()).unwrap();
            let (got_records, expected_records) = (&got.records, &expected.records);
            assert_eq!(
                format!("{got_records:?}"),
                format!("{expected_records:?}"),
                "{text:?}"
            );
            let (kept, _) = read(&text);
            assert_eq!(kept, got, "{text:?}");
        }
    }

    /// The document is the text of the start. An entry of a file that `$INCLUDE` reads is no
    /// entry of it, and the document says the text includes one.
    #[test]
    fn an_include_leaves_its_records_out_of_the_document() {
        let start =
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n$INCLUDE a.zone\n@ IN NS ns\n";
        let mut files = Files::one(start);
        files.insert("a.zone", "ns IN A 192.0.2.1\n");
        let (file, document) = read_document(&files, &apex()).unwrap();
        assert_eq!(file.records.len(), 3);
        let types: Vec<String> = spans(&document)
            .into_iter()
            .map(|(_, _, held)| held)
            .collect();
        assert_eq!(types, ["SOA", "NS"]);
        assert!(document.includes);
        assert_eq!(document.text, start);
    }

    /// The text of `text` with `change` applied.
    fn applied(text: &str, change: Change) -> Result<String, Rewrite> {
        read(text).1.apply(&change)
    }

    /// The one record of `line`, read in a zone at home.arpa with `$TTL 300`.
    fn record(line: &str) -> Record<'static> {
        let (mut file, _) = read(&format!("$TTL 300\n{line}\n"));
        assert_eq!(file.records.len(), 1, "{line}");
        file.records.remove(0)
    }

    fn removing(lines: &[&str]) -> Change {
        Change {
            removed: lines.iter().map(|line| record(line)).collect(),
            added: Vec::new(),
            ..Change::default()
        }
    }

    fn adding(lines: &[&str]) -> Change {
        Change {
            removed: Vec::new(),
            added: lines.iter().map(|line| record(line)).collect(),
            ..Change::default()
        }
    }

    const HEAD: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n  IN NS ns\n";

    /// The comment of each entry, as the text of its span and the blanks before it.
    fn comments(document: &Document) -> Vec<Option<(&str, &str)>> {
        document
            .entries
            .iter()
            .map(|entry| {
                let comment = entry.words.comment.as_ref()?;
                Some((
                    &document.text[comment.span.clone()],
                    &document.text[comment.after_words..comment.span.start],
                ))
            })
            .collect()
    }

    /// The comment of an entry is the one on the line where it ends, from its `;` to the line
    /// end with no CR, and the blanks before it start after the last word, also after a word that
    /// ends in an escaped blank. A comment inside parentheses or on a line of its own is none of
    /// an entry. An `;off` line keeps its comment by its bytes in the text.
    #[test]
    fn an_entry_holds_the_comment_of_its_last_line() {
        for (text, expected) in [
            ("a IN A 192.0.2.1\n", vec![None]),
            ("a IN A 192.0.2.1 ; hi\n", vec![Some(("; hi", " "))]),
            ("a IN A 192.0.2.1;hi", vec![Some((";hi", ""))]),
            ("a IN A 192.0.2.1 \t; hi\r\n", vec![Some(("; hi", " \t"))]),
            (
                "; above\na IN TXT ( \"x\" ; inside\n \"y\" ) ; last\n; below\n",
                vec![Some(("; last", " "))],
            ),
            ("a IN TXT ( \"x\" ; inside\n \"y\" )\n", vec![None]),
            (
                "a IN TXT ( \"x\" )  ; after\n",
                vec![Some(("; after", "  "))],
            ),
            ("a IN TXT x\\  ; escaped\n", vec![Some(("; escaped", " "))]),
            ("a IN TXT x\\ ;escaped\n", vec![Some((";escaped", ""))]),
            (
                "a IN A 192.0.2.1\n;off b IN A 192.0.2.2  ; was b\n  ;off c IN A 192.0.2.3\n",
                vec![None, Some(("; was b", "  ")), None],
            ),
        ] {
            let (_, document) = read(&format!("$TTL 300\n{text}"));
            assert_eq!(comments(&document), expected, "{text:?}");
        }
    }

    /// The mark of an entry is the bytes from the `;` of its comment to the end of its time, and
    /// the comment keeps the rest after it.
    #[test]
    fn an_entry_holds_its_mark() {
        let text = "$TTL 300\na IN A 192.0.2.1 ;refreshed=2026-10-21T12:00:00Z lease\r\n\
                    b IN A 192.0.2.2 ; no mark\n";
        let (_, document) = read(text);
        let marks: Vec<Option<(&str, u64)>> = document
            .entries
            .iter()
            .map(|entry| {
                let mark = entry.words.comment.as_ref()?.mark.as_ref()?;
                Some((&document.text[mark.span.clone()], mark.time.get()))
            })
            .collect();
        assert_eq!(
            marks,
            vec![
                Some((";refreshed=2026-10-21T12:00:00Z", 1_792_584_000)),
                None
            ]
        );
        assert_eq!(
            comments(&document),
            vec![
                Some((";refreshed=2026-10-21T12:00:00Z lease", " ")),
                Some(("; no mark", " "))
            ]
        );
    }

    /// Rule 9 with a mark. A record turned off in place loses its `;refreshed=` mark, because a
    /// record turned off has no time and the reader refuses a mark on an `;off` line. A comment
    /// that holds the mark alone goes with the blanks before it, back to the end of the last word,
    /// so a word that ends in an escaped blank keeps it. Otherwise the `;` and the rest of the
    /// comment stay. The text reads back with the record turned off (ADR-156).
    #[test]
    fn a_record_turned_off_loses_its_mark() {
        let mark = ";refreshed=2026-10-21T12:00:00Z";
        let address = "www IN A 192.0.2.1";
        let escaped = "www IN TXT x\\ ";
        let tab = "www IN TXT x\\\t";
        for (line, plain, written) in [
            (
                format!("{address} {mark}\n"),
                address,
                ";off www IN A 192.0.2.1\n",
            ),
            (
                format!("{address}{mark}\n"),
                address,
                ";off www IN A 192.0.2.1\n",
            ),
            (
                format!("{address} \t{mark} \t\r\n"),
                address,
                ";off www IN A 192.0.2.1\r\n",
            ),
            (
                format!("{address} {mark}"),
                address,
                ";off www IN A 192.0.2.1",
            ),
            (
                format!("{address} {mark} the printer\n"),
                address,
                ";off www IN A 192.0.2.1 ; the printer\n",
            ),
            (
                format!("{address} {mark}\tthe printer\r\n"),
                address,
                ";off www IN A 192.0.2.1 ;\tthe printer\r\n",
            ),
            (
                format!("{escaped}{mark}\n"),
                escaped,
                ";off www IN TXT x\\ \n",
            ),
            (
                format!("{escaped} {mark}\n"),
                escaped,
                ";off www IN TXT x\\ \n",
            ),
            (format!("{tab}{mark}\n"), tab, ";off www IN TXT x\\\t\n"),
            (format!("{escaped}{mark}"), escaped, ";off www IN TXT x\\ "),
        ] {
            let turned = record(plain);
            let off = Change {
                removed: vec![turned.clone()],
                off_added: vec![turned.clone()],
                ..Change::default()
            };
            let text = format!("{HEAD}{line}");
            let result = applied(&text, off).unwrap();
            assert_eq!(result, format!("{HEAD}{written}"), "{line:?}");
            let (file, _) = read(&result);
            assert_eq!(file.off, vec![turned], "{result:?}");
            assert!(file.refreshed.is_empty(), "{result:?}");
        }
        // A record that keeps its place keeps its mark, byte for byte.
        let text = format!("{HEAD}www IN A 192.0.2.1 {mark}\nnas IN A 192.0.2.2\n");
        let result = applied(&text, removing(&["nas IN A 192.0.2.2"])).unwrap();
        assert_eq!(result, format!("{HEAD}www IN A 192.0.2.1 {mark}\n"));
    }

    /// Rule 9. A record turned off becomes an `;off` line in its place, and the entry below that
    /// took its owner gets it written. A record turned on takes the place of its `;off` line. A
    /// record deleted while off loses its line. A record added off goes after the last entry of
    /// its owner, or at the end of the text. Each text reads back with the records and the records
    /// turned off of the change (`07-zone-types.md`).
    #[test]
    fn a_record_turned_off_or_on_keeps_its_place() {
        // `old` has an entry after its `;off` line, so a record turned on that went beside its
        // owner would go there.
        let text = format!(
            "{HEAD}www 60 IN A 192.0.2.1\n  IN AAAA 2001:db8::1\n;off old 60 IN A 192.0.2.9\n\
             mail IN A 192.0.2.25\nold IN TXT \"kept\"\n"
        );
        let www = record("www 60 IN A 192.0.2.1");
        let old = record("old 60 IN A 192.0.2.9");
        let extra = record("mail 300 IN A 192.0.2.26");
        let ftp = record("ftp 300 IN A 192.0.2.21");
        let cases = [
            (
                Change {
                    removed: vec![www.clone()],
                    off_added: vec![www.clone()],
                    ..Change::default()
                },
                ";off www 60 IN A 192.0.2.1\nwww  IN AAAA 2001:db8::1\n;off old 60 IN A 192.0.2.9\n\
                 mail IN A 192.0.2.25\nold IN TXT \"kept\"\n",
            ),
            (
                Change {
                    added: vec![old.clone()],
                    off_removed: vec![old.clone()],
                    ..Change::default()
                },
                "www 60 IN A 192.0.2.1\n  IN AAAA 2001:db8::1\nold 60 IN A 192.0.2.9\n\
                 mail IN A 192.0.2.25\nold IN TXT \"kept\"\n",
            ),
            (
                Change {
                    off_removed: vec![old.clone()],
                    ..Change::default()
                },
                "www 60 IN A 192.0.2.1\n  IN AAAA 2001:db8::1\nmail IN A 192.0.2.25\n\
                 old IN TXT \"kept\"\n",
            ),
            (
                Change {
                    off_added: vec![extra.clone(), ftp.clone()],
                    ..Change::default()
                },
                "www 60 IN A 192.0.2.1\n  IN AAAA 2001:db8::1\n;off old 60 IN A 192.0.2.9\n\
                 mail IN A 192.0.2.25\n;off mail 300 IN A 192.0.2.26\nold IN TXT \"kept\"\n\
                 ;off ftp 300 IN A 192.0.2.21\n",
            ),
        ];
        let (file, _) = read(&text);
        let ids = |records: &[Record<'static>]| {
            let mut ids: Vec<Identity> = records.iter().map(identity).collect();
            ids.sort();
            ids
        };
        for (change, body) in cases {
            let written = applied(&text, change.clone()).unwrap();
            assert_eq!(written, format!("{HEAD}{body}"), "{change:?}");
            let (read_back, _) = read(&written);
            let gone =
                |from: &[Record<'static>], less: &[Record<'static>], more: &[Record<'static>]| {
                    let less = ids(less);
                    let mut out: Vec<Record<'static>> = from
                        .iter()
                        .filter(|record| !less.contains(&identity(record)))
                        .cloned()
                        .collect();
                    out.extend(more.iter().cloned());
                    ids(&out)
                };
            assert_eq!(
                ids(&read_back.records),
                gone(&file.records, &change.removed, &change.added),
                "{written}"
            );
            assert_eq!(
                ids(&read_back.off),
                gone(&file.off, &change.off_removed, &change.off_added),
                "{written}"
            );
        }
        // An `;off` line that no entry holds does not map.
        assert_eq!(
            applied(
                &text,
                Change {
                    off_removed: vec![record("old 61 IN A 192.0.2.9")],
                    ..Change::default()
                }
            ),
            Err(Rewrite::Canonical)
        );
    }

    /// Rule 9 in place. A record turned off that is the record of the list as written, on one line
    /// with no parenthesis, takes the mark at the start of its line and keeps its comment and its
    /// lifetime from `$TTL`. One that took its owner from the line above gets it after the mark,
    /// and the line below it gets its owner written. A record turned on loses the mark and keeps its
    /// comment. A record turned on in another case or with another lifetime, and an entry in
    /// parentheses, are written as a line of their own, which keeps the comment of the line that
    /// went, as the replay keeps the notes of the record (rule 11). Review found every line
    /// rewritten, so its comment went (OF1-002). Break: carry no notes in `Document::carried`.
    #[test]
    fn a_record_turned_off_or_on_keeps_its_line() {
        let text = format!(
            "{HEAD}www IN A 192.0.2.1 ; the printer\n  IN AAAA 2001:db8::1 ; its v6\n\
             ;off old IN A 192.0.2.9 ; the old one\nmail IN A ( 192.0.2.25 ) ; paren\n"
        );
        let www = record("www IN A 192.0.2.1");
        let aaaa = record("www IN AAAA 2001:db8::1");
        let old = record("old IN A 192.0.2.9");
        let mail = record("mail IN A 192.0.2.25");
        let longer = record("OLD 61 IN A 192.0.2.9");
        let cases = [
            (
                Change {
                    removed: vec![www.clone()],
                    off_added: vec![www],
                    ..Change::default()
                },
                ";off www IN A 192.0.2.1 ; the printer\nwww  IN AAAA 2001:db8::1 ; its v6\n\
                 ;off old IN A 192.0.2.9 ; the old one\nmail IN A ( 192.0.2.25 ) ; paren\n",
            ),
            (
                Change {
                    removed: vec![aaaa.clone()],
                    off_added: vec![aaaa],
                    ..Change::default()
                },
                "www IN A 192.0.2.1 ; the printer\n;off www  IN AAAA 2001:db8::1 ; its v6\n\
                 ;off old IN A 192.0.2.9 ; the old one\nmail IN A ( 192.0.2.25 ) ; paren\n",
            ),
            (
                Change {
                    added: vec![old.clone()],
                    off_removed: vec![old.clone()],
                    ..Change::default()
                },
                "www IN A 192.0.2.1 ; the printer\n  IN AAAA 2001:db8::1 ; its v6\n\
                 old IN A 192.0.2.9 ; the old one\nmail IN A ( 192.0.2.25 ) ; paren\n",
            ),
            (
                Change {
                    added: vec![longer],
                    off_removed: vec![old],
                    ..Change::default()
                },
                "www IN A 192.0.2.1 ; the printer\n  IN AAAA 2001:db8::1 ; its v6\n\
                 OLD 61 IN A 192.0.2.9 ; the old one\nmail IN A ( 192.0.2.25 ) ; paren\n",
            ),
            (
                Change {
                    removed: vec![mail.clone()],
                    off_added: vec![mail],
                    ..Change::default()
                },
                "www IN A 192.0.2.1 ; the printer\n  IN AAAA 2001:db8::1 ; its v6\n\
                 ;off old IN A 192.0.2.9 ; the old one\n;off mail 300 IN A 192.0.2.25 ; paren\n",
            ),
        ];
        let ids = |records: &[Record<'static>]| {
            let mut ids: Vec<Identity> = records.iter().map(identity).collect();
            ids.sort();
            ids
        };
        for (change, body) in cases {
            let written = applied(&text, change.clone()).unwrap();
            assert_eq!(written, format!("{HEAD}{body}"), "{change:?}");
            let (before, _) = read(&text);
            let (after, _) = read(&written);
            let moved =
                |from: &[Record<'static>], less: &[Record<'static>], more: &[Record<'static>]| {
                    let less = ids(less);
                    let mut out: Vec<Record<'static>> = from
                        .iter()
                        .filter(|record| !less.contains(&identity(record)))
                        .cloned()
                        .collect();
                    out.extend(more.iter().cloned());
                    ids(&out)
                };
            assert_eq!(
                ids(&after.records),
                moved(&before.records, &change.removed, &change.added)
            );
            assert_eq!(
                ids(&after.off),
                moved(&before.off, &change.off_removed, &change.off_added)
            );
        }
        // A mark after blanks goes with the blanks, or the line would take the owner above it.
        let indented = format!("{HEAD}www IN A 192.0.2.1\n  ;off old IN A 192.0.2.9 ; kept\n");
        let old = record("old IN A 192.0.2.9");
        let change = Change {
            added: vec![old.clone()],
            off_removed: vec![old],
            ..Change::default()
        };
        assert_eq!(
            applied(&indented, change),
            Ok(format!(
                "{HEAD}www IN A 192.0.2.1\nold IN A 192.0.2.9 ; kept\n"
            ))
        );
    }

    /// A removed record loses the lines of its entry, its comment on the same line included. A
    /// comment and a blank line of their own stay, and every other byte stays as it was.
    #[test]
    fn a_removed_record_leaves_the_rest_of_the_file() {
        let text = format!(
            "{HEAD}\n; the printer, on the second floor\nprinter IN A ( 192.0.2.11 ) ; old\n\
             www IN A 192.0.2.80\n"
        );
        let expected = format!("{HEAD}\n; the printer, on the second floor\nwww IN A 192.0.2.80\n");
        let change = removing(&["printer IN A 192.0.2.11"]);
        assert_eq!(applied(&text, change), Ok(expected));
    }

    /// Removing the first record of a name whose next entry starts with a space gives that entry
    /// the owner, relative to the origin in force there. The entry after it then takes the owner
    /// from it, and keeps its line. Removing both gives the third the owner.
    #[test]
    fn a_removed_owner_line_moves_its_owner_down() {
        let text = format!(
            "{HEAD}$ORIGIN lab.home.arpa.\nwww IN A 192.0.2.1\n IN AAAA 2001:db8::1\n\t\tIN TXT \"x\"\n"
        );
        let a = "www.lab IN A 192.0.2.1";
        let aaaa = "www.lab IN AAAA 2001:db8::1";
        let one =
            format!("{HEAD}$ORIGIN lab.home.arpa.\nwww IN AAAA 2001:db8::1\n\t\tIN TXT \"x\"\n");
        assert_eq!(applied(&text, removing(&[a])), Ok(one));
        let two = format!("{HEAD}$ORIGIN lab.home.arpa.\nwww\t\tIN TXT \"x\"\n");
        assert_eq!(applied(&text, removing(&[a, aaaa])), Ok(two));
        // The middle one taken out leaves the owner of the third where it was.
        let middle =
            format!("{HEAD}$ORIGIN lab.home.arpa.\nwww IN A 192.0.2.1\n\t\tIN TXT \"x\"\n");
        assert_eq!(applied(&text, removing(&[aaaa])), Ok(middle));
    }

    /// An added record goes after the last entry of its owner and type, else after the last entry
    /// of its owner, else at the end of the text, on a line end of its own. Its owner is relative
    /// to the origin in force there, or absolute where it is not below it. A type outside the text
    /// list goes in the generic form. An entry after it that took its owner in another case gets
    /// that owner written out.
    #[test]
    fn an_added_record_lands_beside_its_owner() {
        let text = format!(
            "{HEAD}WWW IN A 192.0.2.1\n IN AAAA 2001:db8::1\nmail IN MX 10 www\n\
             $ORIGIN lab.home.arpa.\nnas IN A 192.0.2.5\nprinter.home.arpa. IN A 192.0.2.11"
        );
        let change = adding(&[
            "www IN A 192.0.2.2",
            "mail IN TXT \"post\"",
            "nas.lab IN TYPE65280 \\# 2 ABCD",
            "printer IN AAAA 2001:db8::11",
            "new IN A 192.0.2.99",
        ]);
        let expected = format!(
            "{HEAD}WWW IN A 192.0.2.1\nwww 300 IN A 192.0.2.2\nWWW IN AAAA 2001:db8::1\n\
             mail IN MX 10 www\nmail 300 IN TXT \"post\"\n$ORIGIN lab.home.arpa.\n\
             nas IN A 192.0.2.5\nnas 300 IN TYPE65280 \\# 2 ABCD\n\
             printer.home.arpa. IN A 192.0.2.11\nprinter.home.arpa. 300 IN AAAA 2001:db8::11\n\
             new.home.arpa. 300 IN A 192.0.2.99\n"
        );
        assert_eq!(applied(&text, change), Ok(expected));
    }

    /// A change that does not map onto the text gives the canonical fallback: a removed record
    /// that no entry holds, and any change to a zone that `$INCLUDE` splits.
    #[test]
    fn a_change_that_does_not_map_falls_back_to_the_export() {
        let text = format!("{HEAD}www IN A 192.0.2.1\n");
        let change = removing(&["www IN A 192.0.2.2"]);
        assert_eq!(applied(&text, change), Err(Rewrite::Canonical));
        let mut files =
            Files::one("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n$INCLUDE a.zone\n");
        files.insert("a.zone", "@ IN NS ns\n");
        let (_, document) = read_document(&files, &apex()).unwrap();
        let change = adding(&["www IN A 192.0.2.1"]);
        assert_eq!(document.apply(&change), Err(Rewrite::Canonical));
    }

    /// The records of `text` as `Change` counts them, sorted.
    fn identities(text: &str) -> Vec<Identity> {
        let (file, _) = read(text);
        let mut all: Vec<Identity> = file.records.iter().map(identity).collect();
        all.sort();
        all
    }

    /// The changes that the property runs on the records of `file`: the removal of each record, an
    /// add at its owner, and both at once; a new lifetime of each set; and a new serial.
    fn changes_of(file: &File) -> Vec<Change> {
        let mut changes = Vec::new();
        for record in &file.records {
            let mut add = self::record("x 60 IN TXT \"added\"");
            add.name = record.name.clone();
            let one = |removed: bool, added: bool| Change {
                removed: removed.then(|| record.clone()).into_iter().collect(),
                added: added.then(|| add.clone()).into_iter().collect(),
                ..Change::default()
            };
            changes.extend([one(true, false), one(false, true), one(true, true)]);
        }
        // Each set by its owner as written and its type, in the order of the file.
        let mut sets: Vec<Vec<&Record<'static>>> = Vec::new();
        for record in &file.records {
            let same = |set: &&mut Vec<&Record<'static>>| {
                set.first().is_some_and(|first| {
                    first.name.eq_exact(&record.name) && first.record_type() == record.record_type()
                })
            };
            match sets.iter_mut().find(same) {
                Some(set) => set.push(record),
                None => sets.push(vec![record]),
            }
        }
        let retimed = |record: &Record<'static>| {
            let mut again = record.clone();
            again.ttl = Ttl::new(77).unwrap();
            again
        };
        for set in sets {
            changes.push(Change {
                removed: set.iter().map(|record| (*record).clone()).collect(),
                added: set.iter().map(|record| retimed(record)).collect(),
                ..Change::default()
            });
        }
        for record in &file.records {
            if let RData::Soa(soa) = &record.rdata {
                let mut again = record.clone();
                again.rdata = RData::Soa(Soa {
                    serial: soa.serial.wrapping_add(1),
                    ..soa.clone()
                });
                changes.push(Change {
                    removed: vec![record.clone()],
                    added: vec![again],
                    ..Change::default()
                });
            }
        }
        // Rule 9: each record but the SOA turned off, each record turned off turned on or
        // deleted, and a record added off at each owner.
        for record in &file.records {
            if record.record_type() == dns_proto::RecordType::SOA {
                continue;
            }
            let mut add = self::record("x 60 IN TXT \"added off\"");
            add.name = record.name.clone();
            changes.push(Change {
                removed: vec![record.clone()],
                off_added: vec![record.clone()],
                ..Change::default()
            });
            changes.push(Change {
                off_added: vec![add],
                ..Change::default()
            });
        }
        for record in &file.off {
            changes.push(Change {
                added: vec![record.clone()],
                off_removed: vec![record.clone()],
                ..Change::default()
            });
            changes.push(Change {
                off_removed: vec![record.clone()],
                ..Change::default()
            });
        }
        changes
    }

    /// The texts of the property: some by hand, and layouts of the generator with `$TTL` and
    /// without it, where the SOA states the first lifetime.
    fn rewrite_texts() -> Vec<String> {
        // A SOA in the generic form, which has no serial word.
        let soa = record("@ IN SOA ns admin 7 3600 600 604800 300");
        let mut wire = Vec::new();
        soa.rdata.write(&mut wire);
        let hex: String = wire.iter().map(|byte| format!("{byte:02X}")).collect();
        let generic = format!(
            "$TTL 300\n@ IN SOA \\# {} {hex}\n IN NS ns\nwww IN A 192.0.2.1\n",
            wire.len()
        );
        let mut texts = vec![
            generic,
            format!(
                "{HEAD}www IN A 192.0.2.1\n IN AAAA 2001:db8::1\n\n; c\n IN TXT \"x\"\nns IN A 192.0.2.53"
            ),
            format!(
                "{HEAD}$ORIGIN lab.home.arpa.\n@ IN A 192.0.2.1\n IN ANAME lb.example.net.\n\
                 nas 60 IN A 192.0.2.5\n IN A 192.0.2.6\n$ORIGIN home.arpa.\nx IN TXT \"y\"\n"
            ),
            String::from(
                "@ 300 IN SOA ns admin ( 1\n 3600 600 604800 300 )\n IN NS ns\n IN MX 10 mail\n\
                 mail 60 IN A 192.0.2.25\n IN AAAA 2001:db8::25\nnas IN A 192.0.2.5\n\
                 $TTL 30\nlate IN A 192.0.2.30\n",
            ),
            // `$TTL` after a lifetime that a record stated.
            String::from(
                "@ 300 IN SOA ns admin ( 1\n 3600 600 604800 300 )\n$TTL 1h\n IN NS ns\n\
                 IN MX 10 mail\nmail IN A 192.0.2.25\n",
            ),
            // No `$TTL`, and every record states its lifetime.
            String::from(
                "@ 300 IN SOA ns admin 1 3600 600 604800 300\n 300 IN NS ns\nwww 60 IN A 192.0.2.1\n",
            ),
            // No `$TTL`, and records that take the lifetime stated above them.
            String::from(
                "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\nwww 60 IN A 192.0.2.1\n\
                 \x20IN AAAA 2001:db8::1\nmail IN A 192.0.2.25\n",
            ),
            // Records turned off between the records of an owner, after the last one, and at the
            // end of the text (ADR-069).
            format!(
                "{HEAD}www IN A 192.0.2.1\n;off www IN A 192.0.2.9\nwww IN AAAA 2001:db8::1\n\
                 \x20IN TXT \"t\"\n;off old 60 IN TXT \"a ; b\"\nmail IN A 192.0.2.25\n\
                 ;off mail IN MX 10 mail\n"
            ),
            // No `$TTL`, and `;off` lines that take the lifetime stated above them, which a change
            // above them must write out (rule 7).
            String::from(
                "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\nwww 60 IN A 192.0.2.1\n\
                 ;off www IN AAAA 2001:db8::9\nmail 30 IN A 192.0.2.25\n;off mail IN TXT \"off\"\n\
                 nas IN A 192.0.2.5\n",
            ),
            // Words that end in an escaped blank before a comment and before the line end, which
            // a mark of rule 9 must not take away (ADR-156).
            format!("{HEAD}www IN TXT x\\ \nnas IN TXT a\\\t ; c\n"),
        ];
        for seed in 0..60 {
            let text = layout(seed);
            let without = text
                .replacen("$TTL 300", "", 1)
                .replacen("@ IN SOA", "@ 300 IN SOA", 1)
                .replacen("@ IN NS ns", "@ 300 IN NS ns", 1);
            texts.extend([text, without]);
        }
        texts
    }

    /// For each text and each change of [`changes_of`], the text that `apply` gives reads back as
    /// the changed zone: the records of the text, less the removed, with the added, and the same
    /// for the records turned off. The ANAMEs stay. The fuzz target `zone_rewrite` is to hold the
    /// same rule.
    #[test]
    fn the_applied_text_reads_back_as_the_changed_zone() {
        for text in &rewrite_texts() {
            let (file, document) = read(text);
            for change in changes_of(&file) {
                let result = document.apply(&change).unwrap();
                let mut expected = identities(text);
                for gone in &change.removed {
                    let at = expected
                        .iter()
                        .position(|one| *one == identity(gone))
                        .unwrap();
                    expected.remove(at);
                }
                expected.extend(change.added.iter().map(identity));
                expected.sort();
                assert_eq!(
                    identities(&result),
                    expected,
                    "{text:?}\n{change:?}\n{result}"
                );
                assert_eq!(read(&result).0.anames, file.anames, "{result}");
                let ids = |records: &[Record<'static>]| {
                    let mut ids: Vec<Identity> = records.iter().map(identity).collect();
                    ids.sort();
                    ids
                };
                let mut off = ids(&file.off);
                for gone in &change.off_removed {
                    let at = off.iter().position(|one| *one == identity(gone)).unwrap();
                    off.remove(at);
                }
                off.extend(change.off_added.iter().map(identity));
                off.sort();
                assert_eq!(ids(&read(&result).0.off), off, "{change:?}\n{result}");
                keeps_the_rest(&document, &change, &result);
                // A record turned off in place: the text before its entry is as it was, so its
                // `;off` line starts where its entry started.
                let plan = document.plan(&change).unwrap();
                for (at, entry) in document.entries.iter().enumerate() {
                    if plan.marked[at] && change.removed.len() == 1 {
                        assert!(
                            result[entry.span.start..].starts_with(MARK),
                            "{change:?}\n{result}"
                        );
                    }
                }
            }
        }
    }

    /// `text` with a `;refreshed=` mark on the last line of each entry of a served record but the
    /// SOA, right after the `;` of its comment or at the end of the line, and the times of the
    /// marks in the order of the text. Each time is another one, so a mark that names the wrong
    /// record shows.
    fn marked(text: &str) -> (String, Vec<u64>) {
        let (_, document) = read(text);
        let mut edits = Vec::new();
        let mut times = Vec::new();
        for entry in &document.entries {
            let Held::Record(record) = &entry.held else {
                continue;
            };
            if record.record_type() == dns_proto::RecordType::SOA {
                continue;
            }
            let time = 1 + 86_399 * 1_000 * u64::try_from(times.len()).unwrap();
            let mark = crate::civil::moment_text(time);
            times.push(time);
            match &entry.words.comment {
                Some(comment) => edits.push((comment.span.start + 1, format!("refreshed={mark} "))),
                None => {
                    let line = &text[entry.span.clone()];
                    let end = entry.span.start + line.trim_end_matches(['\r', '\n']).len();
                    edits.push((end, format!(" ;refreshed={mark}")));
                }
            }
        }
        let mut out = text.to_owned();
        for (at, mark) in edits.into_iter().rev() {
            out.insert_str(at, &mark);
        }
        (out, times)
    }

    /// A mark changes no record. Each text of the property, with a mark on every record that can
    /// hold one, reads as the text without the marks: the same records, ANAMEs and records turned
    /// off, with each mark the time of its own record. A change of nothing gives it back byte for
    /// byte, and every change of [`changes_of`] gives a text that reads, with the records and the
    /// records turned off that the same change gives the text without the marks (ADR-156).
    #[test]
    fn a_mark_changes_no_record() {
        for text in &rewrite_texts() {
            let (with, times) = marked(text);
            let (plain, plain_document) = read(text);
            let (file, document) = read(&with);
            assert_eq!(file.records, plain.records, "{with:?}");
            assert_eq!(file.anames, plain.anames, "{with:?}");
            assert_eq!(file.off, plain.off, "{with:?}");
            let served: Vec<usize> = (0..file.records.len())
                .filter(|&at| file.records[at].record_type() != dns_proto::RecordType::SOA)
                .collect();
            let expected: Vec<(usize, crate::Refreshed)> = served
                .into_iter()
                .zip(&times)
                .map(|(at, &time)| (at, crate::Refreshed::new(time).unwrap()))
                .collect();
            assert_eq!(file.refreshed, expected, "{with:?}");
            assert_eq!(
                document.apply(&Change::default()).as_deref(),
                Ok(with.as_str())
            );
            for change in changes_of(&plain) {
                let result = document.apply(&change).unwrap();
                let plain_result = plain_document.apply(&change).unwrap();
                assert_eq!(
                    identities(&result),
                    identities(&plain_result),
                    "{change:?}\n{result}"
                );
                let (after, _) = read(&result);
                let (plain_after, _) = read(&plain_result);
                assert_eq!(after.off, plain_after.off, "{change:?}\n{result}");
            }
        }
    }

    /// Hold that `result`, which `apply` gave for `change`, keeps the rest of the text: every byte
    /// between entries, and every entry that the plan does not name, in their order. An entry that
    /// rule 2 or rule 7 can write into keeps its text from the word after its owner. Where the
    /// change names no entry to remove and no record to add, as a new serial or lifetime, the
    /// text keeps its number of lines.
    fn keeps_the_rest(document: &Document, change: &Change, result: &str) {
        let plan = document.plan(change).unwrap();
        let text = document.text.as_str();
        let mut pieces: Vec<&str> = Vec::new();
        let mut cursor = 0;
        for (at, entry) in document.entries.iter().enumerate() {
            pieces.push(text.get(cursor..entry.span.start).unwrap());
            cursor = entry.span.end;
            let named = plan.gone.get(at).copied().unwrap_or(false)
                || plan.marked.get(at).copied().unwrap_or(false)
                || plan.unmarked.get(at).copied().unwrap_or(false)
                || plan.retimed.contains_key(&at)
                || plan.serials.contains_key(&at)
                || plan.marks.contains_key(&at);
            if named {
                continue;
            }
            let whole = entry.owner_written && entry.words.lifetime != Lifetime::Last;
            let from = if whole {
                entry.span.start
            } else {
                entry.words.after_owner
            };
            pieces.push(text.get(from..entry.span.end).unwrap());
        }
        pieces.push(text.get(cursor..).unwrap());
        let mut at = 0;
        for piece in pieces {
            let found = result.get(at..).and_then(|rest| rest.find(piece));
            let found = found.unwrap_or_else(|| panic!("{piece:?} is not in order in {result:?}"));
            at += found + piece.len();
        }
        let in_place =
            plan.gone.iter().all(|gone| !gone) && plan.added.is_empty() && plan.off.is_empty();
        if in_place {
            let lines = |text: &str| text.matches('\n').count();
            assert_eq!(lines(result), lines(text), "{result:?}");
        }
    }

    /// A removal that leaves an `;off` line right above an entry that took its owner writes the
    /// owner into that entry (rule 8), so the text still reads. An entry that the removal leaves
    /// below a record keeps taking its owner.
    #[test]
    fn a_removal_below_an_off_line_writes_the_owner_of_the_next_entry() {
        let text = format!(
            "{HEAD}www IN A 192.0.2.1\n;off www IN A 192.0.2.9\nwww IN AAAA 2001:db8::1\n\
             \x20IN TXT \"t\"\n IN MX 10 mail\n"
        );
        let (file, document) = read(&text);
        assert_eq!(file.off.len(), 1);
        let result = document.apply(&removing(&["www IN AAAA 2001:db8::1"]));
        let expected = format!(
            "{HEAD}www IN A 192.0.2.1\n;off www IN A 192.0.2.9\nwww IN TXT \"t\"\n IN MX 10 mail\n"
        );
        assert_eq!(result, Ok(expected.clone()));
        assert_eq!(read(&expected).0.off, file.off);
    }

    /// Without `$TTL`, an `;off` line that takes the lifetime stated above it gets that lifetime
    /// written out where a removal above it leaves another stated (rule 7), and it passes no
    /// lifetime on to the line below. Review found its lifetime moved by a checkpoint.
    #[test]
    fn an_off_line_keeps_its_inherited_lifetime() {
        let text = "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\n\
                    www 60 IN A 192.0.2.1\n;off www IN AAAA 2001:db8::9\nmail IN A 192.0.2.25\n";
        let (file, document) = read(text);
        let result = document.apply(&removing(&["www 60 IN A 192.0.2.1"]));
        let expected = "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\n\
                        ;off www 60 IN AAAA 2001:db8::9\nmail 60 IN A 192.0.2.25\n";
        assert_eq!(result.as_deref(), Ok(expected));
        assert_eq!(read(expected).0.off, file.off);
    }

    /// An ANAME written twice at one owner is two entries, and both lines stay where a change
    /// takes out the record above them. The first then names the owner, and the second still takes
    /// it. `Change` carries no ANAME, so no change removes one.
    #[test]
    fn an_aname_written_twice_is_two_entries() {
        let text = format!(
            "{HEAD}www IN TXT \"t\"\n IN ANAME lb.example.net.\n IN ANAME lb.example.net.\n"
        );
        let (file, document) = read(&text);
        let anames = spans(&document)
            .into_iter()
            .filter(|(_, _, held)| held == "ANAME");
        assert_eq!(anames.count(), 2);
        let result = document.apply(&removing(&["www IN TXT \"t\""]));
        let expected = format!("{HEAD}www IN ANAME lb.example.net.\n IN ANAME lb.example.net.\n");
        assert_eq!(result, Ok(expected.clone()));
        assert_eq!(read(&expected).0.anames, file.anames);
    }

    /// A text whose last byte is a backslash that escapes nothing reads as it always did, and a
    /// change to it gives the canonical fallback: a line end written after the backslash would join
    /// the next line to its word. Two backslashes at the end are one escaped backslash, and an add
    /// after them reads back.
    #[test]
    fn a_backslash_at_the_end_of_the_text_falls_back_to_the_export() {
        let text = format!("{HEAD}x IN TXT a\\");
        let (file, document) = read(&text);
        assert_eq!(file.records.len(), 3);
        let change = adding(&["y IN A 192.0.2.1"]);
        assert_eq!(document.apply(&change), Err(Rewrite::Canonical));
        let text = format!("{HEAD}x IN TXT a\\\\");
        let added = applied(&text, change).unwrap();
        assert_eq!(
            identities(&added).len(),
            identities(&text).len() + 1,
            "{added}"
        );
    }

    /// An added line ends as the lines of the text end: CRLF where the first line ends so, the line
    /// end that goes before a line added after a last line with none included.
    #[test]
    fn an_added_line_takes_the_line_end_of_the_text() {
        let text = "$TTL 300\r\n@ IN SOA ns admin 1 3600 600 604800 300\r\n IN NS ns\r\nwww IN A 192.0.2.1";
        let change = adding(&["@ IN TXT \"t\"", "www IN A 192.0.2.2"]);
        let result = applied(text, change).unwrap();
        let bare = result
            .char_indices()
            .filter(|(at, letter)| *letter == '\n' && !result[..*at].ends_with('\r'));
        assert_eq!(bare.count(), 0, "{result:?}");
        assert_eq!(result.matches("\r\n").count(), 6, "{result:?}");
        assert_eq!(identities(&result).len(), identities(text).len() + 2);
    }

    /// A new serial changes the serial word in place, inside its parentheses, and every other byte
    /// stays. A SOA with another refresh as well is a new SOA: its entry goes, and a line comes in
    /// its place, which the NS below still takes its owner from. So is a SOA with a server name in
    /// another case.
    #[test]
    fn a_new_serial_changes_its_word_in_place() {
        let text = "$TTL 300\n@ IN SOA ns admin ( 2024010101 ; serial\n 3600 600 604800 300 )\n\
                    \x20 IN NS ns\n";
        let before = record("@ IN SOA ns admin 2024010101 3600 600 604800 300");
        let after = record("@ IN SOA ns admin 2024010102 3600 600 604800 300");
        let change = Change {
            removed: vec![before.clone()],
            added: vec![after],
            ..Change::default()
        };
        let expected = "$TTL 300\n@ IN SOA ns admin ( 2024010102 ; serial\n 3600 600 604800 300 )\n\
                        \x20 IN NS ns\n";
        assert_eq!(applied(text, change), Ok(String::from(expected)));
        let other = record("@ IN SOA ns admin 2024010102 7200 600 604800 300");
        let change = Change {
            removed: vec![before],
            added: vec![other],
            ..Change::default()
        };
        let expected = "$TTL 300\n@ 300 IN SOA ns.home.arpa. admin.home.arpa. 2024010102 7200 600 \
                        604800 300\n  IN NS ns\n";
        assert_eq!(applied(text, change), Ok(String::from(expected)));
        // A server name in another case beside the new serial is a new SOA too, so the case comes
        // through.
        let cased = record("@ IN SOA NS admin 2024010102 3600 600 604800 300");
        let change = Change {
            removed: vec![record("@ IN SOA ns admin 2024010101 3600 600 604800 300")],
            added: vec![cased.clone()],
            ..Change::default()
        };
        let result = applied(text, change).unwrap();
        assert!(
            result.contains("IN SOA NS.home.arpa. admin.home.arpa. 2024010102"),
            "{result}"
        );
        assert!(identities(&result).contains(&identity(&cased)), "{result}");
    }

    /// A new lifetime of a set changes the lifetime word of each entry of the set in place. An
    /// entry that took its lifetime from `$TTL` gets one written after its owner, and an entry that
    /// took its owner as well gets one before its class. The other sets stay.
    #[test]
    fn a_new_lifetime_of_a_set_changes_each_entry() {
        let text = format!(
            "{HEAD}www 60 IN A 192.0.2.1\n IN A 192.0.2.2\nmail IN A 192.0.2.25\nwww IN AAAA 2001:db8::1\n"
        );
        let set = ["www 60 IN A 192.0.2.1", "www IN A 192.0.2.2"];
        let mail = "mail IN A 192.0.2.25";
        let retimed = |lines: &[&str]| {
            let removed: Vec<Record<'static>> = lines.iter().map(|line| record(line)).collect();
            let added = removed
                .iter()
                .map(|one| Record {
                    ttl: Ttl::new(120).unwrap(),
                    ..one.clone()
                })
                .collect();
            Change {
                removed,
                added,
                ..Change::default()
            }
        };
        let expected = format!(
            "{HEAD}www 120 IN A 192.0.2.1\n 120 IN A 192.0.2.2\nmail IN A 192.0.2.25\n\
             www IN AAAA 2001:db8::1\n"
        );
        assert_eq!(applied(&text, retimed(&set)), Ok(expected));
        let expected = format!(
            "{HEAD}www 60 IN A 192.0.2.1\n IN A 192.0.2.2\nmail 120 IN A 192.0.2.25\n\
             www IN AAAA 2001:db8::1\n"
        );
        assert_eq!(applied(&text, retimed(&[mail])), Ok(expected));
    }

    /// In a file with no `$TTL`, an entry that took the last lifetime stated above it keeps its
    /// lifetime: the change above it writes the lifetime out on it, and stops at the next entry
    /// that states one. That holds for a removal, an add and a new lifetime above it.
    #[test]
    fn an_inherited_lifetime_is_written_out_before_it_moves() {
        let text = "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\nwww 60 IN A 192.0.2.1\n\
                    \x20IN AAAA 2001:db8::1\nmail IN A 192.0.2.25\nnas 30 IN A 192.0.2.5\n IN TXT \"n\"\n";
        let tail = "mail IN A 192.0.2.25\nnas 30 IN A 192.0.2.5\n IN TXT \"n\"\n";
        let head = "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\n";
        let a = record("www 60 IN A 192.0.2.1");

        let removed = Change {
            removed: vec![a.clone()],
            added: Vec::new(),
            ..Change::default()
        };
        let expected = format!("{head}www 60 IN AAAA 2001:db8::1\n{tail}");
        assert_eq!(applied(text, removed), Ok(expected));

        let added = adding(&["www IN A 192.0.2.9"]);
        let expected = format!(
            "{head}www 60 IN A 192.0.2.1\nwww 300 IN A 192.0.2.9\n 60 IN AAAA 2001:db8::1\n{tail}"
        );
        assert_eq!(applied(text, added), Ok(expected));

        let retimed = Change {
            removed: vec![a.clone()],
            added: vec![Record {
                ttl: Ttl::new(90).unwrap(),
                ..a
            }],
            ..Change::default()
        };
        let expected = format!("{head}www 90 IN A 192.0.2.1\n 60 IN AAAA 2001:db8::1\n{tail}");
        assert_eq!(applied(text, retimed), Ok(expected));
    }

    /// The seeds of the `zone_rewrite` fuzz target: each text of the property, a text that ends in a
    /// backslash that escapes nothing, and texts with a backslash right before a CRLF line end, one
    /// before a mark and one at the end (ADR-174), and then the steps of a change after a NUL byte,
    /// three bytes to a step. Here a removal, an add with a lifetime of 60, a new lifetime of a
    /// set, a new serial, a record turned off and then on, a record added off, a record turned
    /// off and deleted while off, and two replays with a flag rewritten. Then the seeds of the
    /// steps of time (A2b-2), whose change part starts with the byte 0xA2, four bytes to a step,
    /// and the seeds of the steps of notes, whose change part starts with the byte 0xB1. Written
    /// with `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer
    /// here.
    #[test]
    fn seeds_for_the_zone_rewrite_target() {
        let steps = [
            0u8, 3, 0, 1, 2, 60, 2, 4, 76, 3, 0, 1, 4, 1, 0, 5, 0, 0, 6, 2, 30, 4, 5, 0, 7, 0, 0,
            8, 1, 1, 8, 2, 2,
        ];
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/zone_rewrite");
        // The hand texts, with marks and without, and every tenth layout of the generator with
        // and without `$TTL`.
        let texts = rewrite_texts();
        let (hand, layouts) = texts.split_at(texts.len() - 120);
        let escape = format!("{HEAD}x IN TXT a\\");
        // A backslash before a CRLF line end beside a comment that holds one, and a word that ends
        // in an escaped CR at the very end, after which an add puts a line.
        let crlf = format!(
            "{HEAD}x IN TXT a\\\r\nwww IN A 192.0.2.1 ; c\\\r\nmore IN TXT ( b\\\r\n c )\r\n"
        );
        let crlf_end = format!("{HEAD}www IN A 192.0.2.1\nx IN TXT a\\\r");
        let with_marks: Vec<String> = hand.iter().map(|text| marked(text).0).collect();
        let chosen = hand
            .iter()
            .enumerate()
            .map(|(at, text)| (format!("text-{at}"), text))
            .chain(
                with_marks
                    .iter()
                    .enumerate()
                    .map(|(at, text)| (format!("marked-{at}"), text)),
            )
            .chain([
                (String::from("escape"), &escape),
                (String::from("escaped-crlf"), &crlf),
                (String::from("escaped-cr-end"), &crlf_end),
            ])
            .chain(
                layouts
                    .iter()
                    .enumerate()
                    .step_by(10)
                    .map(|(at, text)| (format!("layout-{at}"), text)),
            );
        // The steps of time (A2b-2): after the byte 0xA2, four bytes to a step, and a step of time
        // where the first byte has its high bit set. Here a set, a new lifetime of a set, a clear, a
        // set at the last moment of a mark, a set past it, a record turned off and on, a record
        // added, and a set on it. They go on the hand texts, with marks and without.
        let timed = [
            0xA2u8, 0x80, 3, 0x12, 0x34, 0x02, 2, 76, 0, 0xC0, 3, 0, 0, 0x80, 1, 0xFF, 0xFE, 0x80,
            4, 0xFF, 0xFF, 0x04, 2, 0, 0, 0x05, 0, 0, 0, 0x01, 5, 60, 0, 0x80, 5, 1, 2, 0x80, 0, 7,
            7,
        ];
        // A word that ends in an escaped CR before a mark, which a clear takes away (ADR-174).
        let crlf_mark =
            format!("{HEAD}www IN A 192.0.2.1\nx IN TXT a\\\r ;refreshed=2020-01-01T00:00:00Z\n");
        // And the text that the target found refused: a comment with no mark and a later word of a
        // mark, which takes no mark.
        let later = format!(
            "{HEAD}www IN A 192.0.2.1 ;refresh AAAA 2001:db8::25 ;refreshed=1979-03-19T23:10:01Z\n\
             nas IN A 192.0.2.5 ;refreshed=1980-12-13T22:53:21Z\n"
        );
        // Such words beside clean records, which take their marks: in a comment that a CR cuts,
        // inside quoted text, which is no comment, and inside a word of a comment, which takes a
        // mark (reviews B2N-001 and B2C-001).
        let beside = [
            (
                "times-later-inside-a-word",
                format!(
                    "{HEAD}www IN A 192.0.2.1 ; see;refreshed=x\n\
                     nas IN A 192.0.2.5 ;a;refreshed=y\nmail IN A 192.0.2.25\n"
                ),
            ),
            (
                "times-later-beside-cr",
                format!(
                    "{HEAD}nas IN A 192.0.2.5 ; a\r;refreshed=x\nwww IN A 192.0.2.1\n\
                     mail IN A 192.0.2.25 ;\r;refreshed=x\n"
                ),
            ),
            (
                "times-later-quoted",
                format!(
                    "{HEAD}nas IN TXT \"a ;refreshed=x\" \"a;b;refreshed=x\"\n\
                     www IN A 192.0.2.1 ; note\nmail IN A 192.0.2.25\n"
                ),
            ),
        ];
        let timed_texts: Vec<(String, &String)> = hand
            .iter()
            .enumerate()
            .map(|(at, text)| (format!("times-text-{at}"), text))
            .chain(
                with_marks
                    .iter()
                    .enumerate()
                    .map(|(at, text)| (format!("times-marked-{at}"), text)),
            )
            .chain([
                (String::from("times-later-mark"), &later),
                (String::from("times-escaped-cr-mark"), &crlf_mark),
            ])
            .chain(
                beside
                    .iter()
                    .map(|(label, text)| (String::from(*label), text)),
            )
            .collect();
        // The steps of notes (task 9 of `11-console-parity/01-zone-editing.md`): after the byte
        // 0xB1 and the byte of `record_expiry`, four bytes to a step, and a step of notes where
        // the first byte is 0x40 to 0x7F. Here a hard comment and an expiry time set, a comment of
        // the step, a time set, an expiry time moved, a record turned off, a clear of both, a
        // record removed, and a comment that reads as a mark after one. They go on the hand texts,
        // with the key and without it, and on a text with `;expires=` marks and comments.
        let noting = |on: u8| {
            [
                0xB1, on, 0x40, 3, 0x0A, 1, 0x40, 4, 0x03, 0, 0x80, 3, 0x12, 0x34, 0x40, 3, 0x08,
                0x77, 0x04, 2, 0, 0, 0x40, 2, 0x05, 0, 0x00, 6, 0, 0, 0x40, 1, 0x02, 3,
            ]
        };
        let (with_key, without_key) = (noting(1), noting(0));
        let expiring = format!(
            "{HEAD}www IN A 192.0.2.1 ;expires=2026-12-01T00:00:00Z the web\n\
             nas IN A 192.0.2.5 ;refreshed=2026-10-21T12:00:00Z ;expires=2026-12-01T00:00:00Z\n\
             ;off old IN A 192.0.2.9 ;expires=2026-12-01T00:00:00Z gone\nmail IN A ( 192.0.2.25 ) ; m\n"
        );
        // A SOA in the generic form with a comment, which every change writes anew (review
        // NW-002).
        let generic_soa = String::from(
            "$TTL 300\n@ IN SOA \\# 51 026e7304686f6d650461727061000561646d696e04686f6d650461727061\
             000000000100000e100000025800093a800000012c ; the authority\n  IN NS ns\n\
             www IN A 192.0.2.1 ; the web\nnas IN A 192.0.2.5\n",
        );
        let noted_texts: Vec<(String, &String, &[u8])> = hand
            .iter()
            .enumerate()
            .flat_map(|(at, text)| {
                [
                    (format!("notes-text-{at}"), text, &with_key[..]),
                    (format!("notes-off-text-{at}"), text, &without_key[..]),
                ]
            })
            .chain(
                with_marks
                    .iter()
                    .enumerate()
                    .map(|(at, text)| (format!("notes-marked-{at}"), text, &with_key[..])),
            )
            .chain([
                (String::from("notes-expiring"), &expiring, &with_key[..]),
                (
                    String::from("notes-generic-soa"),
                    &generic_soa,
                    &with_key[..],
                ),
            ])
            .collect();
        let all = chosen
            .map(|(label, text)| (label, text, &steps[..]))
            .chain(
                timed_texts
                    .iter()
                    .map(|(label, text)| (label.clone(), *text, &timed[..])),
            )
            .chain(
                noted_texts
                    .iter()
                    .map(|(label, text, steps)| (label.clone(), *text, *steps)),
            );
        for (label, text, steps) in all {
            let bytes = [text.as_bytes(), &[0], steps].concat();
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(&label), &bytes).unwrap();
            }
            assert_eq!(
                std::fs::read(dir.join(&label)).unwrap(),
                bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
            );
        }
    }

    /// A time of the tests of rule 5, 2026-10-22T00:00:00Z, and an older one, 2020-01-01T00:00:00Z.
    const NEW_TIME: u64 = 1_792_627_200;
    const OLD_TIME: u64 = 1_577_836_800;

    fn time(seconds: u64) -> crate::Refreshed {
        crate::Refreshed::new(seconds).unwrap()
    }

    /// The record of `text` at `owner` of `rtype`, as the file holds it, and its time there.
    fn held(
        text: &str,
        owner: &str,
        rtype: dns_proto::RecordType,
    ) -> (Record<'static>, Option<u64>) {
        let (file, _) = read(text);
        let name = Name::from_text(owner).unwrap();
        let at = file
            .records
            .iter()
            .position(|record| record.name.eq_exact(&name) && record.record_type() == rtype)
            .unwrap_or_else(|| panic!("no {rtype} at {owner} in {text:?}"));
        let time = file
            .refreshed
            .iter()
            .find(|(place, _)| *place == at)
            .map(|(_, time)| time.get());
        (file.records[at].clone(), time)
    }

    /// The change of the time of `record` alone, in its form of a frame: an add alone of the record
    /// as it is held, with `time` for a set and none for a clear (ADR-156).
    fn retimed(record: &Record<'static>, time: Option<u64>) -> Change {
        timed(
            Change {
                added: vec![record.clone()],
                ..Change::default()
            },
            time.map(|time| (record.clone(), self::time(time)))
                .into_iter()
                .collect(),
        )
    }

    /// `change` with `times`, through `Change::with_times`, as every writer sets them.
    fn timed(change: Change, times: Vec<(Record<'static>, crate::Refreshed)>) -> Change {
        change
            .with_times(crate::Times::new(times).unwrap())
            .unwrap()
    }

    /// Rule 5 on the line of `www` of each layout: the mark is set at the end of a line with no
    /// comment, right after the `;` of a comment (with a blank only where the rest of the comment
    /// starts with no blank, and none for a `;` alone), changed in place, and taken away, alone or
    /// with the rest of its comment kept. Each result is exact, keeps every other byte, and reads
    /// back with the record and its time. Breaks: the blank always added; the mark put before
    /// trailing blanks lost or after the line end; the end of the words found by trimming the
    /// line, which cuts an escaped blank or puts the mark inside parentheses.
    #[test]
    fn rule_5_writes_the_mark_where_the_reader_reads_it() {
        let (t, o) = (
            crate::civil::moment_text(NEW_TIME),
            crate::civil::moment_text(OLD_TIME),
        );
        let fill = |text: &str| {
            text.replace(";r=", ";refreshed=")
                .replace("{t}", &t)
                .replace("{o}", &o)
        };
        let (a, txt) = (dns_proto::RecordType::A, dns_proto::RecordType::TXT);
        let set = Some(NEW_TIME);
        let www = "www IN A 192.0.2.1";
        // The record, the rest of its line before and after the change, with `;r=` for the mark,
        // `{t}` for the new time and `{o}` for the old one.
        let cases = [
            (www, a, set, "\n", " ;r={t}\n"),
            (www, a, set, "   \n", " ;r={t}   \n"),
            (www, a, set, "  \r\n", " ;r={t}  \r\n"),
            (www, a, set, " ;\n", " ;r={t}\n"),
            (www, a, set, " ; note\n", " ;r={t} note\n"),
            (www, a, set, " ;\tnote\n", " ;r={t}\tnote\n"),
            (www, a, set, " ;note\n", " ;r={t} note\n"),
            (www, a, set, " ; n;refreshed=x\n", " ;r={t} n;refreshed=x\n"),
            (www, a, set, " ;r={o} note\n", " ;r={t} note\n"),
            (www, a, None, " ;r={o} note\n", " ; note\n"),
            (www, a, None, " ;r={o}\n", "\n"),
            (www, a, None, " ; note\n", " ; note\n"),
            ("www IN TXT \"a;b\"", txt, set, "\n", " ;r={t}\n"),
            ("www IN TXT x\\ ", txt, set, "\n", " ;r={t}\n"),
            ("www IN TXT ( \"a\"\n  \"b\" )", txt, set, "\n", " ;r={t}\n"),
        ];
        for (record, rtype, time, before, after) in cases {
            let line = format!("{record}{}", fill(before));
            let text = format!("{HEAD}{line}nas IN A 192.0.2.5 ; kept\n");
            let (held_record, _) = held(&text, "www.home.arpa", rtype);
            let result = applied(&text, retimed(&held_record, time)).unwrap();
            let want = format!("{HEAD}{record}{}nas IN A 192.0.2.5 ; kept\n", fill(after));
            assert_eq!(result, want, "{line:?}");
            let (again, found) = held(&result, "www.home.arpa", rtype);
            assert_eq!(identity(&again), identity(&held_record), "{line:?}");
            assert_eq!(found, time, "{line:?}");
        }
        // The same time changes nothing.
        let text = format!("{HEAD}www IN A 192.0.2.1 ;refreshed={t} note\n");
        let (record, _) = held(&text, "www.home.arpa", a);
        assert_eq!(applied(&text, retimed(&record, set)), Ok(text.clone()));
    }

    /// A comment with no mark whose later word starts `;refreshed=` is a comment, and a mark in
    /// front of it would make that word a second mark, which the reader refuses. So a set there
    /// gives `Canonical`, while a clear leaves the line as it is. The fuzz target `zone_rewrite`
    /// found the text that the reader refused. Break: the check of the later words taken out.
    #[test]
    fn a_comment_with_a_later_word_of_a_mark_takes_no_mark() {
        for comment in [
            "; see ;refreshed=x",
            ";refresh AAAA 2001:db8::25 ;refreshed=1979-03-19T23:10:01Z",
            // A CR delimits a word of a comment, as a space and a tab do (review B2N-001).
            "; a\r;refreshed=x",
            ";\r;refreshed=x",
        ] {
            let text = format!("{HEAD}www IN A 192.0.2.1 {comment}\n");
            let (record, time) = held(&text, "www.home.arpa", dns_proto::RecordType::A);
            assert_eq!(time, None, "{comment}");
            assert_eq!(
                applied(&text, retimed(&record, Some(NEW_TIME))),
                Err(Rewrite::Canonical),
                "{comment}"
            );
            assert_eq!(applied(&text, retimed(&record, None)), Ok(text.clone()));
        }
        // Inside a word, the text is comment, and the mark goes in front of it.
        let text = format!("{HEAD}www IN A 192.0.2.1 ; see;refreshed=x\n");
        let (record, _) = held(&text, "www.home.arpa", dns_proto::RecordType::A);
        assert!(applied(&text, retimed(&record, Some(NEW_TIME))).is_ok());
        // The rule holds for the line of the record alone: a clean record beside such a comment,
        // or beside quoted text that holds the words, takes its mark (review B2C-001).
        let t = crate::civil::moment_text(NEW_TIME);
        for (other, rtype) in [
            (
                "nas IN A 192.0.2.5 ; see ;refreshed=x",
                dns_proto::RecordType::A,
            ),
            ("nas IN TXT \"a ;refreshed=x\"", dns_proto::RecordType::TXT),
            (
                "nas IN TXT \"a;b;refreshed=x\" ; note",
                dns_proto::RecordType::TXT,
            ),
        ] {
            let text = format!("{HEAD}{other}\nwww IN A 192.0.2.1\n");
            let (record, _) = held(&text, "www.home.arpa", dns_proto::RecordType::A);
            assert_eq!(
                applied(&text, retimed(&record, Some(NEW_TIME))),
                Ok(format!(
                    "{HEAD}{other}\nwww IN A 192.0.2.1 ;refreshed={t}\n"
                )),
                "{other}"
            );
            // And the quoted words are no comment of their own line.
            if rtype == dns_proto::RecordType::TXT {
                let (txt, _) = held(&text, "nas.home.arpa", rtype);
                assert!(
                    applied(&text, retimed(&txt, Some(NEW_TIME))).is_ok(),
                    "{other}"
                );
            }
        }
    }

    /// A removal and an add again of a record with a mark, with no time, is a clear: the mark goes,
    /// the rest of the line stays, and the record reads back with no time. Break: the pair that
    /// writes a mark only for a set, which keeps the old mark (review B2C-004).
    #[test]
    fn the_same_record_removed_and_added_with_no_time_loses_its_mark() {
        let o = crate::civil::moment_text(OLD_TIME);
        for (line, expected) in [
            (
                format!("www 60 IN A 192.0.2.1 ;refreshed={o} note\n"),
                "www 60 IN A 192.0.2.1 ; note\n",
            ),
            (
                format!("www 60 IN A 192.0.2.1 ;refreshed={o}\n"),
                "www 60 IN A 192.0.2.1\n",
            ),
        ] {
            let text = format!("{HEAD}{line}nas IN A 192.0.2.5\n");
            let (record, time) = held(&text, "www.home.arpa", dns_proto::RecordType::A);
            assert_eq!(time, Some(OLD_TIME));
            let pair = Change {
                removed: vec![record.clone()],
                added: vec![record.clone()],
                ..Change::default()
            };
            let result = applied(&text, pair).unwrap();
            assert_eq!(result, format!("{HEAD}{expected}nas IN A 192.0.2.5\n"));
            let (again, found) = held(&result, "www.home.arpa", dns_proto::RecordType::A);
            assert_eq!(identity(&again), identity(&record));
            assert_eq!(found, None);
        }
    }

    /// A change of a time alone keeps the lifetime as written, whether the line states it, takes it
    /// from `$TTL`, or takes it from the line above, in the add alone of a frame and in a removal
    /// and an add of the same record. Break: rule 6 taking the add, which writes a lifetime.
    #[test]
    fn a_change_of_a_time_alone_keeps_the_lifetime_as_written() {
        let t = crate::civil::moment_text(NEW_TIME);
        let texts = [
            (
                format!("{HEAD}www IN A 192.0.2.1\n"),
                format!("{HEAD}www IN A 192.0.2.1 ;refreshed={t}\n"),
            ),
            (
                format!("{HEAD}www 60 IN A 192.0.2.1\n"),
                format!("{HEAD}www 60 IN A 192.0.2.1 ;refreshed={t}\n"),
            ),
            (
                "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\nwww 60 IN A 192.0.2.1\n\
                 \x20IN AAAA 2001:db8::1\n"
                    .to_string(),
                format!(
                    "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\n\
                     www 60 IN A 192.0.2.1\n IN AAAA 2001:db8::1 ;refreshed={t}\n"
                ),
            ),
        ];
        for (text, expected) in texts {
            let rtype = match text.contains("AAAA") {
                true => dns_proto::RecordType::AAAA,
                false => dns_proto::RecordType::A,
            };
            let (record, _) = held(&text, "www.home.arpa", rtype);
            assert_eq!(
                applied(&text, retimed(&record, Some(NEW_TIME))),
                Ok(expected.clone())
            );
            let pair = Change {
                removed: vec![record.clone()],
                ..retimed(&record, Some(NEW_TIME))
            };
            assert_eq!(applied(&text, pair), Ok(expected), "{text:?}");
        }
    }

    /// Rule 6, rule 9 and rule 3 carry the time of their added record: a new lifetime with a time
    /// keeps the line, its lifetime and its mark changed; a record turned on in place gets the mark
    /// of its time; a new record ends its line with its mark; and a new lifetime with no time takes
    /// the mark of the line away, since the checkpoint gives every time (A2b-4). Breaks: the time of
    /// rule 6 or rule 9 dropped; a new lifetime with no time that keeps the old mark.
    #[test]
    fn rules_6_9_and_3_carry_the_time_of_the_added_record() {
        let t = crate::civil::moment_text(NEW_TIME);
        let o = crate::civil::moment_text(OLD_TIME);
        let a = dns_proto::RecordType::A;
        // Rule 6.
        let text = format!("{HEAD}www 60 IN A 192.0.2.1 ;refreshed={o}\n");
        let (record, _) = held(&text, "www.home.arpa", a);
        let mut longer = record.clone();
        longer.ttl = dns_proto::Ttl::new(90).unwrap();
        let change = timed(
            Change {
                removed: vec![record.clone()],
                added: vec![longer.clone()],
                ..Change::default()
            },
            vec![(longer.clone(), time(NEW_TIME))],
        );
        assert_eq!(
            applied(&text, change),
            Ok(format!("{HEAD}www 90 IN A 192.0.2.1 ;refreshed={t}\n"))
        );
        // With no time, the line loses its mark: the checkpoint gives every time (A2b-4).
        let cleared = Change {
            removed: vec![record.clone()],
            added: vec![longer],
            ..Change::default()
        };
        assert_eq!(
            applied(&text, cleared),
            Ok(format!("{HEAD}www 90 IN A 192.0.2.1\n"))
        );
        // Rule 9, a record turned on in place, with the time of its record at the head.
        let text = format!("{HEAD}www IN A 192.0.2.1\n;off www IN A 192.0.2.9\n");
        let (file, _) = read(&text);
        let off = file.off[0].clone();
        let change = timed(
            Change {
                off_removed: vec![off.clone()],
                added: vec![off.clone()],
                ..Change::default()
            },
            vec![(off.clone(), time(NEW_TIME))],
        );
        let result = applied(&text, change).unwrap();
        assert_eq!(
            result,
            format!("{HEAD}www IN A 192.0.2.1\nwww IN A 192.0.2.9 ;refreshed={t}\n")
        );
        // Rule 3.
        let text = format!("{HEAD}www IN A 192.0.2.1\n");
        let new = self::record("www IN AAAA 2001:db8::1");
        let change = timed(
            Change {
                added: vec![new.clone()],
                ..Change::default()
            },
            vec![(new, time(NEW_TIME))],
        );
        let result = applied(&text, change).unwrap();
        let (_, found) = held(&result, "www.home.arpa", dns_proto::RecordType::AAAA);
        assert_eq!(found, Some(NEW_TIME), "{result}");
        assert!(result.ends_with(&format!(" ;refreshed={t}\n")), "{result}");
        // Rule 3 at the end of the text, for an owner that no entry holds (review B2N-003).
        let new = self::record("new IN A 192.0.2.7");
        let change = timed(
            Change {
                added: vec![new.clone()],
                ..Change::default()
            },
            vec![(new, time(NEW_TIME))],
        );
        let result = applied(&text, change).unwrap();
        let (_, found) = held(&result, "new.home.arpa", a);
        assert_eq!(found, Some(NEW_TIME), "{result}");
        assert!(
            result.ends_with(&format!("192.0.2.7 ;refreshed={t}\n")),
            "{result}"
        );
    }

    /// A backslash right before a CRLF line end is written as `\013` in place in every text that
    /// `apply` gives, and every other byte stays: in a change of nothing and with an added record,
    /// after a mark that a clear takes away, and before a line that an add puts after a text that
    /// ends in such a word (ADR-174, review ECP-001). The text reads as the same records, with no
    /// such backslash. A comment, an escaped backslash, a quoted string and a CR before a CR stay.
    #[test]
    fn a_backslash_before_a_crlf_line_end_is_written_as_a_decimal_escape() {
        let kept = "; a comment\\\r\nwww IN A 192.0.2.1 ; kept\r\nesc IN TXT a\\\\\r\n\
                    q IN TXT \"a\\\r\" ; q\r\ncr IN TXT a\\\r\r\n";
        let text = format!("{HEAD}note IN TXT a\\\r\n{kept}more IN TXT ( b\\\r\n c )\r\n");
        let want = format!("{HEAD}note IN TXT a\\013\r\n{kept}more IN TXT ( b\\013\r\n c )\r\n");
        assert_eq!(applied(&text, Change::default()), Ok(want.clone()));
        let added = applied(&text, adding(&["nas IN A 192.0.2.5"]));
        assert_eq!(added, Ok(format!("{want}nas 300 IN A 192.0.2.5\n")));
        let (before, _) = read(&text);
        let (after, _) = read(&want);
        assert_eq!(after.records, before.records);
        assert_eq!(before.crlf_escapes.len(), 1);
        assert!(after.crlf_escapes.is_empty(), "{:?}", after.crlf_escapes);

        // A clear of a mark takes it away back to the end of the word, which ends in an escaped CR.
        let marked = format!(
            "{HEAD}note IN TXT a\\\r ;refreshed={}\n",
            crate::civil::moment_text(NEW_TIME)
        );
        let (record, time) = held(&marked, "note.home.arpa", dns_proto::RecordType::TXT);
        assert_eq!(time, Some(NEW_TIME));
        assert_eq!(
            applied(&marked, retimed(&record, None)),
            Ok(format!("{HEAD}note IN TXT a\\013\r\n"))
        );
        // A line that an add puts after a text that ends in such a word, with the LF of the text.
        let ended = format!("{HEAD}note IN TXT a\\\r");
        assert_eq!(
            applied(&ended, adding(&["nas IN A 192.0.2.5"])),
            Ok(format!(
                "{HEAD}note IN TXT a\\013\r\nnas 300 IN A 192.0.2.5\n"
            ))
        );
    }

    /// A time that no line can hold gives `Canonical`: a time of a record that the change does not
    /// add, a time on the SOA, and a time past the last moment of a mark, while the last moment
    /// itself is written. An ANAME beside a change of time keeps its line byte for byte.
    #[test]
    fn a_time_that_no_line_can_hold_is_canonical() {
        let text = format!("{HEAD}www IN A 192.0.2.1\nnas IN ANAME lb.example.net.\n");
        let (www, _) = held(&text, "www.home.arpa", dns_proto::RecordType::A);
        let (soa, _) = held(&text, "home.arpa", dns_proto::RecordType::SOA);
        // `Change::with_times` refuses both of these, so the test sets the times past it, as no
        // writer can, to hold the document to its own refusal.
        let unnamed = Change {
            times: crate::Times::new(vec![(www.clone(), time(NEW_TIME))]).unwrap(),
            ..Change::default()
        };
        assert_eq!(applied(&text, unnamed), Err(Rewrite::Canonical));
        let on_soa = Change {
            added: vec![soa.clone()],
            times: crate::Times::new(vec![(soa.clone(), time(NEW_TIME))]).unwrap(),
            ..Change::default()
        };
        assert_eq!(applied(&text, on_soa), Err(Rewrite::Canonical));
        // A time past the last moment of a mark is no `Refreshed`, so no change carries it.
        let last = crate::Refreshed::MAX;
        assert_eq!(crate::Refreshed::new(last + 1), None);
        let result = applied(&text, retimed(&www, Some(last))).unwrap();
        assert!(
            result.contains("www IN A 192.0.2.1 ;refreshed=9999-12-31T23:59:59Z\n"),
            "{result}"
        );
        assert!(
            result.contains("\nnas IN ANAME lb.example.net.\n"),
            "{result}"
        );
        assert_eq!(read(&result).0.anames, read(&text).0.anames);
    }

    /// Each text of the property, with a mark on every record that can hold one, takes a set, a
    /// change and a clear of the time of each record: the text reads back with the times of the
    /// change, by record, and keeps every entry that the plan does not name.
    #[test]
    fn every_change_of_a_time_reads_back() {
        for text in &rewrite_texts() {
            for with in [text.clone(), marked(text).0] {
                let (file, document) = read(&with);
                for (at, record) in file.records.iter().enumerate() {
                    if record.record_type() == dns_proto::RecordType::SOA {
                        continue;
                    }
                    let before = file
                        .refreshed
                        .iter()
                        .find(|(place, _)| *place == at)
                        .map(|(_, time)| time.get());
                    for after in [Some(NEW_TIME), Some(OLD_TIME + 1), None] {
                        let change = retimed(record, after);
                        let result = document.apply(&change).unwrap();
                        let (again, _) = read(&result);
                        assert_eq!(again.records, file.records, "{with:?}\n{result}");
                        let found = again
                            .refreshed
                            .iter()
                            .find(|(place, _)| *place == at)
                            .map(|(_, time)| time.get());
                        assert_eq!(found, after, "{with:?}\n{result}");
                        // Every other record keeps its time.
                        let others =
                            |refreshed: &[(usize, crate::Refreshed)]| -> Vec<(usize, u64)> {
                                refreshed
                                    .iter()
                                    .filter(|(place, _)| *place != at)
                                    .map(|(place, time)| (*place, time.get()))
                                    .collect()
                            };
                        assert_eq!(others(&again.refreshed), others(&file.refreshed));
                        keeps_the_rest(&document, &change, &result);
                        if after == before {
                            assert_eq!(result, with, "no change of the time");
                        }
                    }
                }
            }
        }
    }
}
