//! A master file as it was written, with each record mapped to the lines that hold it.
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

use dns_proto::Serial;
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
    /// as a mark after a `;refreshed=` mark.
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
    /// The `;refreshed=` mark that opens the comment, where it opens with one.
    pub(crate) mark: Option<Mark>,
    /// The `;expires=` mark of the comment, first or right after the `;refreshed=` mark, which
    /// only a read of a zone with `record_expiry` gives.
    pub(crate) expiry: Option<Mark<crate::Expiry>>,
}

/// A mark of a comment and its time: `;refreshed=<time>` that opens it, the time of the record of
/// its entry, or `;expires=<time>`, its expiry time.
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
    serials: HashMap<usize, Serial>,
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
    /// An ANAME, which has no wire form.
    Aname(crate::Aname),
    /// A record turned off, an `;off` line. Its owner passes to no line below, and its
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

/// The mark of a record turned off.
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
/// and `zone_rewrite` alone.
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
/// entry, for the oracle of the comment of a record. `None` where the files do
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
    /// Rule 5: the `;refreshed=` mark of a record follows its time in `change`. A record that
    /// `change` adds alone, which an entry already holds exactly, its lifetime included, is a
    /// change of its time: the entry stays, and its mark is set, changed or taken away to the time
    /// of the record in `change.times`, none for a clear. So does a removal and an add again of the
    /// same record. A record of rule 6, and a record turned on in place by rule 9, take the time of
    /// their added record, and lose the mark where `change.times` gives none: the checkpoint gives
    /// every time. An added record of rule 3 with a time ends its line with the mark.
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
    /// that takes the owner of another. An `;off` entry takes rule 7 as a record does: it
    /// gets its inherited lifetime written out where the text above it now states another. It
    /// passes no owner and no lifetime on, as the reader reads it.
    ///
    /// Rule 9: a record that `change` turns off, written on one line with no parenthesis, takes
    /// the mark `;off ` at the start of its line, and the rest of the line stays: its comment less
    /// a `;refreshed=` mark, its names as written, and a lifetime that it takes from `$TTL`. A
    /// comment that is the mark alone goes with the blanks before it, back to the end of the last
    /// word. Otherwise the `;` and the rest of the comment stay. Where it took its owner from the
    /// line above, the owner is written after the mark, and where rule 7 asks, its lifetime. A
    /// record that it turns on loses the mark and the blanks before it in the same way. The record
    /// is the one of the list by its identity: its owner in any case, its type and its canonical
    /// data, and not its lifetime. Where the record turned off or on is not
    /// the one of the text as written, or spans more than one line, its entry goes and a line of
    /// the record goes in its place, written as an added record is. A record removed off alone
    /// loses its `;off` line, and one added off alone gets an `;off` line after the last entry of
    /// its owner, or at the end of the text. An `;off` line passes no owner and no lifetime on, so
    /// rules 7 and 8 hold for the lines below it. After a checkpoint the order of a set and of the
    /// records turned off is the order of the file.
    ///
    /// Rule 10: each backslash right before a CRLF line end, which escapes the CR, is written as
    /// `\013` in the text that `apply` gives, on a line that the change touches or not. The word
    /// keeps byte 13, so the text reads as the same records. Every other byte stays.
    ///
    /// Rule 11: the notes of a record follow `change.notes`. A line that holds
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
                // line. Rule 5 never names such an entry.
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
        // its last line ends so. The line takes its line end, so a later `apply` takes the text.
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
    /// that writes it warns.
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

    /// The edit that takes the `;refreshed=` mark of `entry` away, or `None` where it has none.
    /// Where the mark is all that the comment holds, the comment goes with the blanks
    /// before it, back to the end of the last word. Where an `;expires=` mark follows it, the mark
    /// goes with the blanks after it, so the `;expires=` mark opens the comment.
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
            // has no mark, and a second mark once one opens it, which the reader refuses. So such a
            // comment takes no mark here (the zone_rewrite fuzz target found it). The words are
            // those of the reader, which a CR delimits too.
            if crate::master::has_a_mark_word(rest.as_bytes()) {
                return Err(Rewrite::Canonical);
            }
            // In a zone with the key, a word `;expires=` after a time mark would read as the
            // `;expires=` mark, or be refused there, so such a comment takes no
            // time mark either. A comment that the mark opens holds no such word.
            let expires = crate::master::EXPIRES;
            if self.record_expiry
                && comment.expiry.is_none()
                && crate::master::has_word(rest.as_bytes(), expires)
            {
                return Err(Rewrite::Canonical);
            }
            // An `;expires=` mark opens the comment, and the time mark goes before it.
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
                // or none. The same record again is rule 5, a set or a clear.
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
/// went.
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
/// other byte as it was. The CR stays as the blank of the CRLF line end, and the word keeps byte
/// 13, so the text reads as the same records. The server then writes no text that a new text is
/// refused for: neither the lines that it keeps nor a line that its own rewrite makes so, as where
/// a mark goes after a word that ends in an escaped CR.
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
mod tests;
