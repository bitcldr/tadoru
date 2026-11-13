//! The notes of a record: its comment and its expiry time, which the API and the console read
//! (ADR-334 points 1 and 2, `11-console-parity/01-zone-editing.md`).
//!
//! A note is no data of a record. It goes on no wire, it changes no answer, no serial and no
//! digest, and the zone keeps it beside its records, by the identity of each record. The comment
//! of the SOA is apart, because each move of the serial gives the SOA another identity.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::num::NonZeroU64;

use dns_proto::{Record, RecordType};

use crate::journal::Noted;
use crate::{RecordKey, Zone, ZoneError, record_key};

#[cfg(test)]
mod tests;

#[cfg(test)]
thread_local! {
    /// How many times this thread made a comment, since a test set it to zero, so a test sees that
    /// a reader of the journal that keeps no record copies no comment (review JN-A-002).
    pub(crate) static COMMENTS_MADE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many times this thread copied a comment, since a test set it to zero, so a test sees
    /// how many copies of the notes a fold makes (review NR-A-001).
    pub(crate) static COMMENTS_COPIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The comment of one record: the text after the marks of the comment on the line where the
/// record ends, with the blanks at both ends removed (ADR-334 point 1). Never empty, never with a
/// space, a tab or a CR at either end, and never with a line feed, which ends the line of its
/// record. The reader takes a comment of any length, so a file that loads today keeps loading.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct RecordComment {
    text: Box<str>,
    /// How many words of the text start `;refreshed=`, each of which the export writes as
    /// `; refreshed=` on a line with a mark (decision 269).
    mark_words: usize,
    /// How many words of the text start `;expires=`, each of which the export of a zone with
    /// `record_expiry` writes as `; expires=` on a line with a mark.
    expiry_words: usize,
}

impl RecordComment {
    /// The comment whose text is `text` as it stands, or `None` where the reader of a file would
    /// keep other text: `text` is empty, starts or ends with a blank of a comment, or holds a line
    /// feed. The journal reads a comment by it, so a comment that it reads writes again to its
    /// octets (ADR-334 point 4).
    pub fn new(text: &str) -> Option<Self> {
        match Self::stands(text) {
            true => Self::read(text),
            false => None,
        }
    }

    /// Whether [`RecordComment::new`] takes `text`, checked in place with nothing made, so a reader
    /// of the journal that keeps no record checks a comment without a copy of it (ADR-171 point 4).
    pub(crate) fn stands(text: &str) -> bool {
        let blank = |byte: Option<&u8>| byte.is_none_or(crate::master::comment_blank);
        let bytes = text.as_bytes();
        !(blank(bytes.first()) || blank(bytes.last()) || bytes.contains(&b'\n'))
    }

    /// The comment of the text `text` after the marks, or `None` where only blanks are left or the
    /// text holds a line feed. The blanks are those of a comment ([`crate::master::comment_blank`]).
    /// The reader of a file never gives a line feed, because a comment ends at the end of its line.
    /// Refused here too, every comment holds the form that [`RecordComment::new`] takes, so the
    /// journal never writes a comment that its reader refuses (review JN-A-001).
    pub(crate) fn read(text: &str) -> Option<Self> {
        #[cfg(test)]
        COMMENTS_MADE.with(|made| made.set(made.get() + 1));
        let blank = |letter: char| {
            u8::try_from(letter).is_ok_and(|byte| crate::master::comment_blank(&byte))
        };
        if text.contains('\n') {
            return None;
        }
        let text = text.trim_matches(blank);
        let words = |mark: &str| {
            text.as_bytes()
                .split(crate::master::comment_blank)
                .filter(|word| word.starts_with(mark.as_bytes()))
                .count()
        };
        (!text.is_empty()).then(|| Self {
            text: text.into(),
            mark_words: words(crate::master::REFRESHED),
            expiry_words: words(crate::master::EXPIRES),
        })
    }

    /// The text of the comment as the export writes it on a line with a mark: each word that
    /// starts `;refreshed=`, and where `expiry` says that the zone reads the mark `;expires=` each
    /// word that starts `;expires=` too, with a space after its `;`. So the reader reads it as text
    /// of the comment and not as a second mark (decision 269). The words are those that blanks
    /// delimit, as the reader cuts them. The text itself where it has no such word.
    pub fn after_a_mark(&self, expiry: bool) -> Cow<'_, str> {
        let expiry = expiry && self.expiry_words > 0;
        if self.mark_words == 0 && !expiry {
            return Cow::Borrowed(&self.text);
        }
        let refreshed = crate::master::REFRESHED.as_bytes();
        let expires = crate::master::EXPIRES.as_bytes();
        let marks =
            |rest: &[u8]| rest.starts_with(refreshed) || (expiry && rest.starts_with(expires));
        let bytes = self.text.as_bytes();
        let mut out = String::with_capacity(self.text.len() + self.mark_words + self.expiry_words);
        let mut from = 0;
        for at in 0..bytes.len() {
            let starts = at == 0 || bytes.get(at - 1).is_some_and(crate::master::comment_blank);
            if starts && bytes.get(at..).is_some_and(marks) {
                // The `;` is one octet, so `at + 1` is the start of a character.
                out.push_str(self.text.get(from..=at).unwrap_or_default());
                out.push(' ');
                from = at + 1;
            }
        }
        out.push_str(self.text.get(from..).unwrap_or_default());
        Cow::Owned(out)
    }

    /// The text of the comment.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The octets of the comment.
    pub fn len(&self) -> usize {
        self.text.len()
    }

    /// Always `false`, because a comment holds one character at least. It stands beside `len`.
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

impl Clone for RecordComment {
    fn clone(&self) -> Self {
        #[cfg(test)]
        COMMENTS_COPIED.with(|copied| copied.set(copied.get() + 1));
        Self {
            text: self.text.clone(),
            mark_words: self.mark_words,
            expiry_words: self.expiry_words,
        }
    }
}

impl core::fmt::Display for RecordComment {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(&self.text)
    }
}

/// The expiry time of a record, in whole seconds since 1970, from 1970-01-01T00:00:01Z to
/// 9999-12-31T23:59:59Z: the range of the mark `;expires=`, which is the range of `;refreshed=`
/// (ADR-334 point 1, ADR-156 point 5). Built only by [`Expiry::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Expiry(NonZeroU64);

impl Expiry {
    /// The last moment that a `;expires=` mark can hold, 9999-12-31T23:59:59Z, in seconds since
    /// 1970.
    pub const MAX: u64 = crate::Refreshed::MAX;

    /// `seconds` since 1970 as an expiry time, or `None` for 0 and for a time past
    /// 9999-12-31T23:59:59Z, which no mark holds.
    pub fn new(seconds: u64) -> Option<Self> {
        match seconds <= Self::MAX {
            true => NonZeroU64::new(seconds).map(Self),
            false => None,
        }
    }

    /// The seconds since 1970.
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

/// The notes of one record, served or turned off: its comment and its expiry time. The zone holds
/// the notes of a record only where it has one, so a `Notes` is never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notes {
    comment: Option<RecordComment>,
    expiry: Option<Expiry>,
}

impl Notes {
    /// The notes of a record with the comment `comment` and the expiry time `expiry`, or `None`
    /// where it has neither.
    pub fn new(comment: Option<RecordComment>, expiry: Option<Expiry>) -> Option<Self> {
        (comment.is_some() || expiry.is_some()).then_some(Self { comment, expiry })
    }

    /// The comment of the record, where it has one.
    pub fn comment(&self) -> Option<&RecordComment> {
        self.comment.as_ref()
    }

    /// The expiry time of the record, where it has one.
    pub fn expiry(&self) -> Option<Expiry> {
        self.expiry
    }

    /// The octets that the notes add to the line of their record in [`Zone::export`] at most: the
    /// comment, and [`crate::export::TIME_SLACK`] for the mark of an expiry time (ADR-334 point
    /// 5).
    pub(crate) fn text_bound(&self) -> u64 {
        let mark = match self.expiry {
            Some(_) => crate::export::TIME_SLACK,
            None => 0,
        };
        comment_text_bound(self.comment.as_ref()).saturating_add(mark)
    }

    /// The octets of the heap that the notes hold.
    pub(crate) fn heap_bound(&self) -> usize {
        self.comment
            .as_ref()
            .map_or(0, |comment| dns_proto::heap_block(comment.len()))
    }
}

/// What a comment adds to the line of its record in [`Zone::export`] at most: its octets and 3
/// more for ` ; ` (ADR-334 point 5), and one more for each word that the export writes as
/// `; refreshed=` or `; expires=` after a mark (decision 269). After a mark, the export writes one
/// blank alone.
pub(crate) fn comment_text_bound(comment: Option<&RecordComment>) -> u64 {
    comment.map_or(0, |comment| {
        let words = comment.mark_words.saturating_add(comment.expiry_words);
        u64::try_from(comment.len().saturating_add(words))
            .unwrap_or(u64::MAX)
            .saturating_add(3)
    })
}

impl Zone {
    /// The notes of `record`, served or turned off, by its identity: its owner in any case, its
    /// type and its canonical data, whatever its lifetime (ADR-307 point 1). `None` for a record
    /// with none, for a record that the zone does not hold, and for the SOA, whose comment is
    /// [`Zone::soa_comment`].
    pub fn notes_of(&self, record: &Record<'_>) -> Option<&Notes> {
        if self.notes.is_empty() {
            return None;
        }
        self.notes.get(&record_key(record))
    }

    /// The comment of `record`: the comment of the SOA for the SOA of the apex, and the comment of
    /// its notes for any other record.
    pub fn comment_of(&self, record: &Record<'_>) -> Option<&RecordComment> {
        match record.record_type() == RecordType::SOA && record.name == self.apex {
            true => self.soa_comment.as_ref(),
            false => self.notes_of(record).and_then(Notes::comment),
        }
    }

    /// The expiry time of `record`, served or turned off, by its identity, where it has one
    /// (ADR-334 point 2). The SOA has none.
    pub fn expiry_of(&self, record: &Record<'_>) -> Option<Expiry> {
        self.notes_of(record).and_then(Notes::expiry)
    }

    /// The comment of the SOA of the zone, apart from the notes by identity, because each move of
    /// the serial gives the SOA another identity (ADR-334 point 1).
    pub fn soa_comment(&self) -> Option<&RecordComment> {
        self.soa_comment.as_ref()
    }

    /// The comment of `record` as [`Zone::export`] writes it: [`RecordComment::after_a_mark`] on
    /// a record with a time or an expiry time, whose line ends in its marks, and the comment itself
    /// on any other (decision 269). A word `;expires=` reads as a mark only in a zone with
    /// `record_expiry`, so only there does it go out with a space.
    pub fn comment_as_written(&self, record: &Record<'_>) -> Option<Cow<'_, str>> {
        let comment = self.comment_of(record)?;
        let marked = self.time_of(record).is_some() || self.expiry_of(record).is_some();
        Some(match marked {
            true => comment.after_a_mark(self.record_expiry),
            false => Cow::Borrowed(comment.as_str()),
        })
    }

    /// Each record whose comment the export writes otherwise than the zone holds it: a record with
    /// a mark whose comment has a word that [`RecordComment::after_a_mark`] writes with a space
    /// (decision 269). A file holds such a comment only on a record with no mark, which an update
    /// then gave a time.
    pub fn respaced(&self) -> Vec<&Record<'static>> {
        self.notes()
            .into_iter()
            .filter(|(record, notes)| {
                let marked = notes.expiry().is_some() || self.time_of(record).is_some();
                notes.comment().is_some_and(|comment| {
                    let expiry = self.record_expiry && comment.expiry_words > 0;
                    marked && (comment.mark_words > 0 || expiry)
                })
            })
            .map(|(record, _)| record)
            .collect()
    }

    /// Each record with notes, served then turned off, with its notes, in canonical DNS order. The
    /// SOA is not among them.
    pub fn notes(&self) -> Vec<(&Record<'static>, &Notes)> {
        if self.notes.is_empty() {
            return Vec::new();
        }
        let mut noted: Vec<(&Record<'static>, &Notes)> = self
            .holds()
            .chain(self.turned_off())
            .filter_map(|record| Some((record, self.notes_of(record)?)))
            .collect();
        noted.sort_by(|(one, _), (other, _)| crate::canonical_order(one, other));
        noted
    }

    /// The notes that take the notes of this zone to those of `after`, as a frame states them
    /// (ADR-334 point 4): one for each record that `after` holds, served or off, whose notes
    /// differ by its identity, with its notes in `after`, or none for a clear. The records with
    /// notes in `after` come first, in canonical DNS order. The comment of the SOA is apart, and
    /// follows the SOA. The checkpoint gives them to `Document::apply` (rule 11).
    pub fn noted_to(&self, after: &Zone) -> Vec<Noted> {
        let mut noted: Vec<Noted> = after
            .notes()
            .into_iter()
            .filter(|(record, notes)| self.notes_of(record) != Some(*notes))
            .map(|(record, notes)| Noted {
                record: record.clone(),
                notes: Some(notes.clone()),
            })
            .collect();
        let cleared: HashSet<&RecordKey> = self
            .notes
            .keys()
            .filter(|key| !after.notes.contains_key(*key))
            .collect();
        if !cleared.is_empty() {
            let held = after.holds().chain(after.turned_off());
            noted.extend(
                held.filter(|record| cleared.contains(&record_key(record)))
                    .map(|record| Noted {
                        record: record.clone(),
                        notes: None,
                    }),
            );
        }
        noted
    }

    /// The octets that the notes of the zone add to [`Zone::export`] at most, the comment of the
    /// SOA included. Each note is of a record that the zone holds, as [`Zone::keep_notes`] keeps
    /// them, so the sum costs the notes and not the records.
    pub(crate) fn notes_text_bound(&self) -> u64 {
        self.notes.values().map(Notes::text_bound).fold(
            comment_text_bound(self.soa_comment.as_ref()),
            u64::saturating_add,
        )
    }

    /// Take `notes` as the notes of this zone, each of a record that it serves or holds turned off
    /// and that is no SOA, and `soa` as the comment of its SOA. The other keys go: a note of a
    /// record that left the zone would otherwise come back with a record of its identity. The map
    /// is settled as it is stored, because [`Zone::footprint`] reads its capacity.
    pub(crate) fn keep_notes(
        &mut self,
        notes: HashMap<RecordKey, Notes>,
        soa: Option<RecordComment>,
    ) {
        self.soa_comment = soa;
        self.notes = match notes.is_empty() {
            true => notes,
            false => {
                let held: HashSet<RecordKey> = self
                    .holds()
                    .chain(self.turned_off())
                    .map(record_key)
                    .collect();
                notes
                    .into_iter()
                    .filter(|(key, _)| key.1 != RecordType::SOA && held.contains(key))
                    .collect()
            }
        };
        self.notes.shrink_to_fit();
    }

    /// Take the notes `noted` of a frame of the journal: each states the whole notes of its record,
    /// by its identity, and one with neither a comment nor an expiry time takes them away (ADR-334
    /// point 4). The caller ran [`Zone::onto`] on the same frame, which refuses a note of a record
    /// that this zone does not hold, served or off, and `Zone::alone`, which refuses a note of the
    /// SOA (review NR-A-002). The map is settled again, as [`Zone::keep_notes`] settles it.
    pub(crate) fn take_noted(&mut self, noted: &[Noted]) {
        if noted.is_empty() {
            return;
        }
        for noted in noted {
            let key = record_key(&noted.record);
            match &noted.notes {
                Some(notes) => {
                    self.notes.insert(key, notes.clone());
                }
                None => {
                    self.notes.remove(&key);
                }
            }
        }
        self.debug_assert_notes_held();
        self.notes.shrink_to_fit();
    }

    /// Take `changed`, what a fold did to the notes of the zone that it started from, by identity:
    /// the notes that a record took, or `None` where it lost them. Each record that took notes is
    /// one that this zone holds, as [`Zone::onto`] checks it for each note of the run.
    pub(crate) fn take_changed_notes(&mut self, changed: HashMap<RecordKey, Option<Notes>>) {
        if changed.is_empty() {
            return;
        }
        for (key, notes) in changed {
            match notes {
                Some(notes) => self.notes.insert(key, notes),
                None => self.notes.remove(&key),
            };
        }
        self.debug_assert_notes_held();
        self.notes.shrink_to_fit();
    }

    /// In a build with debug assertions, that each note of the zone is of a record that it holds,
    /// served or off, and none of the SOA, as [`Zone::keep_notes`] keeps them (review NR-A-002).
    fn debug_assert_notes_held(&self) {
        if cfg!(debug_assertions) {
            let held: HashSet<RecordKey> = self
                .holds()
                .chain(self.turned_off())
                .map(record_key)
                .collect();
            debug_assert!(
                self.notes
                    .keys()
                    .all(|key| key.1 != RecordType::SOA && held.contains(key)),
                "a note of a record that the zone does not hold, or of the SOA"
            );
        }
    }

    /// The expiry time of the record of `key`, served or turned off, by its identity.
    pub(crate) fn expiry_of_key(&self, key: &RecordKey) -> Option<Expiry> {
        self.notes.get(key).and_then(Notes::expiry)
    }

    /// The canonical data of each NS record that the apex serves with an expiry time, which the
    /// working sets of an update read (ADR-334 point 5). Empty in a zone with no note.
    pub(crate) fn timed_apex_ns(&self) -> HashSet<Vec<u8>> {
        if self.notes.is_empty() {
            return HashSet::new();
        }
        self.held_at(&self.apex)
            .filter(|record| {
                record.record_type() == RecordType::NS && self.expiry_of(record).is_some()
            })
            .map(|record| crate::canonical_data(&record.rdata))
            .collect()
    }

    /// Refuse a zone whose apex serves no NS record without an expiry time, as
    /// [`ZoneError::ApexNsExpiry`] says (ADR-334 point 5). Every builder of a zone runs it on the
    /// zone with its notes final: the read of its files, and each change of its records, after the
    /// notes of the change. A zone with no note, a stopped zone and a zone of this build hold no
    /// expiry time, so they pass at once.
    pub(crate) fn check_apex_ns_expiry(&self) -> Result<(), ZoneError> {
        if self.notes.is_empty() || apex_ns_expiry_unchecked() {
            return Ok(());
        }
        let kept = self
            .held_at(&self.apex)
            .filter(|record| record.record_type() == RecordType::NS)
            .any(|record| self.expiry_of(record).is_none());
        match kept {
            true => Ok(()),
            false => Err(ZoneError::ApexNsExpiry {
                id: self.id.clone(),
                apex: self.apex.clone(),
            }),
        }
    }
}

/// What a zone built again from records takes as its notes: those of the zone before, by the
/// identity of each record that it still holds, and then what a change states of them. The rule of
/// [`Zone::check_apex_ns_expiry`] runs after the last of them, so a frame whose notes mend what its
/// removals broke replays.
pub(crate) enum NotesAfter<'n> {
    /// The notes of the zone before alone: an update, a record change and a sweep.
    Carried,
    /// Then the notes of one frame of the journal ([`Zone::take_noted`]).
    Frame(&'n [Noted]),
    /// Then what a run of frames did to the notes ([`Zone::take_changed_notes`]).
    Run(HashMap<RecordKey, Option<Notes>>),
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Set while [`without_apex_ns_expiry`] runs on this thread.
    static APEX_NS_EXPIRY_UNCHECKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether this thread runs inside [`without_apex_ns_expiry`].
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
fn apex_ns_expiry_unchecked() -> bool {
    APEX_NS_EXPIRY_UNCHECKED.with(std::cell::Cell::get)
}

/// Always no in a build without the hook of [`without_apex_ns_expiry`].
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
fn apex_ns_expiry_unchecked() -> bool {
    false
}

/// Run `run` with no check of [`ZoneError::ApexNsExpiry`] on this thread, and check again when
/// `run` returns or panics. For a test of another crate that needs what a build before the rule
/// took, such as a revision of the build of task 10 to roll back to. Every other rule of a zone
/// still runs, and another thread still checks. The feature `test-support` turns it on in a build
/// with debug assertions, which a crate names in its `[dev-dependencies]` alone.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn without_apex_ns_expiry<T>(run: impl FnOnce() -> T) -> T {
    /// Gives the state before it back on its drop, a panic included.
    struct Held(bool);
    impl Drop for Held {
        fn drop(&mut self) {
            APEX_NS_EXPIRY_UNCHECKED.with(|held| held.set(self.0));
        }
    }
    let _held = Held(APEX_NS_EXPIRY_UNCHECKED.with(|held| held.replace(true)));
    run()
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost (`04-command-write-path.md`).
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn without_apex_ns_expiry() {}
