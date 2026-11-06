//! The notes of a record: its comment, which the API and the console read (ADR-334 point 1,
//! `11-console-parity/01-zone-editing.md`).
//!
//! A note is no data of a record. It goes on no wire, it changes no answer, no serial and no
//! digest, and the zone keeps it beside its records, by the identity of each record. The comment
//! of the SOA is apart, because each move of the serial gives the SOA another identity.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use dns_proto::{Record, RecordType};

use crate::{RecordKey, Zone, record_key};

#[cfg(test)]
mod tests;

/// The comment of one record: the text after the marks of the comment on the line where the
/// record ends, with the blanks at both ends removed (ADR-334 point 1). Never empty, and never with
/// a space, a tab or a CR at either end. The reader takes a comment of any length, so a file that
/// loads today keeps loading.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RecordComment {
    text: Box<str>,
    /// How many words of the text start `;refreshed=`, each of which the export writes as
    /// `; refreshed=` on a line with a mark (decision 269).
    mark_words: usize,
}

impl RecordComment {
    /// The comment of the text `text` after the marks, or `None` where only blanks are left. The
    /// blanks are those of a comment ([`crate::master::comment_blank`]).
    pub(crate) fn read(text: &str) -> Option<Self> {
        let blank = |letter: char| {
            u8::try_from(letter).is_ok_and(|byte| crate::master::comment_blank(&byte))
        };
        let text = text.trim_matches(blank);
        let mark_words = text
            .as_bytes()
            .split(crate::master::comment_blank)
            .filter(|word| word.starts_with(crate::master::REFRESHED.as_bytes()))
            .count();
        (!text.is_empty()).then(|| Self {
            text: text.into(),
            mark_words,
        })
    }

    /// The text of the comment as the export writes it on a line with a `;refreshed=` mark: each
    /// word that starts `;refreshed=` with a space after its `;`, so the reader reads it as text of
    /// the comment and not as a second mark (decision 269). The words are those that blanks
    /// delimit, as the reader cuts them. The text itself where it has no such word.
    pub fn after_a_mark(&self) -> Cow<'_, str> {
        if self.mark_words == 0 {
            return Cow::Borrowed(&self.text);
        }
        let mark = crate::master::REFRESHED.as_bytes();
        let bytes = self.text.as_bytes();
        let mut out = String::with_capacity(self.text.len() + self.mark_words);
        let mut from = 0;
        for at in 0..bytes.len() {
            let starts = at == 0 || bytes.get(at - 1).is_some_and(crate::master::comment_blank);
            if starts && bytes.get(at..).is_some_and(|rest| rest.starts_with(mark)) {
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

impl core::fmt::Display for RecordComment {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(&self.text)
    }
}

/// The notes of one record, served or turned off. The zone holds the notes of a record only where
/// it has one, so a `Notes` is never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notes {
    comment: Option<RecordComment>,
}

impl Notes {
    /// The notes of a record with the comment `comment`.
    pub(crate) fn of_comment(comment: RecordComment) -> Self {
        Self {
            comment: Some(comment),
        }
    }

    /// The comment of the record, where it has one.
    pub fn comment(&self) -> Option<&RecordComment> {
        self.comment.as_ref()
    }

    /// The octets that the notes add to the line of their record in [`Zone::export`] at most
    /// (ADR-334 point 5).
    pub(crate) fn text_bound(&self) -> u64 {
        comment_text_bound(self.comment.as_ref())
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
/// `; refreshed=` after a mark (decision 269). After a mark, the export writes one blank alone.
pub(crate) fn comment_text_bound(comment: Option<&RecordComment>) -> u64 {
    comment.map_or(0, |comment| {
        u64::try_from(comment.len().saturating_add(comment.mark_words))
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

    /// The comment of the SOA of the zone, apart from the notes by identity, because each move of
    /// the serial gives the SOA another identity (ADR-334 point 1).
    pub fn soa_comment(&self) -> Option<&RecordComment> {
        self.soa_comment.as_ref()
    }

    /// The comment of `record` as [`Zone::export`] writes it: [`RecordComment::after_a_mark`] on
    /// a record with a time, whose line ends in its mark, and the comment itself on any other
    /// (decision 269).
    pub fn comment_as_written(&self, record: &Record<'_>) -> Option<Cow<'_, str>> {
        let comment = self.comment_of(record)?;
        Some(match self.time_of(record) {
            Some(_) => comment.after_a_mark(),
            None => Cow::Borrowed(comment.as_str()),
        })
    }

    /// Each record whose comment the export writes otherwise than the zone holds it: a record with
    /// a time whose comment has a word that starts `;refreshed=` (decision 269). A file holds such a
    /// comment only on a record with no mark, which an update then gave a time.
    pub fn respaced(&self) -> Vec<&Record<'static>> {
        self.notes()
            .into_iter()
            .filter(|(record, notes)| {
                self.time_of(record).is_some()
                    && notes
                        .comment()
                        .is_some_and(|comment| comment.mark_words > 0)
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

    /// This zone without the notes of `left`, the identities that left it in a run of the journal
    /// and came back later in the run. A replay of the run one transaction at a time drops their
    /// notes where they leave, and the fold of the run drops them here.
    pub(crate) fn forget_notes(mut self, left: &HashSet<RecordKey>) -> Self {
        if !left.is_empty() && !self.notes.is_empty() {
            self.notes.retain(|key, _| !left.contains(key));
            self.notes.shrink_to_fit();
        }
        self
    }
}
