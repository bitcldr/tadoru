//! A master file as it was written, with each record mapped to the lines that hold it
//! (`09-authoritative-zones/04-zone-files.md`).
//!
//! The reader builds the records of a zone, and on request a [`Document`] beside them: the text of
//! [`crate::Files::START`], the span of each entry in it, whether the entry wrote its owner, the
//! origin in force at it, and what the entry holds. [`Document::apply`] writes a change of the
//! zone back into the text, with every other line kept as it was. The reader builds one only when
//! a caller asks, because it holds the text and a second copy of every record.

use core::fmt::Write as _;
use std::collections::HashMap;
use std::ops::Range;

use dns_proto::{Name, Record};

use crate::Change;

/// A master file as it was written, with each record mapped to the lines that hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The text of [`crate::Files::START`], byte for byte.
    text: String,
    /// The entries of that text that hold a record or an ANAME, in the order of the text.
    entries: Vec<Entry>,
    /// Whether the text holds an `$INCLUDE` line. The records of an included file have no entry
    /// here, so a change to such a zone cannot be mapped onto this text alone.
    includes: bool,
    /// The origin in force at the end of the text, where an added record goes last.
    end_origin: Option<Name<'static>>,
    /// Whether an entry takes the last lifetime stated above it, with no `$TTL` in force. A change
    /// above such an entry moves its lifetime, and rule 7 is not here yet.
    inherits: bool,
    /// The line end of the text, CRLF where its first line ends so, which an added line takes.
    line_end: &'static str,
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
    pub(crate) held: Held,
}

/// What one entry of the file holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Held {
    /// A record that the zone serves.
    Record(Record<'static>),
    /// An ANAME, which has no wire form (`03-aname.md`).
    Aname(crate::Aname),
}

impl Held {
    fn owner(&self) -> &Name<'static> {
        match self {
            Self::Record(record) => &record.name,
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

/// A record as [`Change`] counts it: its owner as written, its type, its data and its lifetime.
type Identity = (Vec<u8>, u16, Vec<u8>, u32);

fn identity(record: &Record<'_>) -> Identity {
    let mut data = Vec::new();
    record.rdata.write(&mut data);
    (
        record.name.wire().to_vec(),
        record.record_type().value(),
        data,
        record.ttl.seconds(),
    )
}

/// An owner as a set compares it, in any case.
fn owner_key(name: &Name<'_>) -> Vec<u8> {
    name.wire().to_ascii_lowercase()
}

impl Document {
    /// A document of `text` with no entry yet.
    pub(crate) fn new(text: &str) -> Self {
        let crlf = text
            .split_once('\n')
            .is_some_and(|(line, _)| line.ends_with('\r'));
        Self {
            text: text.to_owned(),
            entries: Vec::new(),
            includes: false,
            end_origin: None,
            inherits: false,
            line_end: if crlf { "\r\n" } else { "\n" },
        }
    }

    /// Note an entry that takes the last lifetime stated above it.
    pub(crate) fn inherit(&mut self) {
        self.inherits = true;
    }

    /// Add the next entry of the text.
    pub(crate) fn push(&mut self, entry: Entry) {
        self.entries.push(entry);
    }

    /// Note an `$INCLUDE` line of the text.
    pub(crate) fn include(&mut self) {
        self.includes = true;
    }

    /// Note the origin in force where the text ends.
    pub(crate) fn end(&mut self, origin: Name<'static>) {
        self.end_origin = Some(origin);
    }

    /// The text with `change` applied, every line that the change does not touch byte for byte.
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
    /// The records go in the order of `change`, and an added line ends as the lines of the text
    /// end. A change that does not map gives [`Rewrite::Canonical`]: a removed record that no
    /// entry holds, and any change to a text that it cannot keep the meaning of. That is a zone
    /// that `$INCLUDE` splits, a text where an entry takes the last lifetime stated above it with
    /// no `$TTL` in force, which a change above it would move, and a text whose last byte is a
    /// backslash that escapes nothing, which a line added after it would join.
    pub fn apply(&self, change: &Change) -> Result<String, Rewrite> {
        if self.includes || self.inherits || ends_in_escape(&self.text) {
            return Err(Rewrite::Canonical);
        }
        let gone = self.removed(change)?;
        let added = self.places(change);

        let mut out = String::with_capacity(self.text.len());
        let mut cursor = 0;
        // The owner that an entry with none written would take here, as the text so far gives it.
        let mut last: Option<&Name<'static>> = None;
        for (at, entry) in self.entries.iter().enumerate() {
            out.push_str(self.slice(cursor..entry.span.start)?);
            cursor = entry.span.end;
            if !gone.get(at).copied().unwrap_or(false) {
                let owner = entry.held.owner();
                let inherits = last.is_some_and(|last| last.eq_exact(owner));
                if !entry.owner_written && !inherits {
                    write_owner(&mut out, owner, &entry.origin)?;
                }
                out.push_str(self.slice(entry.span.clone())?);
                last = Some(owner);
            }
            for record in added.get(&Some(at)).into_iter().flatten() {
                write_record(&mut out, record, &entry.origin, self.line_end)?;
                last = Some(&record.name);
            }
        }
        out.push_str(self.slice(cursor..self.text.len())?);
        let end = self.end_origin.as_ref().ok_or(Rewrite::Canonical)?;
        for record in added.get(&None).into_iter().flatten() {
            write_record(&mut out, record, end, self.line_end)?;
        }
        Ok(out)
    }

    /// Which entries the removed records of `change` take out, one entry for each.
    fn removed(&self, change: &Change) -> Result<Vec<bool>, Rewrite> {
        let mut holding: HashMap<Identity, Vec<usize>> = HashMap::new();
        for (at, entry) in self.entries.iter().enumerate().rev() {
            if let Held::Record(record) = &entry.held {
                holding.entry(identity(record)).or_default().push(at);
            }
        }
        let mut gone = vec![false; self.entries.len()];
        for record in &change.removed {
            let at = holding
                .get_mut(&identity(record))
                .and_then(Vec::pop)
                .ok_or(Rewrite::Canonical)?;
            if let Some(slot) = gone.get_mut(at) {
                *slot = true;
            }
        }
        Ok(gone)
    }

    /// The added records of `change` by the entry they go after, or `None` for the end of the text.
    fn places<'c>(&self, change: &'c Change) -> HashMap<Option<usize>, Vec<&'c Record<'static>>> {
        let mut by_type: HashMap<(Vec<u8>, Option<u16>), usize> = HashMap::new();
        let mut by_owner: HashMap<Vec<u8>, usize> = HashMap::new();
        for (at, entry) in self.entries.iter().enumerate() {
            let owner = owner_key(entry.held.owner());
            let rtype = match &entry.held {
                Held::Record(record) => Some(record.record_type().value()),
                Held::Aname(_) => None,
            };
            by_type.insert((owner.clone(), rtype), at);
            by_owner.insert(owner, at);
        }
        let mut places: HashMap<Option<usize>, Vec<&'c Record<'static>>> = HashMap::new();
        for record in &change.added {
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

/// Write `owner` relative to `origin` in front of an entry that took its owner from the line above,
/// whose first line starts with a space or a tab.
fn write_owner(out: &mut String, owner: &Name<'_>, origin: &Name<'_>) -> Result<(), Rewrite> {
    crate::export::relative(out, owner, origin).map_err(|_| Rewrite::Canonical)
}

/// Whether `text` ends in a backslash that no backslash before it escapes, with no line end after
/// it. The reader takes it as the end of a word, and a line end written after it would be escaped.
fn ends_in_escape(text: &str) -> bool {
    let escapes = text.bytes().rev().take_while(|byte| *byte == b'\\').count();
    escapes % 2 == 1
}

/// One added record on a line of its own, which ends in `line_end`: the owner relative to
/// `origin`, the lifetime, the class and the type, then the data as the export writes it.
fn write_record(
    out: &mut String,
    record: &Record<'_>,
    origin: &Name<'_>,
    line_end: &str,
) -> Result<(), Rewrite> {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push_str(line_end);
    }
    let mut line = || -> core::fmt::Result {
        crate::export::relative(out, &record.name, origin)?;
        let (ttl, rtype) = (record.ttl.seconds(), record.record_type());
        write!(out, " {ttl} IN {rtype} ")?;
        crate::export::write_data(out, record)?;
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
            file.records.len() + file.anames.len(),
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
                Held::Record(record) => (&record.name, record.ttl),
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
            };
            let want = match &entry.held {
                Held::Record(record) => format!("{:?}", [record]),
                Held::Aname(aname) => format!("{:?}", [aname]),
            };
            assert_eq!(got, want, "{alone:?}");
        }
        outside.push_str(text.get(after..).unwrap());
        let (left, _) = read(&outside);
        let left = (left.records.len(), left.anames.len());
        assert_eq!(left, (0, 0), "{outside:?}");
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
    /// absolute and its lifetime stated, as the reader of 6184ce7 reads the text.
    ///
    /// The SOA stands on one line, over three with the serial on a line of its own, or after an NS
    /// line whose owner it takes. Each record writes its owner or takes the one above, states its
    /// lifetime or not, and holds an address, a quoted string with `;` and `(` inside, or an MX. A
    /// `(` stands before the owner, after the class, or nowhere, with a comment inside it or not,
    /// or alone on an indented line before the rest of an entry that takes the owner above. The
    /// lines end in LF or CRLF, and the last one has a line end or not.
    ///
    /// The reader marks an entry indented where a blank or a CR follows a `(` that opens it, and
    /// reads such an entry with a written owner as another one (`04-zone-files.md`). So such a `(`
    /// comes before an indented line alone.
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
            let place = pick(4);
            if place == 3 || place == 0 && (note.starts_with(' ') || eol == "\r\n") {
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
        ];
        for part in parts {
            assert!(made(part), "no layout holds {part:?}");
        }
        assert!(layouts.iter().any(|text| !text.ends_with('\n')));
    }

    /// The reader of the records gives each layout the records that the generator wrote, as the
    /// reader of 6184ce7 read them. The document changes nothing of what it reads.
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
        }
    }

    fn adding(lines: &[&str]) -> Change {
        Change {
            removed: Vec::new(),
            added: lines.iter().map(|line| record(line)).collect(),
        }
    }

    const HEAD: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n  IN NS ns\n";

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

    /// For each text, the removal of each record, an add at the owner of each record, and both at
    /// once each give a text that reads back as the changed zone: the records of the text, less
    /// the removed, with the added. The ANAMEs stay. The fuzz target `zone_rewrite` is to hold the
    /// same rule.
    #[test]
    fn the_applied_text_reads_back_as_the_changed_zone() {
        let texts = [
            format!(
                "{HEAD}www IN A 192.0.2.1\n IN AAAA 2001:db8::1\n\n; c\n IN TXT \"x\"\nns IN A 192.0.2.53"
            ),
            format!(
                "{HEAD}$ORIGIN lab.home.arpa.\n@ IN A 192.0.2.1\n IN ANAME lb.example.net.\n\
                     nas 60 IN A 192.0.2.5\n IN A 192.0.2.6\n$ORIGIN home.arpa.\nx IN TXT \"y\"\n"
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
            // No `$TTL`, and records that take the lifetime stated above them, which waits for
            // rule 7: each change gives the canonical fallback.
            String::from(
                "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\nwww 60 IN A 192.0.2.1\n\
                 \x20IN AAAA 2001:db8::1\nmail IN A 192.0.2.25\n",
            ),
        ];
        let layouts = (0..60).map(layout);
        let mut fallbacks = 0;
        for text in texts.iter().cloned().chain(layouts) {
            let text = &text;
            let (file, document) = read(text);
            assert_eq!(document.inherits, text == texts.last().unwrap(), "{text:?}");
            for record in &file.records {
                let mut add = self::record("x 60 IN TXT \"added\"");
                add.name = record.name.clone();
                let added = vec![add];
                for change in [
                    Change {
                        removed: vec![record.clone()],
                        added: Vec::new(),
                    },
                    Change {
                        removed: Vec::new(),
                        added: added.clone(),
                    },
                    Change {
                        removed: vec![record.clone()],
                        added,
                    },
                ] {
                    let result = match document.apply(&change) {
                        Ok(result) => result,
                        Err(Rewrite::Canonical) => {
                            assert!(document.inherits, "{text:?}\n{change:?}");
                            fallbacks += 1;
                            continue;
                        }
                    };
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
                }
            }
        }
        // Three changes for each of the five records of the last text.
        assert_eq!(fallbacks, 15);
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
}
