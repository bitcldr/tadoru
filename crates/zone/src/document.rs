//! A master file as it was written, with each record mapped to the lines that hold it
//! (`09-authoritative-zones/04-zone-files.md`).
//!
//! The reader builds the records of a zone, and on request a [`Document`] beside them: the text of
//! [`crate::Files::START`], the span of each entry in it, whether the entry wrote its owner, the
//! origin in force at it, and what the entry holds. A change to the zone can then be written back into the text with every
//! other line kept as it was. The reader builds one only when a caller asks, because it holds the
//! text and a second copy of every record.

use std::ops::Range;

use dns_proto::{Name, Record};

/// A master file as it was written, with each record mapped to the lines that hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Document {
    /// The text of [`crate::Files::START`], byte for byte.
    text: String,
    /// The entries of that text that hold a record or an ANAME, in the order of the text.
    entries: Vec<Entry>,
    /// Whether the text holds an `$INCLUDE` line. The records of an included file have no entry
    /// here, so a change to such a zone cannot be mapped onto this text alone.
    includes: bool,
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
    /// The origin in force at the entry, which a relative name written here reads against.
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

impl Document {
    /// A document of `text` with no entry yet.
    pub(crate) fn new(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            entries: Vec::new(),
            includes: false,
        }
    }

    /// Add the next entry of the text.
    pub(crate) fn push(&mut self, entry: Entry) {
        self.entries.push(entry);
    }

    /// Note an `$INCLUDE` line of the text.
    pub(crate) fn include(&mut self) {
        self.includes = true;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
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
}
