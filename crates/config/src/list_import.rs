//! The import of names into the manual lists of `blocking.toml`, and the export of them.
//!
//! The code of `tadoru blocklist import` and `export` that does not touch a file, a lock or the
//! server. It reads bytes and text and answers text, so the command line and a route share it.
//! The command line reads the file and prints. This module only decides what the names are and
//! what the new text of `blocking.toml` is.
//!
//! See `docs/11-console-parity/02-allow-and-block-lists.md`, "The import and the export of the
//! entries".

use std::collections::BTreeSet;

use crate::blocking::{self, Blocking};

/// Which of the two manual lists a call is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// The names this operator allows whatever a list says.
    Allow,
    /// The names this operator blocks whatever a list says.
    Block,
}

impl Which {
    /// The key in `blocking.toml`, which is also the word on the command line.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }
}

/// Why a file was refused: the line that is at fault, where one line is, and the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The line of the file, counting from one. `None` where the whole file is at fault.
    pub line: Option<usize>,
    /// What is wrong, as a clause that follows the name of the file and the line: `is not a name,
    /// so nothing was imported: ...`, or `holds no names`.
    pub reason: String,
}

impl Refused {
    /// The message of the command line: the name of the file, the line where there is one, and
    /// the reason.
    #[must_use]
    pub fn said_of(&self, from: &str) -> String {
        match self.line {
            Some(at) => format!("{from} line {at} {}", self.reason),
            None => format!("{from} {}", self.reason),
        }
    }

    /// A refusal of one line.
    fn of_line(at: usize, reason: String) -> Self {
        Self {
            line: Some(at),
            reason,
        }
    }
}

/// What an import will write, and the counts the report needs.
#[derive(Debug)]
pub struct Written {
    /// The whole file, as the revision will hold it.
    pub content: String,
    /// How many entries this adds.
    pub added: usize,
    /// How many of what was read are there already.
    pub already: usize,
    /// The address the added rules answer with, where any of them asked for one.
    pub address: Option<String>,
}

/// What an export writes: the manual entries of one list, one name per line, sorted.
///
/// The entries only. The names inside a source belong to the source, and writing two million
/// of them makes a copy of somebody else's list with the provenance stripped off
/// (`04-blocking-and-first-deploy/01-blocklist-engine.md`).
///
/// A function of the entries and nothing else, so a test reads the text rather than capturing
/// standard output.
#[must_use]
pub fn exported(blocking: &Blocking, which: Which) -> String {
    let entries = match which {
        Which::Allow => blocking.allows(),
        Which::Block => blocking.blocks(),
    };
    let mut lines: Vec<(String, Option<String>)> = entries
        .iter()
        .map(|entry| {
            (
                blocklist::text_of(entry.name().encoded()),
                entry.note().map(ToString::to_string),
            )
        })
        .collect();
    lines.sort();

    let mut out = String::new();
    for (name, note) in lines {
        // A note is what somebody wrote for the next reader, so it goes where a reader sees
        // it. It is a comment, so reading this file back does not carry it into the
        // configuration. `manual/blocking.md` says so.
        if let Some(note) = note {
            for piece in note.lines() {
                out.push_str("# ");
                out.push_str(piece);
                out.push('\n');
            }
        }
        out.push_str(&name);
        out.push('\n');
    }
    out
}

/// The names a file of names holds, or the first line that is not one.
///
/// Every format the reader takes: a plain name, a `*.name` line, and a hosts line to one of
/// the addresses that mean "block". A comment and a blank line are skipped. Anything else
/// refuses the whole file, and the refusal names the line and says what is wrong with it,
/// which is what `Invalid` carries the reason for.
///
/// Bytes rather than text, and `read_each` rather than `read_line`. A line that is not UTF-8
/// is a line the reader calls invalid with a reason, and reading the file as text refused it
/// earlier with a worse message. A hosts line holds one address and one or more names, and
/// `read_line` gives back only the first of them, so `0.0.0.0 a.example b.example` imported
/// half of itself. Found by review.
///
/// # Errors
///
/// [`Refused`] with the line, for a line that is not a name, and with no line for a file that
/// holds no name.
pub fn names_in(body: &[u8]) -> Result<Vec<blocklist::Name>, Refused> {
    let reading = blocklist::Reading::default();
    let mut names = Vec::new();
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    for (at, line) in body.split(|byte| *byte == b'\n').enumerate() {
        let at = at + 1;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut refused = None;
        blocklist::read_each(line, reading, |read| match read {
            blocklist::Line::Block { name, .. } | blocklist::Line::Allow { name, .. } => {
                names.push(name);
            }
            blocklist::Line::Ignored => {}
            blocklist::Line::Unsupported(_) if refused.is_none() => {
                refused = Some(Refused::of_line(
                    at,
                    "is a rule this build does not read, so nothing was imported".to_string(),
                ));
            }
            // A `$badfilter` line cancels a rule in the list it came from. An import has no list to
            // cancel in, so it is a line this cannot take rather than a rule to add.
            blocklist::Line::Cancel { .. } if refused.is_none() => {
                refused = Some(Refused::of_line(
                    at,
                    "cancels a rule in the list it came from, which your own entries have none \
                     of, so nothing was imported"
                        .to_string(),
                ));
            }
            blocklist::Line::Invalid(why) if refused.is_none() => {
                refused = Some(Refused::of_line(
                    at,
                    format!("is not a name, so nothing was imported: {why}"),
                ));
            }
            _ => {}
        });
        if let Some(refused) = refused {
            return Err(refused);
        }
    }
    if names.is_empty() {
        return Err(Refused {
            line: None,
            reason: "holds no names".to_string(),
        });
    }
    Ok(names)
}

/// `blocking.toml` with these names added to one of its lists.
///
/// Through `toml_edit`, so the comments and the layout somebody wrote survive an import. The
/// count of what was added and what was already there is what the command prints.
///
/// Both ways a file can write the list are read and kept: `[[allow]]` tables, and an
/// `allow = [{ name = "..." }]` array. Writing an array of tables over an inline array threw
/// the inline entries away. Found by review.
///
/// # Errors
///
/// The text that says why: `blocking.toml` does not read, or the list would pass
/// [`blocking::MAX_ENTRIES`].
pub fn with_names(text: &str, which: Which, names: &[blocklist::Name]) -> Result<Written, String> {
    let mut document = parsed(text)?;

    let key = which.key();
    let held: BTreeSet<String> = match document.get(key) {
        // `[[allow]]`, one table per entry.
        Some(toml_edit::Item::ArrayOfTables(tables)) => tables
            .iter()
            .filter_map(|table| table.get("name")?.as_str().map(normalized))
            .collect(),
        // `allow = [{ name = "..." }]`, which is the same thing written inline.
        Some(item) => item
            .as_array()
            .map(|array| {
                array
                    .iter()
                    .filter_map(|value| value.as_inline_table()?.get("name")?.as_str())
                    .map(normalized)
                    .collect()
            })
            .unwrap_or_default(),
        None => BTreeSet::new(),
    };

    // A name is compared the way the reader gives it back, which is lower case and without a
    // trailing dot. So a file naming `ADS.Example.COM.` does not gain a second entry for a
    // name the configuration already holds. Comparing the raw text missed that. Found by
    // review.
    let mut adding: Vec<String> = Vec::new();
    let mut already = 0;
    let mut seen = BTreeSet::new();
    for name in names {
        let text = blocklist::text_of(name.encoded());
        if held.contains(&text) || !seen.insert(text.clone()) {
            already += 1;
            continue;
        }
        adding.push(text);
    }
    let total = held.len() + adding.len();
    if total > blocking::MAX_ENTRIES {
        return Err(format!(
            "this would make {total} entries in the {key} list, and the file carries {}. \
             Nothing was imported",
            blocking::MAX_ENTRIES
        ));
    }

    // Added in the shape the file already uses, so an import does not rewrite how somebody
    // chose to write their own file.
    match document.get_mut(key) {
        Some(toml_edit::Item::Value(value)) if value.as_array().is_some() => {
            let array = value.as_array_mut().ok_or("an array")?;
            for name in &adding {
                let mut entry = toml_edit::InlineTable::new();
                entry.insert("name", name.as_str().into());
                array.push(toml_edit::Value::InlineTable(entry));
            }
        }
        _ => {
            let mut tables = document
                .get(key)
                .and_then(toml_edit::Item::as_array_of_tables)
                .cloned()
                .unwrap_or_default();
            for name in &adding {
                let mut table = toml_edit::Table::new();
                table.insert("name", toml_edit::value(name.as_str()));
                tables.push(table);
            }
            document.insert(key, toml_edit::Item::ArrayOfTables(tables));
        }
    }

    Ok(Written {
        content: document.to_string(),
        added: adding.len(),
        already,
        address: None,
    })
}

/// `blocking.toml` as a document to edit, or what is wrong with it.
///
/// Through the strict read of `crate::toml_text`: with no revision running, the text is the
/// checkout as somebody wrote it, and a broken one such as `==\n.=` panicked `toml_edit` 0.23.10.
///
/// # Errors
///
/// The text that says why the file does not read.
pub fn parsed(text: &str) -> Result<toml_edit::DocumentMut, String> {
    crate::toml_text::editable(text).map_err(|error| format!("{}: {error}", blocking::FILE))
}

/// One name as the reader gives it back: lower case, and no trailing dot.
///
/// A name this server cannot read at all keeps its own text, because the configuration check
/// refuses that file anyway and this is only deciding whether a name is already there.
#[must_use]
pub fn normalized(text: &str) -> String {
    match blocklist::Name::new(text.as_bytes()) {
        Ok(name) => blocklist::text_of(name.encoded()),
        Err(_) => text.to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn text_of(names: &[blocklist::Name]) -> Vec<String> {
        names
            .iter()
            .map(|name| blocklist::text_of(name.encoded()))
            .collect()
    }

    /// A line of every kind that the reader takes gives its names, and a comment gives none.
    #[test]
    fn names_are_read_from_every_format() {
        let body = b"# a comment\n\nplain.example\n*.wild.example\n0.0.0.0 a.example b.example\r\n";
        let names = names_in(body).unwrap();
        assert_eq!(
            text_of(&names),
            ["plain.example", "wild.example", "a.example", "b.example"]
        );
    }

    /// Each refusal of a line keeps its line, and the message is the one the command printed.
    #[test]
    fn a_refusal_of_a_line_keeps_its_line() {
        let refused = names_in(b"fine.example\n\nnot a name\n").unwrap_err();
        assert_eq!(refused.line, Some(3));
        assert!(
            refused
                .said_of("list.txt")
                .starts_with("list.txt line 3 is not a name, so nothing was imported: "),
            "{refused:?}"
        );

        let refused = names_in(b"fine.example\n||x.example^$badfilter\n").unwrap_err();
        assert_eq!(refused.line, Some(2));
        assert_eq!(
            refused.said_of("list.txt"),
            "list.txt line 2 cancels a rule in the list it came from, which your own entries \
             have none of, so nothing was imported"
        );

        let refused = names_in(b"fine.example\n/ads/\n").unwrap_err();
        assert_eq!(refused.line, Some(2));
        assert_eq!(
            refused.said_of("list.txt"),
            "list.txt line 2 is a rule this build does not read, so nothing was imported"
        );
    }

    /// A line that is not UTF-8 names itself, with a line, in place of refusing the whole file.
    #[test]
    fn a_line_that_is_not_utf8_names_its_line() {
        let refused = names_in(b"fine.example\n\xff\xfe\n").unwrap_err();
        assert_eq!(refused.line, Some(2));
    }

    /// A file with no name is refused as a whole, with no line.
    #[test]
    fn a_file_with_no_names_names_no_line() {
        for body in [&b""[..], b"\n", b"# only a comment\n"] {
            let refused = names_in(body).unwrap_err();
            assert_eq!(refused.line, None, "{body:?}");
            assert_eq!(refused.said_of("-"), "- holds no names");
        }
    }

    /// The names are added in the shape of the file, and a name held already is only counted.
    #[test]
    fn names_are_added_once_and_counted() {
        let names = names_in(b"new.example\nHeld.Example.\nnew.example\n").unwrap();
        let written = with_names(
            "# mine\n[[allow]]\nname = \"held.example\"\n",
            Which::Allow,
            &names,
        )
        .unwrap();
        assert_eq!((written.added, written.already), (1, 2));
        assert_eq!(
            written.content,
            "# mine\n[[allow]]\nname = \"held.example\"\n\n[[allow]]\nname = \"new.example\"\n"
        );

        let inline = with_names(
            "allow = [{ name = \"held.example\" }]\n",
            Which::Allow,
            &names,
        )
        .unwrap();
        assert_eq!(
            inline.content,
            "allow = [{ name = \"held.example\" }, { name = \"new.example\" }]\n"
        );
    }

    /// A list that would pass the bound is refused, and a file that does not read is too.
    #[test]
    fn the_bound_and_a_broken_file_are_refused() {
        let held: String = (0..blocking::MAX_ENTRIES)
            .map(|at| format!("[[block]]\nname = \"n{at}.example\"\n"))
            .collect();
        let names = names_in(b"one-more.example\n").unwrap();
        let error = with_names(&held, Which::Block, &names).unwrap_err();
        assert!(error.contains("Nothing was imported"), "{error}");
        // Another list is not counted against it.
        let other = with_names(&held, Which::Allow, &names).unwrap();
        assert_eq!((other.added, other.already), (1, 0));
        assert!(
            other
                .content
                .ends_with("[[allow]]\nname = \"one-more.example\"\n"),
            "{}",
            other.content
        );

        // One short of the bound, plus one name, is the bound itself, which is taken.
        let almost: String = (0..blocking::MAX_ENTRIES - 1)
            .map(|at| format!("[[block]]\nname = \"n{at}.example\"\n"))
            .collect();
        let full = with_names(&almost, Which::Block, &names).unwrap();
        assert_eq!((full.added, full.already), (1, 0));

        let error = with_names("==\n.=", Which::Allow, &names).unwrap_err();
        assert!(error.starts_with("blocking.toml: "), "{error}");
    }

    /// An export is sorted, and writes a note as a comment above its name.
    #[test]
    fn an_export_is_sorted_with_its_notes() {
        let blocking = Blocking::from_text(
            "[[allow]]\nname = \"b.example.com\"\nnote = \"one\\ntwo\"\n\n[[allow]]\nname = \
             \"a.example.net\"\n\n[[block]]\nname = \"c.example.org\"\n",
            std::path::Path::new(blocking::FILE),
        )
        .unwrap();
        assert_eq!(
            exported(&blocking, Which::Allow),
            "a.example.net\n# one\n# two\nb.example.com\n"
        );
        assert_eq!(exported(&blocking, Which::Block), "c.example.org\n");
    }
}
