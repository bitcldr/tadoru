//! The import of names into the manual lists of `blocking.toml`, the import of patterns into its
//! `[[regex]]` entries, and the export of the names.
//!
//! The code of `tadoru blocklist import` and `export` that does not touch a file, a lock or the
//! server. It reads bytes and text and answers text, so the command line and a route share it.
//! The command line reads the file and prints. This module only decides what the names and the
//! patterns are, and what the new text of `blocking.toml` is.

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
    /// so nothing was imported: ...`, `holds no names`, or, for a pattern, `names \`querytype\`
    /// twice, and this cannot tell which one you mean, so nothing was imported`.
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

/// Why an import could not be written into `blocking.toml`.
///
/// A type and not a text, so a caller picks its answer by the kind of the refusal. The words the
/// command line prints come from [`Untaken::said_of_names`] and [`Untaken::said_of_rules`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Untaken {
    /// The list would pass its bound: `total` is what it would hold, `bound` what one revision
    /// carries. For names, the import stops at the first name past the bound, so `total` is
    /// `bound + 1`, the least that it would hold. For patterns it is the whole
    /// count.
    TooMany {
        /// How many entries the list would hold after the import, at least.
        total: usize,
        /// How many entries one revision carries.
        bound: usize,
    },
    /// A `;reply=IP` rule where `blocking.toml` names no `block_v4` or `block_v6`, so no address
    /// answers it. `line` is the line of the file that holds the rule, counted as the reader
    /// counts them, comments and blank lines included.
    NoAddress {
        /// The line of the file, counting from one.
        line: usize,
    },
    /// `blocking.toml` cannot take the import as it is, and the text says why, ending in what
    /// was not done.
    Unreadable(String),
}

impl Untaken {
    /// The message of the command line for the import of names into the list `which`.
    #[must_use]
    pub fn said_of_names(&self, which: Which) -> String {
        match self {
            Self::TooMany { total, bound } => format!(
                "this would make at least {total} entries in the {} list, and the file carries \
                 {bound}. Nothing was imported",
                which.key()
            ),
            Self::NoAddress { line } => no_address(*line),
            Self::Unreadable(why) => why.clone(),
        }
    }

    /// The message of the command line for the import of patterns.
    #[must_use]
    pub fn said_of_rules(&self) -> String {
        match self {
            Self::TooMany { total, bound } => format!(
                "this would make {total} pattern rules, and one revision carries {bound}. \
                 Nothing was imported"
            ),
            Self::NoAddress { line } => no_address(*line),
            Self::Unreadable(why) => why.clone(),
        }
    }
}

/// The words of [`Untaken::NoAddress`] for the rule on `line`, as the command line printed them.
fn no_address(line: usize) -> String {
    format!(
        "line {line} asks for `reply=IP`, and {} names no address for a blocked answer. Write \
         `block_v4` or `block_v6` in it and run this again. Nothing was imported",
        blocking::FILE
    )
}

/// What an export writes: the manual entries of one list, one name per line, sorted.
///
/// The entries only. The names inside a source belong to the source, and writing two million
/// of them makes a copy of somebody else's list with the provenance stripped off.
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
        // configuration. `manual/server/blocking.md` says so.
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
    let mut names = Vec::new();
    each_name(body, |name| {
        names.push(name);
        std::ops::ControlFlow::Continue(())
    })?;
    Ok(names)
}

/// Give each name of `body` to `keep`, in the order of the file, until `keep` breaks, or answer
/// the first line that is not a name. A line is read whole before its names are given, so a
/// refused line gives none.
fn each_name(
    body: &[u8],
    mut keep: impl FnMut(blocklist::Name) -> std::ops::ControlFlow<()>,
) -> Result<(), Refused> {
    let reading = blocklist::Reading::default();
    let mut any = false;
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    for (at, line) in body.split(|byte| *byte == b'\n').enumerate() {
        let at = at + 1;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut refused = None;
        let mut names = Vec::new();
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
        for name in names {
            any = true;
            if keep(name).is_break() {
                return Ok(());
            }
        }
    }
    if !any {
        return Err(Refused {
            line: None,
            reason: "holds no names".to_string(),
        });
    }
    Ok(())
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
/// [`Untaken::Unreadable`] where `blocking.toml` does not read, and [`Untaken::TooMany`]
/// where the list would pass [`blocking::MAX_ENTRIES`].
pub fn with_names(text: &str, which: Which, names: &[blocklist::Name]) -> Result<Written, Untaken> {
    listed(text, which, names, 0)
}

/// The names of a file, each once, in the order of the file, with how many names repeat one
/// before them: what [`distinct_names_in`] reads for a route.
#[derive(Debug)]
pub struct Names {
    /// Each name of the file once, as the reader gives it back.
    pub names: Vec<blocklist::Name>,
    /// How many names of the file repeat a name before them. The import counts them as there
    /// already.
    pub repeats: usize,
}

/// The names a file of names holds, each once, or the first line that is not one: [`names_in`]
/// with a bound on what it keeps, for `POST /api/blocking/import`.
///
/// A repeated name is counted rather than kept. The read stops at the name past
/// [`blocking::MAX_ENTRIES`] different names, because no list can take that file, whatever it
/// holds: [`with_distinct_names`] then refuses it as [`Untaken::TooMany`]. So a line that is not
/// a name, after that point, is not read, and the refusal is the bound. A 4 MiB body of two million
/// names keeps 10,001 of them.
///
/// # Errors
///
/// As [`names_in`].
pub fn distinct_names_in(body: &[u8]) -> Result<Names, Refused> {
    let mut seen = BTreeSet::new();
    let mut read = Names {
        names: Vec::new(),
        repeats: 0,
    };
    each_name(body, |name| {
        if seen.insert(blocklist::text_of(name.encoded())) {
            read.names.push(name);
        } else {
            read.repeats += 1;
        }
        match read.names.len() > blocking::MAX_ENTRIES {
            true => std::ops::ControlFlow::Break(()),
            false => std::ops::ControlFlow::Continue(()),
        }
    })?;
    Ok(read)
}

/// [`with_names`] for the names that [`distinct_names_in`] read: the repeats count as there
/// already.
///
/// # Errors
///
/// As [`with_names`].
pub fn with_distinct_names(text: &str, which: Which, read: &Names) -> Result<Written, Untaken> {
    listed(text, which, &read.names, read.repeats)
}

/// The body of [`with_names`], with `repeats` more names of the file counted as there already.
fn listed(
    text: &str,
    which: Which,
    names: &[blocklist::Name],
    repeats: usize,
) -> Result<Written, Untaken> {
    let mut document = parsed(text).map_err(Untaken::Unreadable)?;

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
    let mut already = repeats;
    let mut seen = BTreeSet::new();
    for name in names {
        let text = blocklist::text_of(name.encoded());
        if held.contains(&text) || !seen.insert(text.clone()) {
            already += 1;
            continue;
        }
        adding.push(text);
        // Refused at the first name past the bound, rather than after every name of the file is
        // compared and copied.
        let total = held.len() + adding.len();
        if total > blocking::MAX_ENTRIES {
            return Err(Untaken::TooMany {
                total,
                bound: blocking::MAX_ENTRIES,
            });
        }
    }

    // Added in the shape the file already uses, so an import does not rewrite how somebody
    // chose to write their own file.
    match document.get_mut(key) {
        Some(toml_edit::Item::Value(value)) if value.as_array().is_some() => {
            let array = value
                .as_array_mut()
                .ok_or_else(|| Untaken::Unreadable(String::from("an array")))?;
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
        content: crate::edit::splice(text, &document.to_string()),
        added: adding.len(),
        already,
        address: None,
    })
}

/// One line of a blocker regex list, as one `[[regex]]` entry.
#[derive(Debug)]
pub struct Pattern {
    /// Which line of the file this came from, counting from one.
    ///
    /// Kept past the reader, because the refusal for a `reply=IP` rule with no address in
    /// `blocking.toml` happens after the whole file is read. Without this the one refusal that
    /// leaves the reader names no line, and every other one does.
    pub at: usize,
    /// The rule, checked as far as one rule can be checked on its own.
    pub rule: blocklist::RegexRule,
    /// Whether the line asked for an address answer.
    ///
    /// A common blocker's `;reply=IP` means the address that server answers with, and a rule here names
    /// its own address. So the line says it wants one and the file says which.
    pub address: bool,
}

/// A line of patterns that this cannot take: the line, and why, as the clause that ends with
/// what was not done.
fn unread(at: usize, why: impl std::fmt::Display) -> Refused {
    Refused::of_line(at, format!("{why}, so nothing was imported"))
}

/// The rules a blocker regex list holds, or the first line this cannot take.
///
/// One line is one rule: the pattern, then the `;querytype=`, `;reply=` and `;invert`
/// modifiers. A blank line and a `#` comment are skipped. Anything else refuses the whole
/// file and names the line, because a rule that means less than it did on the old server is
/// worse than an import that did not happen.
///
/// A line the file already held is skipped as well, and the count of rules is bounded here. Both
/// keep the work down: the reader compiles one pattern per rule, and the bound on the body is two
/// million lines.
///
/// Bytes rather than text, for the reason `names_in` reads bytes: a line that is not UTF-8
/// names itself here, where reading the file as text refuses the file with no line number.
///
/// # Errors
///
/// [`Refused`] with the line, for a line that is not a rule this takes, and with no line for a
/// file that holds no rule.
pub fn rules_in(body: &[u8]) -> Result<Vec<Pattern>, Refused> {
    let mut rules = Vec::new();
    let mut seen = BTreeSet::new();
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    for (at, line) in body.split(|byte| *byte == b'\n').enumerate() {
        let at = at + 1;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let line = std::str::from_utf8(line)
            .map_err(|_| unread(at, "is not text, and a pattern is text"))?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Split on `;`, which is what a common blocker itself does. So a rule whose pattern needs a
        // literal semicolon cannot be written in this format at all, and reading it any other
        // way would take a line the old server read as two things and read it as one.
        let mut pieces = line.split(';');
        let pattern = pieces.next().unwrap_or_default().trim();

        // Zero for every rule. An order decides which of two matching rules is reported, and
        // the configuration reader gives each entry the position the file wrote it at when it
        // reads this file back. Nothing between here and there reads it.
        let mut rule = blocklist::RegexRule::new(0, pattern.to_owned(), blocklist::Action::Block);
        let mut address = false;
        let mut said_type = false;
        let mut said_reply = false;
        for piece in pieces {
            let piece = piece.trim();
            // A trailing `;` writes an empty modifier. Skipping it approximates nothing,
            // because there is no construct there to approximate.
            if piece.is_empty() {
                continue;
            }
            match piece.split_once('=') {
                None if piece == "invert" => rule.invert = true,
                Some(("querytype", value)) => {
                    if said_type {
                        return Err(unread(
                            at,
                            "names `querytype` twice, and this cannot tell which one you mean",
                        ));
                    }
                    said_type = true;
                    rule.qtype = Some(types_in(value, at)?);
                }
                Some(("reply", value)) => {
                    if said_reply {
                        return Err(unread(
                            at,
                            "names `reply` twice, and this cannot tell which one you mean",
                        ));
                    }
                    said_reply = true;
                    // The three blocker answers this server has a mode for. `NODATA` is not
                    // `zero`: `zero` answers the null address for A and AAAA, and NODATA
                    // answers no records at all.
                    if value.eq_ignore_ascii_case("NXDOMAIN") {
                        rule.mode = Some(tadoru_core::Blocked::NxDomain);
                    } else if value.eq_ignore_ascii_case("NODATA") {
                        rule.mode = Some(tadoru_core::Blocked::NoData);
                    } else if value.eq_ignore_ascii_case("IP") {
                        address = true;
                    } else {
                        return Err(unread(
                            at,
                            format!(
                                "asks for `reply={value}`, and this reads `NXDOMAIN`, `NODATA` and \
                                 `IP`. Write the rule yourself to answer anything else"
                            ),
                        ));
                    }
                }
                _ => {
                    return Err(unread(
                        at,
                        format!(
                            "carries `{piece}`, which is not a modifier this reads. It reads \
                             `querytype=`, `reply=` and `invert`"
                        ),
                    ));
                }
            }
        }

        // A line this file already held is this rule again, so it is skipped before anything
        // compiles it. That keeps the work of a file of repeats down to the rules it names.
        if !seen.insert(line.to_owned()) {
            continue;
        }

        // Refused on the count of rules read, before the pattern compiles. The bound on the body
        // is 4 mebibytes, which is two million lines of `a`, and compiling two million patterns
        // under the state root's lock is a long wait for a refusal that was certain from the
        // first bound. The count is of rules the file names, so repeats do not reach it.
        if rules.len() == blocklist::pattern::MAX_PATTERNS {
            return Err(unread(
                at,
                format!(
                    "is rule {} of the file, and one revision carries {}",
                    blocklist::pattern::MAX_PATTERNS + 1,
                    blocklist::pattern::MAX_PATTERNS
                ),
            ));
        }

        // Every check `blocklist` can make on one rule, which includes compiling the pattern.
        // So a blocker pattern using a construct this engine has none of, such as a
        // backreference, names its own line here rather than failing the whole file later
        // with no line number.
        rule.check()
            .map_err(|error| unread(at, format!("is not a rule this server can use: {error}")))?;
        rules.push(Pattern { at, rule, address });
    }
    if rules.is_empty() {
        return Err(Refused {
            line: None,
            reason: "holds no rules".to_string(),
        });
    }
    Ok(rules)
}

/// The query types one `;querytype=` names, which is a comma separated list.
///
/// A negated type, which a common blocker writes as `!A`, is refused rather than approximated. There is
/// no field here for "every type but this one", and reading it as "this one" inverts what the
/// rule did.
fn types_in(value: &str, at: usize) -> Result<Vec<blocklist::RecordType>, Refused> {
    if value.trim().is_empty() {
        return Err(unread(at, "names `querytype` with no type after it"));
    }
    let mut types = Vec::new();
    for word in value.split(',') {
        let word = word.trim();
        if let Some(negated) = word.strip_prefix('!') {
            return Err(unread(
                at,
                format!(
                    "asks for every query type except {negated}, and no rule here writes that. \
                     Name the types the rule is for instead"
                ),
            ));
        }
        match blocklist::RecordType::parse(word) {
            Some(qtype) => types.push(qtype),
            // Two different words land here. `AFSDB` is a query type this build does not name,
            // and the number form takes it. `OTHER` is a blocker class rather than a type, and
            // nothing here writes it. The message covers both, because the line cannot say which.
            None => {
                return Err(unread(
                    at,
                    format!(
                        "names {word} as a query type, and this build does not read that word. \
                         Write a type it names, or the number form such as `TYPE18`. A common \
                         blocker's `OTHER` is not a query type, so nothing here writes it"
                    ),
                ));
            }
        }
    }
    Ok(types)
}

/// `blocking.toml` as a document to edit, or what is wrong with it.
///
/// Through the strict read of `crate::toml_text`: with no revision running, the text is the
/// checkout as somebody wrote it, and a broken one such as `==\n.=` panicked `toml_edit` 0.23.10.
///
/// # Errors
///
/// The text that says why the file does not read.
fn parsed(text: &str) -> Result<toml_edit::DocumentMut, String> {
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

/// `blocking.toml` with these rules added to its `[[regex]]` entries.
///
/// Through `toml_edit` and in the shape the file already uses, for the reasons `with_names`
/// gives. A rule the file already holds is counted rather than added, so a second run of the
/// same list changes nothing.
///
/// # Errors
///
/// [`Untaken::Unreadable`] for a file that does not read and for a `regex` key that is not a list.
/// [`Untaken::NoAddress`] for a `reply=IP` rule where `blocking.toml` names no `block_v4` or
/// `block_v6`.
/// [`Untaken::TooMany`] where the file would hold more than [`blocklist::pattern::MAX_PATTERNS`]
/// rules.
pub fn with_rules(text: &str, rules: &[Pattern]) -> Result<Written, Untaken> {
    let mut document = parsed(text).map_err(Untaken::Unreadable)?;

    // The address a `;reply=IP` rule answers with is the one this file already answers with.
    // A rule with `mode = "address"` and no address of its own is refused by the configuration
    // check, so the import cannot write the mode and leave the address to the group.
    let file_address = |key: &str| {
        document
            .get(key)
            .and_then(toml_edit::Item::as_str)
            .map(str::to_owned)
    };
    let four = file_address("block_v4");
    let six = file_address("block_v6");
    let asking = rules.iter().find(|wanted| wanted.address);
    if let (Some(wanted), None, None) = (asking, &four, &six) {
        return Err(Untaken::NoAddress { line: wanted.at });
    }

    let key = "regex";
    // A list rather than a set, because the bound below counts the entries the file writes. Two
    // entries saying the same thing are one rule to this import and two rules to the bound.
    let written: Vec<Same> = match document.get(key) {
        // `[[regex]]`, one table per rule.
        Some(toml_edit::Item::ArrayOfTables(tables)) => tables
            .iter()
            .map(|table| Same::of(|key| table.get(key).and_then(toml_edit::Item::as_value)))
            .collect(),
        // `regex = [{ pattern = "..." }]`, which is the same thing written inline.
        Some(item) if item.as_array().is_some() => item
            .as_array()
            .map(|array| {
                array
                    .iter()
                    .filter_map(toml_edit::Value::as_inline_table)
                    .map(|inline| Same::of(|key| inline.get(key)))
                    .collect()
            })
            .unwrap_or_default(),
        // Anything else under this key is a file the configuration refuses. Writing over it takes
        // away what somebody typed and then passes the check, so this refuses and names the key.
        Some(_) => {
            return Err(Untaken::Unreadable(format!(
                "{} writes `{key}` as something other than a list of rules, so this cannot add to \
                 it. Nothing was imported",
                blocking::FILE
            )));
        }
        None => Vec::new(),
    };
    let there = written.len();
    let held: std::collections::BTreeSet<Same> = written.into_iter().collect();

    let mut adding: Vec<&Pattern> = Vec::new();
    let mut already = 0;
    let mut seen = std::collections::BTreeSet::new();
    for wanted in rules {
        let same = Same::of_rule(wanted, four.as_deref(), six.as_deref());
        if held.contains(&same) || !seen.insert(same) {
            already += 1;
            continue;
        }
        adding.push(wanted);
    }
    let total = there + adding.len();
    if total > blocklist::pattern::MAX_PATTERNS {
        return Err(Untaken::TooMany {
            total,
            bound: blocklist::pattern::MAX_PATTERNS,
        });
    }

    // Added in the shape the file already uses, so an import does not rewrite how somebody
    // chose to write their own file.
    match document.get_mut(key) {
        Some(toml_edit::Item::Value(value)) if value.as_array().is_some() => {
            let array = value
                .as_array_mut()
                .ok_or_else(|| Untaken::Unreadable(String::from("an array")))?;
            for wanted in &adding {
                let mut entry = toml_edit::InlineTable::new();
                for (field, value) in fields(wanted, four.as_deref(), six.as_deref()) {
                    entry.insert(field, value);
                }
                array.push(toml_edit::Value::InlineTable(entry));
            }
        }
        _ => {
            let mut tables = document
                .get(key)
                .and_then(toml_edit::Item::as_array_of_tables)
                .cloned()
                .unwrap_or_default();
            for wanted in &adding {
                let mut table = toml_edit::Table::new();
                for (field, value) in fields(wanted, four.as_deref(), six.as_deref()) {
                    table.insert(field, toml_edit::Item::Value(value));
                }
                tables.push(table);
            }
            document.insert(key, toml_edit::Item::ArrayOfTables(tables));
        }
    }

    // What the added rules answer with, for the report. The added ones rather than every one read,
    // because a sentence about an address is wrong where the rules that wanted one were there
    // already and nothing this run wrote answers with it.
    let asked = adding.iter().any(|wanted| wanted.address);
    let address = match (asked, &four, &six) {
        (false, _, _) => None,
        (true, Some(four), Some(six)) => Some(format!("{four} and {six}")),
        (true, Some(one), None) | (true, None, Some(one)) => Some(one.clone()),
        (true, None, None) => None,
    };
    Ok(Written {
        content: crate::edit::splice(text, &document.to_string()),
        added: adding.len(),
        already,
        address,
    })
}

/// The keys one `[[regex]]` entry is written with, in the order they are written.
///
/// A default is left out. `action = "block"` is the one exception, because an imported rule
/// blocks and a reader of this file has no other way to see which of the two it is.
fn fields(
    wanted: &Pattern,
    four: Option<&str>,
    six: Option<&str>,
) -> Vec<(&'static str, toml_edit::Value)> {
    let rule = &wanted.rule;
    let mut out: Vec<(&'static str, toml_edit::Value)> = vec![
        ("pattern", rule.pattern.as_str().into()),
        ("action", "block".into()),
    ];
    if let Some(types) = &rule.qtype {
        let mut array = toml_edit::Array::new();
        for qtype in types {
            array.push(qtype.to_string());
        }
        out.push(("qtype", toml_edit::Value::Array(array)));
    }
    if rule.invert {
        out.push(("invert", true.into()));
    }
    if let Some(mode) = &rule.mode {
        out.push(("mode", mode.mode().into()));
    } else if wanted.address {
        out.push(("mode", "address".into()));
        if let Some(four) = four {
            out.push(("block_v4", four.into()));
        }
        if let Some(six) = six {
            out.push(("block_v6", six.into()));
        }
    }
    out
}

/// The fields of a `[[regex]]` entry that decide whether two entries are the same rule.
///
/// Every field a rule does anything with, so an import that changes one of them adds a rule
/// rather than counting the old one as this one. `note` is not here: it is for the person
/// reading the file, and nothing reads it.
///
/// `groups` is here, and it is the one that costs something to leave out. An imported rule applies
/// to every group, so a file already holding the same pattern for one group is a different rule.
/// Without this field the import counts that rule as this one, and the household keeps a rule that
/// covers one group.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Same {
    pattern: String,
    action: String,
    qtype: Vec<String>,
    groups: Vec<String>,
    invert: bool,
    mode: String,
    v4: String,
    v6: String,
}

impl Same {
    /// The key of an entry the file already holds.
    ///
    /// A missing key reads as its default, because a file that writes `action = "block"` and a
    /// file that leaves `action` out say the same thing. Comparing the text of the entry would
    /// add a second rule for one the configuration already holds.
    fn of<'a>(get: impl Fn(&str) -> Option<&'a toml_edit::Value>) -> Self {
        let text = |key: &str| {
            get(key)
                .and_then(toml_edit::Value::as_str)
                .map(str::to_owned)
        };
        let words = |key: &str, how: fn(&str) -> String| {
            get(key)
                .and_then(toml_edit::Value::as_array)
                .map(|array| {
                    array
                        .iter()
                        .filter_map(toml_edit::Value::as_str)
                        .map(how)
                        .collect()
                })
                .unwrap_or_default()
        };
        Self {
            pattern: text("pattern").unwrap_or_default(),
            action: text("action").unwrap_or_else(|| String::from("block")),
            qtype: sorted(words("qtype", type_text)),
            groups: sorted(words("groups", str::to_owned)),
            invert: get("invert")
                .and_then(toml_edit::Value::as_bool)
                .unwrap_or(false),
            mode: text("mode").unwrap_or_default(),
            v4: text("block_v4")
                .as_deref()
                .map(address_text)
                .unwrap_or_default(),
            v6: text("block_v6")
                .as_deref()
                .map(address_text)
                .unwrap_or_default(),
        }
    }

    /// The key of a rule this import will write, with the addresses it will write.
    fn of_rule(wanted: &Pattern, four: Option<&str>, six: Option<&str>) -> Self {
        let mut same = Self {
            pattern: wanted.rule.pattern.clone(),
            action: String::from("block"),
            qtype: sorted(
                wanted
                    .rule
                    .qtype
                    .iter()
                    .flatten()
                    .map(ToString::to_string)
                    .collect(),
            ),
            // Empty, because an imported rule names no group and so applies to all of them.
            groups: Vec::new(),
            invert: wanted.rule.invert,
            mode: String::new(),
            v4: String::new(),
            v6: String::new(),
        };
        match (&wanted.rule.mode, wanted.address) {
            (Some(mode), _) => same.mode = mode.mode().to_owned(),
            (None, true) => {
                same.mode = String::from("address");
                same.v4 = four.map(address_text).unwrap_or_default();
                same.v6 = six.map(address_text).unwrap_or_default();
            }
            (None, false) => {}
        }
        same
    }
}

/// One query type as this server writes it, so `aaaa` and `AAAA` are one type.
///
/// A word this server cannot read keeps its own text, because the configuration check refuses
/// that file anyway and this is only deciding whether a rule is already there.
fn type_text(text: &str) -> String {
    match blocklist::RecordType::parse(text) {
        Some(qtype) => qtype.to_string(),
        None => text.to_owned(),
    }
}

/// One address as the standard library writes it, so `::1` and `0:0:0:0:0:0:0:1` are one address.
///
/// A text this cannot parse keeps itself, for the reason `type_text` gives.
fn address_text(text: &str) -> String {
    match text.parse::<std::net::IpAddr>() {
        Ok(address) => address.to_string(),
        Err(_) => text.to_owned(),
    }
}

/// The same list, sorted and without repeats, because a type named twice is one type.
fn sorted(mut types: Vec<String>) -> Vec<String> {
    types.sort();
    types.dedup();
    types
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
        let max = blocking::MAX_ENTRIES;
        assert_eq!(
            error,
            Untaken::TooMany {
                total: max + 1,
                bound: max
            }
        );
        assert_eq!(
            error.said_of_names(Which::Block),
            format!(
                "this would make at least {} entries in the block list, and the file carries \
                 {max}. Nothing was imported",
                max + 1
            )
        );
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
        assert!(
            matches!(&error, Untaken::Unreadable(why) if why.starts_with("blocking.toml: ")),
            "{error:?}"
        );
    }

    /// The bound of the names is met at the first name past it, and the read of a route keeps each
    /// name once and stops at the name past the bound, before a later line it would refuse.
    /// Its repeats count as there already, as `with_names` counts them.
    #[test]
    fn the_read_of_a_route_stops_at_the_bound() {
        let max = blocking::MAX_ENTRIES;
        let mut body: String = (0..max + 5).map(|at| format!("n{at}.example\n")).collect();
        body.push_str("||x.example^$badfilter\n");
        let read = distinct_names_in(body.as_bytes()).unwrap();
        assert_eq!((read.names.len(), read.repeats), (max + 1, 0));
        let error = with_distinct_names("", Which::Block, &read).unwrap_err();
        assert_eq!(
            error,
            Untaken::TooMany {
                total: max + 1,
                bound: max
            }
        );
        // The same file through the read of the command line refuses the line.
        assert_eq!(names_in(body.as_bytes()).unwrap_err().line, Some(max + 6));
        // The writer of the command line ends at the first name past the bound too.
        let names = names_in(body.as_bytes().split_at(body.find("||").unwrap()).0).unwrap();
        let error = with_names("", Which::Allow, &names).unwrap_err();
        assert!(matches!(error, Untaken::TooMany { total, .. } if total == max + 1));

        let read = distinct_names_in(b"a.example\nA.example.\nb.example\na.example\n").unwrap();
        assert_eq!((read.names.len(), read.repeats), (2, 2));
        let written =
            with_distinct_names("[[block]]\nname = \"b.example\"\n", Which::Block, &read).unwrap();
        let alike = with_names(
            "[[block]]\nname = \"b.example\"\n",
            Which::Block,
            &names_in(b"a.example\nA.example.\nb.example\na.example\n").unwrap(),
        )
        .unwrap();
        assert_eq!(
            (written.added, written.already, &written.content),
            (alike.added, alike.already, &alike.content)
        );
        assert_eq!((written.added, written.already), (1, 3));
        assert_eq!(
            distinct_names_in(b"# nothing\n").unwrap_err(),
            names_in(b"# nothing\n").unwrap_err()
        );
    }

    /// The exact text of each refusal of a line of patterns, as the command printed it.
    #[test]
    fn each_refusal_of_a_pattern_line_keeps_its_text() {
        let said = |body: &[u8]| rules_in(body).unwrap_err().said_of("p.txt");
        assert_eq!(
            said(b"ok\n\xff\n"),
            "p.txt line 2 is not text, and a pattern is text, so nothing was imported"
        );
        assert_eq!(
            said(b"ok;querytype=A;querytype=AAAA\n"),
            "p.txt line 1 names `querytype` twice, and this cannot tell which one you mean, so \
             nothing was imported"
        );
        assert_eq!(
            said(b"ok;reply=NXDOMAIN;reply=NODATA\n"),
            "p.txt line 1 names `reply` twice, and this cannot tell which one you mean, so \
             nothing was imported"
        );
        assert_eq!(
            said(b"ok;reply=REFUSED\n"),
            "p.txt line 1 asks for `reply=REFUSED`, and this reads `NXDOMAIN`, `NODATA` and \
             `IP`. Write the rule yourself to answer anything else, so nothing was imported"
        );
        assert_eq!(
            said(b"\nok;bogus\n"),
            "p.txt line 2 carries `bogus`, which is not a modifier this reads. It reads \
             `querytype=`, `reply=` and `invert`, so nothing was imported"
        );
        assert_eq!(
            said(b"ok;querytype=\n"),
            "p.txt line 1 names `querytype` with no type after it, so nothing was imported"
        );
        assert_eq!(
            said(b"ok;querytype=A,!AAAA\n"),
            "p.txt line 1 asks for every query type except AAAA, and no rule here writes that. \
             Name the types the rule is for instead, so nothing was imported"
        );
        assert_eq!(
            said(b"ok;querytype=OTHER\n"),
            "p.txt line 1 names OTHER as a query type, and this build does not read that word. \
             Write a type it names, or the number form such as `TYPE18`. A common blocker's \
             `OTHER` is not a query type, so nothing here writes it, so nothing was imported"
        );
        let said_check = said(b"ok\n(a)\\1\n");
        assert!(
            said_check.starts_with("p.txt line 2 is not a rule this server can use: ")
                && said_check.ends_with(", so nothing was imported"),
            "{said_check}"
        );
    }

    /// The bound of rules names the line of the rule one past it, and repeats do not count.
    #[test]
    fn the_bound_of_patterns_names_its_line() {
        let max = blocklist::pattern::MAX_PATTERNS;
        let body =
            |count: usize| -> String { (0..count).map(|at| format!("^a{at}\\.\n")).collect() };
        assert_eq!(rules_in(body(max).as_bytes()).unwrap().len(), max);
        let refused = rules_in(body(max + 1).as_bytes()).unwrap_err();
        assert_eq!(refused.line, Some(max + 1));
        assert_eq!(
            refused.said_of("p.txt"),
            format!(
                "p.txt line {} is rule {} of the file, and one revision carries {max}, so \
                 nothing was imported",
                max + 1,
                max + 1
            )
        );
        // A repeat of a line is one rule, so it does not reach the bound.
        let repeated = format!("{}^a0\\.\n", body(max));
        assert_eq!(rules_in(repeated.as_bytes()).unwrap().len(), max);
    }

    /// A file with no rule is refused as a whole, and a rule keeps its line and its modifiers.
    #[test]
    fn rules_keep_their_lines_and_modifiers() {
        for body in [&b""[..], b"\n", b"# only a comment\n"] {
            let refused = rules_in(body).unwrap_err();
            assert_eq!(refused.line, None, "{body:?}");
            assert_eq!(refused.said_of("-"), "- holds no rules");
        }
        let rules = rules_in(b"# c\n^ads\\.;querytype=A,AAAA;reply=IP;invert\n\n^ads\\.;querytype=A,AAAA;reply=IP;invert\n^b\\.;reply=nodata\r\n").unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(
            (rules[0].at, rules[0].address, rules[0].rule.invert),
            (2, true, true)
        );
        assert_eq!(rules[0].rule.qtype.as_ref().map(Vec::len), Some(2));
        assert_eq!((rules[1].at, rules[1].address), (5, false));
        assert_eq!(rules[1].rule.mode, Some(tadoru_core::Blocked::NoData));
    }

    /// The patterns are added in the shape of the file, and a rule held already is only counted.
    #[test]
    fn rules_are_added_once_and_counted() {
        let rules = rules_in(b"^new\\.\n^held\\.\n^new\\.;invert\n").unwrap();
        let written = with_rules("# mine\n[[regex]]\npattern = \"^held\\\\.\"\n", &rules).unwrap();
        assert_eq!((written.added, written.already), (2, 1));
        assert_eq!(written.address, None);
        assert_eq!(
            written.content,
            "# mine\n[[regex]]\npattern = \"^held\\\\.\"\n\n[[regex]]\npattern = '^new\\.'\n\
             action = \"block\"\n\n[[regex]]\npattern = '^new\\.'\naction = \"block\"\ninvert = true\n"
        );

        let inline = with_rules("regex = [{ pattern = \"^held\\\\.\" }]\n", &rules).unwrap();
        assert!(
            inline
                .content
                .starts_with("regex = [{ pattern = \"^held\\\\.\" }, { pattern = "),
            "{}",
            inline.content
        );
    }

    /// The bound of patterns holds at 200 and refuses at 201, counting the entries the file holds.
    #[test]
    fn the_bound_of_patterns_is_checked_on_the_total() {
        let max = blocklist::pattern::MAX_PATTERNS;
        assert_eq!(max, 200, "the task names the bound of 200");
        let held = |count: usize| -> String {
            (0..count)
                .map(|at| format!("[[regex]]\npattern = \"^h{at}\\\\.\"\n"))
                .collect()
        };
        let one = rules_in(b"^one\\.\n").unwrap();
        let full = with_rules(&held(max - 1), &one).unwrap();
        assert_eq!(full.added, 1);
        let error = with_rules(&held(max), &one).unwrap_err();
        assert_eq!(
            error,
            Untaken::TooMany {
                total: max + 1,
                bound: max
            }
        );
        assert_eq!(
            error.said_of_rules(),
            "this would make 201 pattern rules, and one revision carries 200. Nothing was \
             imported"
        );
        // A rule held already adds nothing, so the full file takes it again.
        let again = rules_in(b"^h0\\.\n").unwrap();
        assert_eq!(with_rules(&held(max), &again).unwrap().added, 0);
        // Two entries that say the same thing are two rules to the bound.
        let twice = format!("{}{}", held(max - 1), "[[regex]]\npattern = \"^h0\\\\.\"\n");
        assert_eq!(
            with_rules(&twice, &one).unwrap_err(),
            Untaken::TooMany {
                total: max + 1,
                bound: max
            }
        );
    }

    /// A file that cannot take the patterns is `Unreadable`, and a `reply=IP` rule with no
    /// address is `NoAddress` with the line of the file that holds it, after comments and blank
    /// lines too, each with the text the command printed.
    #[test]
    fn a_file_that_cannot_take_patterns_is_unreadable() {
        let rules = rules_in(b"# a comment\n\n^b\\.\n\n^ads\\.;reply=IP\n").unwrap();
        let error = with_rules("", &rules).unwrap_err();
        assert_eq!(error, Untaken::NoAddress { line: 5 });
        assert_eq!(
            error.said_of_rules(),
            "line 5 asks for `reply=IP`, and blocking.toml names no address for a blocked answer. \
             Write `block_v4` or `block_v6` in it and run this again. Nothing was imported"
        );
        let rules = rules_in(b"^ads\\.;reply=IP\n").unwrap();
        let written = with_rules("block_v4 = \"0.0.0.0\"\n", &rules).unwrap();
        assert_eq!(written.address.as_deref(), Some("0.0.0.0"));

        let plain = rules_in(b"^ads\\.\n").unwrap();
        let error = with_rules("regex = \"keep me\"\n", &plain).unwrap_err();
        assert_eq!(
            error.said_of_rules(),
            "blocking.toml writes `regex` as something other than a list of rules, so this \
             cannot add to it. Nothing was imported"
        );
        let error = with_rules("==\n.=", &rules).unwrap_err();
        assert!(
            matches!(&error, Untaken::Unreadable(why) if why.starts_with("blocking.toml: ")),
            "{error:?}"
        );
    }

    /// The keys of an entry come in the order they are written, and a default is left out.
    #[test]
    fn an_entry_is_written_with_its_keys_in_order() {
        let rules =
            rules_in(b"^a\\.;querytype=aaaa,A;reply=IP;invert\n^b\\.;reply=nxdomain\n^c\\.\n")
                .unwrap();
        let keys = |at: usize| -> Vec<&'static str> {
            fields(&rules[at], Some("0.0.0.0"), Some("::"))
                .into_iter()
                .map(|(key, _)| key)
                .collect()
        };
        assert_eq!(
            keys(0),
            [
                "pattern", "action", "qtype", "invert", "mode", "block_v4", "block_v6"
            ]
        );
        assert_eq!(keys(1), ["pattern", "action", "mode"]);
        assert_eq!(keys(2), ["pattern", "action"]);
    }

    /// A type and an address are compared as the server writes them, and a missing key reads as
    /// its default.
    #[test]
    fn the_same_rule_is_found_under_another_spelling() {
        let document = parsed(
            "[[regex]]\npattern = \"^a\\\\.\"\nqtype = [\"aaaa\", \"A\"]\nmode = \"address\"\nblock_v6 = \"0:0:0:0:0:0:0:0\"\n",
        )
        .unwrap();
        let tables = document
            .get("regex")
            .and_then(toml_edit::Item::as_array_of_tables)
            .unwrap();
        let held = Same::of(|key| {
            tables
                .get(0)
                .unwrap()
                .get(key)
                .and_then(toml_edit::Item::as_value)
        });
        let rules = rules_in(b"^a\\.;querytype=A,AAAA;reply=IP\n").unwrap();
        assert!(held == Same::of_rule(&rules[0], None, Some("::")));
        // Another address is another rule.
        assert!(held != Same::of_rule(&rules[0], None, Some("::1")));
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

    /// An import of names and one of pattern rules keep the byte order mark, the CRLF line ends
    /// and the missing last line end of the file. Break: the text of `toml_edit` handed back whole.
    #[test]
    fn an_import_keeps_the_layout_of_the_file() {
        let text = "\u{feff}# mine\r\nrefresh_hours = 12";
        let names = names_in(b"new.example\n").unwrap();
        assert_eq!(
            with_names(text, Which::Allow, &names).unwrap().content,
            format!("{text}\r\n\r\n[[allow]]\r\nname = \"new.example\"")
        );
        let rules = rules_in(b"^ads\n").unwrap();
        assert_eq!(
            with_rules(text, &rules).unwrap().content,
            format!("{text}\r\n\r\n[[regex]]\r\npattern = \"^ads\"\r\naction = \"block\"")
        );
    }
}
