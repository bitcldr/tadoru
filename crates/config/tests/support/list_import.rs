//! The input of the fuzz target `list_import`, and what it holds the import of a file into
//! `blocking.toml` to. The target and `tests/regressions.rs` share this file, so a replay under
//! `cargo test` checks what the fuzzer checks.
//!
//! An input is three things, as `POST /api/blocking/import` and `tadoru blocklist import` meet
//! them: the list (the first byte, modulo 3: allow, block or regex), the text of `blocking.toml`
//! (up to the first `0xFF` byte, which no UTF-8 text holds), and the body of the file to import
//! (the rest, any bytes). An input with no `0xFF` has an empty `blocking.toml`. A text that is not
//! UTF-8 is no input, because a generation holds only checked TOML. The seeds come from
//! `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p config seeds`.
//!
//! What the import must hold (`11-console-parity/02-allow-and-block-lists.md`, task 25):
//!
//! - It never panics: the read of the file, the parse of `blocking.toml`, the compile of a pattern.
//! - A refusal of one line names a line of the file, counted as the reader counts them: a line the
//!   reader refuses, and a `;reply=IP` rule where `blocking.toml` names no address.
//! - A refusal of the whole file names no line, and says that the file holds nothing to import.
//! - A list past its bound is refused with the two numbers, the total past the bound.
//! - Where the import takes the file, it counts each entry it read once, as added or as there
//!   already. Its text differs from `blocking.toml` where it adds something, and means the same
//!   where it adds nothing.
//! - A file that the import takes, imported again into its result, adds nothing.
//! - The read of the route, which keeps each name once, answers what the read of the command line
//!   answers where it read the whole file. Where it stopped past the bound of the entries, it
//!   refuses the file as too many, and the command line can refuse a later line instead.

use config::list_import::{self, Refused, Untaken, Which, Written};

/// The list an input goes into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum List {
    Allow,
    Block,
    Regex,
}

/// One input: the list, the text of `blocking.toml` and the body of the file.
#[derive(Debug)]
pub struct Input<'a> {
    pub list: List,
    pub text: &'a str,
    pub body: &'a [u8],
}

/// What the import made of an input, after the rules above held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The import takes the file, and adds this many entries.
    Taken { added: usize },
    /// One line of the file is refused.
    Line,
    /// The whole file is refused: it holds nothing to import.
    File,
    /// The list would pass its bound.
    TooMany,
    /// `blocking.toml` cannot take the import as it is.
    Unreadable,
}

/// The separator of the text of `blocking.toml` and the body.
pub const SEPARATOR: u8 = 0xFF;

/// The input that `data` holds, or `None` where it is empty or its text is not UTF-8.
pub fn decode(data: &[u8]) -> Option<Input<'_>> {
    let (first, rest) = data.split_first()?;
    let list = match first % 3 {
        0 => List::Allow,
        1 => List::Block,
        _ => List::Regex,
    };
    let (text, body) = match rest.iter().position(|byte| *byte == SEPARATOR) {
        Some(at) => (&rest[..at], &rest[at + 1..]),
        None => (&rest[..0], rest),
    };
    Some(Input {
        list,
        text: std::str::from_utf8(text).ok()?,
        body,
    })
}

/// The bytes that [`decode`] reads as this input.
pub fn encode(list: List, text: &str, body: &[u8]) -> Vec<u8> {
    let mut data = vec![match list {
        List::Allow => 0,
        List::Block => 1,
        List::Regex => 2,
    }];
    data.extend_from_slice(text.as_bytes());
    data.push(SEPARATOR);
    data.extend_from_slice(body);
    data
}

/// How many lines the reader counts in `body`: one final newline ends the last line, and every
/// other newline starts a line.
fn lines_of(body: &[u8]) -> usize {
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    body.split(|byte| *byte == b'\n').count()
}

/// Run the import of `input`, hold it to the rules above, and say what it made of it. A broken rule
/// panics.
pub fn check(input: &Input<'_>) -> Verdict {
    match input.list {
        List::Allow | List::Block => {
            let which = match input.list {
                List::Allow => Which::Allow,
                _ => Which::Block,
            };
            let verdict = match list_import::names_in(input.body) {
                Err(refused) => refusal(input.body, &refused, "holds no names"),
                Ok(names) => {
                    let first = list_import::with_names(input.text, which, &names);
                    taken(input, names.len(), first, |content| {
                        list_import::with_names(content, which, &names)
                    })
                }
            };
            // The read of the route keeps each name once and stops past the bound. Where it read the
            // whole file, it answers what the read of the command line answers, the text and the
            // counts too. Where it stopped at the bound, it refuses the file as too many, and the
            // command line may refuse a later line instead (review IR-K-002).
            let route = match list_import::distinct_names_in(input.body) {
                Err(refused) => Some(refusal(input.body, &refused, "holds no names")),
                Ok(read) if read.names.len() > config::blocking::MAX_ENTRIES => {
                    let first = list_import::with_distinct_names(input.text, which, &read);
                    assert!(
                        matches!(first, Err(Untaken::TooMany { .. })),
                        "a read that stopped at the bound was not refused as too many: {first:?}"
                    );
                    None
                }
                Ok(read) => {
                    let first = list_import::with_distinct_names(input.text, which, &read);
                    if let (Ok(written), Ok(names)) = (&first, list_import::names_in(input.body)) {
                        let alike = list_import::with_names(input.text, which, &names);
                        let alike = alike
                            .as_ref()
                            .ok()
                            .map(|alike| (alike.added, alike.already, alike.content.as_str()));
                        assert_eq!(
                            Some((written.added, written.already, written.content.as_str())),
                            alike,
                            "the two reads of names wrote two things"
                        );
                    }
                    Some(taken(
                        input,
                        read.names.len() + read.repeats,
                        first,
                        |content| list_import::with_distinct_names(content, which, &read),
                    ))
                }
            };
            if let Some(route) = route {
                assert_eq!(verdict, route, "the two reads of names disagree");
            }
            verdict
        }
        List::Regex => match list_import::rules_in(input.body) {
            Err(refused) => refusal(input.body, &refused, "holds no rules"),
            Ok(rules) => {
                assert!(
                    rules.len() <= blocklist::pattern::MAX_PATTERNS,
                    "the reader gave {} rules",
                    rules.len()
                );
                let lines = lines_of(input.body);
                for rule in &rules {
                    assert!(
                        (1..=lines).contains(&rule.at),
                        "a rule says it is on line {} of a file of {lines} lines",
                        rule.at
                    );
                }
                let first = list_import::with_rules(input.text, &rules);
                taken(input, rules.len(), first, |content| {
                    list_import::with_rules(content, &rules)
                })
            }
        },
    }
}

/// The verdict of a refusal of the read of `body`, held to its rules.
fn refusal(body: &[u8], refused: &Refused, empty: &str) -> Verdict {
    match refused.line {
        Some(at) => {
            let lines = lines_of(body);
            assert!(
                (1..=lines).contains(&at),
                "a refusal names line {at} of a file of {lines} lines: {refused:?}"
            );
            assert!(
                refused.reason.contains("nothing was imported"),
                "a refusal of a line does not say that nothing was imported: {refused:?}"
            );
            Verdict::Line
        }
        None => {
            assert_eq!(
                refused.reason, empty,
                "a refusal of the whole file says something else"
            );
            Verdict::File
        }
    }
}

/// The verdict of the write of `read` entries of `input` into its text, held to its rules. `again`
/// imports the same entries into a text.
fn taken(
    input: &Input<'_>,
    read: usize,
    first: Result<Written, Untaken>,
    again: impl Fn(&str) -> Result<Written, Untaken>,
) -> Verdict {
    let text = input.text;
    let written = match first {
        Err(Untaken::TooMany { total, bound }) => {
            assert!(
                total > bound,
                "a list of {total} refused at a bound of {bound}"
            );
            return Verdict::TooMany;
        }
        Err(Untaken::NoAddress { line }) => {
            let lines = lines_of(input.body);
            assert!(
                (1..=lines).contains(&line),
                "a rule with no address names line {line} of a file of {lines} lines"
            );
            return Verdict::Line;
        }
        Err(Untaken::Unreadable(why)) => {
            assert!(!why.is_empty(), "a refusal with no words");
            return Verdict::Unreadable;
        }
        Ok(written) => written,
    };
    assert_eq!(
        written.added + written.already,
        read,
        "the import read {read} entries and counted {written:?}"
    );
    match written.added {
        0 => assert_eq!(
            meaning(&written.content),
            meaning(text),
            "an import that adds nothing changed what blocking.toml says"
        ),
        _ => assert_ne!(
            written.content, text,
            "an import that adds something left blocking.toml as it was"
        ),
    }
    match again(&written.content) {
        Ok(twice) => {
            assert_eq!(
                (twice.added, twice.already),
                (0, read),
                "the same file imported into its own result added something"
            );
        }
        Err(error) => panic!("the result of an import refuses the same import: {error:?}"),
    }
    Verdict::Taken {
        added: written.added,
    }
}

/// What a text of `blocking.toml` says, as TOML values, or `None` where it does not parse.
fn meaning(text: &str) -> Option<toml::Table> {
    toml::from_str(text).ok()
}
