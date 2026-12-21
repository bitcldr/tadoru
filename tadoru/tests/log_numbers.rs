//! A field of a log event writes its value as itself, not as text. A revision, a time or a count
//! written with `%`, `?`, `display(..)`, `debug(..)`, a `tracing::field::` wrapper, `format!` or
//! `.to_string()` becomes text in the JSON form of the log, and a reader that compares it as a
//! number stops matching, with no failing build. Each such field of today is in the baseline, by
//! file, form and field, with its count. A field that is not in it fails, and so does a count that
//! fell below the baseline until the baseline falls with it. `TADORU_WRITE_LOG_BASELINE=1` writes
//! the baseline again from the tree, where a review reads its change.
//!
//! The scan reads Rust tokens: a string, a character and a comment are one token each, so the text
//! of a macro inside them is no event. It finds each `tracing` macro of an event, with the path
//! `tracing::` or bare, and any delimiter. It reads the fields before the message, as `tracing`
//! takes them, also inside a braced group of fields, and stops at the first string literal, the
//! message, whose format arguments are no fields.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The source folders whose events the guard reads, from the root of the repository.
const FOLDERS: [&str; 9] = [
    "crates/config/src",
    "crates/settings/src",
    "crates/state/src",
    "crates/zone-store/src",
    "crates/api/src",
    "crates/tasks/src",
    "crates/front/src",
    "crates/blocklist-sources/src",
    "tadoru/src",
];

/// The macros of an event, with the path `tracing::` or bare.
const MACROS: [&str; 6] = ["trace", "debug", "info", "warn", "error", "event"];

/// The baseline of the uses of today, one line each: file, form and field, count.
const BASELINE: &str = "tests/log_numbers/baseline.tsv";

/// A token of Rust source, as far as the scan needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Punct(char),
    /// A string literal of any kind: plain, raw or of bytes.
    Text,
    /// A character, a number or a byte.
    Other,
    /// A group in `(`, `[` or `{`, with its tokens.
    Group(char, Vec<Token>),
}

/// The tokens of `text`, with comments left out. A bracket that does not close ends the group at
/// the end of the text.
fn tokens(text: &str) -> Vec<Token> {
    let chars: Vec<char> = text.chars().collect();
    let mut at = 0;
    let mut stack: Vec<(char, Vec<Token>)> = vec![(' ', Vec::new())];
    while at < chars.len() {
        let c = chars[at];
        let next = chars.get(at + 1).copied();
        if c.is_whitespace() {
            at += 1;
        } else if c == '/' && next == Some('/') {
            while at < chars.len() && chars[at] != '\n' {
                at += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while at < chars.len() {
                if chars[at] == '/' && chars.get(at + 1) == Some(&'*') {
                    depth += 1;
                    at += 2;
                } else if chars[at] == '*' && chars.get(at + 1) == Some(&'/') {
                    depth -= 1;
                    at += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    at += 1;
                }
            }
        } else if c == '"' {
            at = past_quoted(&chars, at);
            stack.last_mut().unwrap().1.push(Token::Text);
        } else if (c == 'r' || c == 'b' || c == 'c') && starts_text(&chars, at) {
            at = past_prefixed(&chars, at);
            stack.last_mut().unwrap().1.push(Token::Text);
        } else if c == '\'' {
            at = past_tick(&chars, at, stack.last_mut().unwrap());
        } else if c.is_alphabetic() || c == '_' {
            let start = at;
            while at < chars.len() && (chars[at].is_alphanumeric() || chars[at] == '_') {
                at += 1;
            }
            let word: String = chars[start..at].iter().collect();
            // A raw identifier, `r#name`, is its name.
            if word == "r" && chars.get(at) == Some(&'#') {
                at += 1;
                continue;
            }
            stack.last_mut().unwrap().1.push(Token::Ident(word));
        } else if c.is_ascii_digit() {
            while at < chars.len() && (chars[at].is_alphanumeric() || chars[at] == '_') {
                at += 1;
            }
            stack.last_mut().unwrap().1.push(Token::Other);
        } else if matches!(c, '(' | '[' | '{') {
            stack.push((c, Vec::new()));
            at += 1;
        } else if matches!(c, ')' | ']' | '}') {
            if stack.len() > 1 {
                let (open, inner) = stack.pop().unwrap();
                stack.last_mut().unwrap().1.push(Token::Group(open, inner));
            }
            at += 1;
        } else {
            stack.last_mut().unwrap().1.push(Token::Punct(c));
            at += 1;
        }
    }
    while stack.len() > 1 {
        let (open, inner) = stack.pop().unwrap();
        stack.last_mut().unwrap().1.push(Token::Group(open, inner));
    }
    stack.pop().unwrap().1
}

/// The index past the string that opens with the quote at `at`.
fn past_quoted(chars: &[char], at: usize) -> usize {
    let mut next = at + 1;
    while next < chars.len() {
        match chars[next] {
            '\\' => next += 2,
            '"' => return next + 1,
            _ => next += 1,
        }
    }
    chars.len()
}

/// Whether a string with a prefix opens at `at`: `b"`, `r"`, `r#"`, `br"`, `c"` and the like.
fn starts_text(chars: &[char], at: usize) -> bool {
    if at > 0 && (chars[at - 1].is_alphanumeric() || chars[at - 1] == '_') {
        return false;
    }
    let mut next = at;
    while next < chars.len() && matches!(chars[next], 'r' | 'b' | 'c') && next - at < 2 {
        next += 1;
    }
    while chars.get(next) == Some(&'#') {
        next += 1;
    }
    chars.get(next) == Some(&'"')
}

/// The index past the string with a prefix at `at`, raw or not.
fn past_prefixed(chars: &[char], at: usize) -> usize {
    let mut next = at;
    let mut raw = false;
    while matches!(chars[next], 'r' | 'b' | 'c') {
        raw |= chars[next] == 'r';
        next += 1;
    }
    if !raw {
        return past_quoted(chars, next);
    }
    let hashes = chars[next..].iter().take_while(|c| **c == '#').count();
    let body = next + hashes + 1;
    let mut end = body;
    while end < chars.len() {
        if chars[end] == '"'
            && chars[end + 1..]
                .iter()
                .take(hashes)
                .filter(|c| **c == '#')
                .count()
                == hashes
        {
            return end + 1 + hashes;
        }
        end += 1;
    }
    chars.len()
}

/// The index past a character literal at `at`, which joins `group` as one token, or past the tick
/// of a lifetime, which joins as nothing.
fn past_tick(chars: &[char], at: usize, group: &mut (char, Vec<Token>)) -> usize {
    match (chars.get(at + 1), chars.get(at + 2)) {
        (Some('\\'), _) => {
            // The escaped character is skipped, so `'\''` and `'\\'` close at their last tick.
            let mut next = at + 3;
            while next < chars.len() && chars[next] != '\'' {
                next += 1;
            }
            group.1.push(Token::Other);
            next + 1
        }
        (Some(_), Some('\'')) => {
            group.1.push(Token::Other);
            at + 3
        }
        _ => at + 1,
    }
}

/// A field of an event written as text: its form, such as `%` or `display(`, and its name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Formatted {
    form: &'static str,
    field: String,
}

/// The text of `tokens`, for the name of a field.
fn text_of(tokens: &[Token]) -> String {
    tokens
        .iter()
        .map(|token| match token {
            Token::Ident(word) => word.clone(),
            Token::Punct(c) => c.to_string(),
            Token::Text => "\"..\"".to_owned(),
            Token::Other => "_".to_owned(),
            Token::Group(open, _) => match open {
                '(' => "(..)".to_owned(),
                '[' => "[..]".to_owned(),
                _ => "{..}".to_owned(),
            },
        })
        .collect()
}

/// The arguments of a group, split at its top-level commas.
fn arguments(inner: &[Token]) -> Vec<&[Token]> {
    inner
        .split(|token| *token == Token::Punct(','))
        .filter(|argument| !argument.is_empty())
        .collect()
}

/// The place of the `=` that gives a field its value, which no other `=`, `<`, `>`, `!` joins.
fn assignment(argument: &[Token]) -> Option<usize> {
    let punct = |at: usize| match argument.get(at) {
        Some(Token::Punct(c)) => Some(*c),
        _ => None,
    };
    (0..argument.len()).find(|at| {
        punct(*at) == Some('=')
            && punct(at + 1) != Some('=')
            && punct(at + 1) != Some('>')
            && !matches!(
                at.checked_sub(1).and_then(punct),
                Some('=' | '<' | '>' | '!')
            )
    })
}

/// The form in which `value` writes a field as text, or `None` where it writes the value itself.
fn form_of(mut value: &[Token]) -> Option<&'static str> {
    // A rooted path, `::tracing::field::..`, and a value in parentheses, `(x.to_string())`, are the
    // path and the value inside.
    loop {
        if value.first() == Some(&Token::Punct(':')) && value.get(1) == Some(&Token::Punct(':')) {
            value = &value[2..];
        } else if let [Token::Group('(', inner)] = value {
            value = inner;
        } else {
            break;
        }
    }
    let ident = |at: usize, word: &str| matches!(value.get(at), Some(Token::Ident(w)) if w == word);
    let punct = |at: usize, c: char| value.get(at) == Some(&Token::Punct(c));
    let group = |at: usize| matches!(value.get(at), Some(Token::Group('(', _)));
    if punct(0, '%') {
        return Some("%");
    }
    if punct(0, '?') {
        return Some("?");
    }
    if ident(0, "tracing") && punct(1, ':') && punct(2, ':') && ident(3, "field") {
        return Some("field::");
    }
    if ident(0, "field") && punct(1, ':') && punct(2, ':') {
        return Some("field::");
    }
    if ident(0, "display") && group(1) {
        return Some("display(");
    }
    if ident(0, "debug") && group(1) {
        return Some("debug(");
    }
    if ident(0, "format") && punct(1, '!') {
        return Some("format!");
    }
    let n = value.len();
    if n >= 3 && punct(n - 3, '.') && ident(n - 2, "to_string") && group(n - 1) {
        return Some(".to_string()");
    }
    None
}

/// The fields of one list of arguments written as text. A `target:`, a `parent:`, a `name:` and the
/// level of `event!` are no fields. A braced group is a list of fields of its own. The first string
/// literal is the message, and the scan stops there.
fn formatted_fields(inner: &[Token], found: &mut Vec<Formatted>) -> bool {
    for argument in arguments(inner) {
        // A string literal is the message, unless it is the quoted name of a field: `"name" = value`.
        if argument.first() == Some(&Token::Text) && assignment(argument).is_none() {
            return true;
        }
        if let [Token::Group('{', fields)] = argument {
            if formatted_fields(fields, found) {
                return true;
            }
            continue;
        }
        if let [Token::Ident(word), Token::Punct(':'), rest @ ..] = argument
            && ["target", "parent", "name"].contains(&word.as_str())
            && rest.first() != Some(&Token::Punct(':'))
        {
            continue;
        }
        let (name, value) = match assignment(argument) {
            Some(at) => (&argument[..at], &argument[at + 1..]),
            None => (&argument[..0], argument),
        };
        if let Some(form) = form_of(value) {
            let field = if name.is_empty() {
                let skip = usize::from(matches!(form, "%" | "?"));
                text_of(&value[skip..])
            } else {
                text_of(name)
            };
            found.push(Formatted { form, field });
        }
    }
    false
}

/// Each field written as text in the events of `text`.
fn scan(text: &str) -> Vec<Formatted> {
    let mut found = Vec::new();
    scan_tokens(&tokens(text), &mut found);
    found
}

/// Each field written as text in the events of `tokens` and of every group in them.
fn scan_tokens(tokens: &[Token], found: &mut Vec<Formatted>) {
    for (at, token) in tokens.iter().enumerate() {
        if let Token::Group(_, inner) = token {
            let is_event = at >= 2
                && tokens[at - 1] == Token::Punct('!')
                && matches!(&tokens[at - 2], Token::Ident(name) if MACROS.contains(&name.as_str()))
                && macro_path(&tokens[..at - 2]);
            if is_event {
                formatted_fields(inner, found);
            }
            scan_tokens(inner, found);
        }
    }
}

/// Whether the tokens before the name of a macro make it a macro of `tracing`: no path, or the
/// path `tracing::` or `::tracing::`.
fn macro_path(before: &[Token]) -> bool {
    let n = before.len();
    let colons = n >= 2 && before[n - 1] == Token::Punct(':') && before[n - 2] == Token::Punct(':');
    if !colons {
        return true;
    }
    matches!(before.get(n.wrapping_sub(3)), Some(Token::Ident(name)) if name == "tracing")
}

/// The root of the repository.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the binary crate sits in the repository")
        .to_path_buf()
}

/// Every Rust file under `folder`.
fn rust_files(folder: &Path, found: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(folder)
        .expect("a folder of sources reads")
        .map(|entry| entry.expect("an entry reads").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// The count of each file, form and field written as text in the folders.
fn counts() -> BTreeMap<(String, String), usize> {
    let root = root();
    let mut counts = BTreeMap::new();
    for folder in FOLDERS {
        let mut files = Vec::new();
        rust_files(&root.join(folder), &mut files);
        for path in files {
            let text = std::fs::read_to_string(&path).expect("a source file reads");
            let relative = path
                .strip_prefix(&root)
                .expect("under the root")
                .to_string_lossy()
                .replace('\\', "/");
            for formatted in scan(&text) {
                let key = (
                    relative.clone(),
                    format!("{}{}", formatted.form, formatted.field),
                );
                *counts.entry(key).or_insert(0) += 1;
            }
        }
    }
    counts
}

/// The text of the baseline for `counts`.
fn baseline_text(counts: &BTreeMap<(String, String), usize>) -> String {
    counts
        .iter()
        .map(|((file, field), count)| format!("{file}\t{field}\t{count}\n"))
        .collect()
}

/// Each field of an event written as text is in the baseline, at its count.
#[test]
fn no_field_of_an_event_is_written_through_a_sigil_outside_the_baseline() {
    let counts = counts();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(BASELINE);
    let text = baseline_text(&counts);
    if std::env::var_os("TADORU_WRITE_LOG_BASELINE").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let kept = std::fs::read_to_string(&path).expect("the baseline reads");
    let mut baseline = BTreeMap::new();
    for line in kept.lines() {
        let mut parts = line.split('\t');
        let (Some(file), Some(field), Some(count)) = (parts.next(), parts.next(), parts.next())
        else {
            panic!("a line of the baseline is file, field and count: {line}");
        };
        baseline.insert(
            (file.to_owned(), field.to_owned()),
            count.parse::<usize>().expect("a count is a number"),
        );
    }
    let mut problems = Vec::new();
    for (key, count) in &counts {
        let allowed = baseline.get(key).copied().unwrap_or(0);
        if *count > allowed {
            problems.push(format!(
                "{} writes the field {} as text {count} times, and the baseline allows {allowed}. Write the field as itself, such as `revision = revision.value()`.",
                key.0, key.1
            ));
        }
    }
    for (key, allowed) in &baseline {
        let count = counts.get(key).copied().unwrap_or(0);
        if count < *allowed {
            problems.push(format!(
                "{} writes the field {} {count} times, below the baseline of {allowed}. Lower the baseline with TADORU_WRITE_LOG_BASELINE=1.",
                key.0, key.1
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The scan finds each form of a field written as text, with each delimiter, in a braced group and
/// with a comment between the fields, and no other text: not the format arguments after the
/// message, not the field written as itself, not another macro, and not the text of a macro in a
/// string or a comment. Breaks: the scan that reads past the message counts `?answer`; the scan of
/// text, not tokens, counts the macro in the string; the message test that ignores a quoted key
/// stops at `{ "quoted" = .. }`; a character that ends at its escaped tick counts the macro in the
/// string after `['\'','"']`; a value that keeps its `::` or its parentheses misses `rooted_field`
/// and `parened`.
#[test]
fn the_scan_reads_each_form_of_a_field() {
    let fixture = r##"
        tracing::info!(%zone, revision = applied.revision.value(), "checkpointed the zone");
        tracing::warn!(
            parent = %parent.revision,
            error = ?error,
            count = 3,
            "the parent {} did not read", ?answer
        );
        tracing::event!(target: "tadoru::config", tracing::Level::WARN, ?seen, "seen");
        tracing::error!(path = %path.display(), "a ( in text, \" and %quoted");
        warn!(at = ?when /* a ?comment, %and = %more */, "bare");
        tracing::warn!(
            // A comment, as in = %text, of the field below.
            owner = %record.name,
            "a comment between the fields"
        );
        tracing::debug!("only a message {}", %not_a_field);
        my::info!(skipped = %other_path, "another macro");
        let _ = format!("{}", ?not_an_event);
        tracing::info!(r#"a raw message"#, %after);
        tracing::info!(name = %'x', "a character");
        tracing::info!({ grouped = %revision, plain = revision.value() }, "applied");
        tracing::info![bracketed = %revision, "square"];
        tracing::info! { braced = ?revision, "curly" }
        let quoted = "tracing::info!(in_a_string = %revision, \"x\")";
        // tracing::info!(in_a_comment = %revision, "x");
        /* tracing::info!(in_a_block = %revision, "x"); */
        tracing::info!(shown = display(revision), "display");
        tracing::info!(dumped = debug(revision), "debug");
        tracing::info!(wrapped = tracing::field::display(revision), "field");
        tracing::info!(made = format!("{revision}"), "format");
        tracing::info!(said = revision.to_string(), "to_string");
        tracing::info!(compared = a == b, "a comparison");
        tracing::info!({ "quoted" = %revision, "kept" = revision.value() }, "a quoted key");
        tracing::info!({ "only_plain" = revision.value() }, "a quoted key, not text");
        let _ = ['\'','"'];
        tracing::info!(after_chars = %revision, "after escaped quotes");
        let _ = ['\\', '\u{27}', '\'', '"'];
        let in_text = "tracing::info!(after_chars_text = %revision, \"x\")";
        tracing::info!(rooted_field = ::tracing::field::display(revision), "rooted field");
        tracing::info!(parened = (revision.to_string()), "parenthesized");
        tracing::info!(nested = ((display(revision))), "doubly parenthesized");
        tracing::info!(rooted_plain = ::core::convert::identity(revision), "rooted, not text");
        tracing::info!(parened_plain = (revision.value()), "parenthesized, not text");
        ::tracing::warn!(rooted = %revision, "a rooted path");
    "##;
    let found: Vec<String> = scan(fixture)
        .into_iter()
        .map(|formatted| format!("{}{}", formatted.form, formatted.field))
        .collect();
    assert_eq!(
        found,
        [
            "%zone",
            "%parent",
            "?error",
            "?seen",
            "%path",
            "?at",
            "%owner",
            "%name",
            "%grouped",
            "%bracketed",
            "?braced",
            "display(shown",
            "debug(dumped",
            "field::wrapped",
            "format!made",
            ".to_string()said",
            "%\"..\"",
            "%after_chars",
            "field::rooted_field",
            ".to_string()parened",
            "display(nested",
            "%rooted",
        ]
    );
}
