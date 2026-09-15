//! What a publisher says about their own file, read from the comments at the top of it.
//!
//! Both publishers this crate is built against declare the same three facts, in their own words
//! (`01-blocklist-engine.md`). HaGeZi writes `# Number of entries: 224572` and oisd writes
//! `# Entries: 56071`. Both write `# Expires: 8 hours`. Both write a title and a version.
//!
//! What each one is for is `02-atomic-list-compilation.md`. The count is a gate: a body that reads
//! as fewer rules than the publisher counted is a body that lost something on the way, and that is
//! the shape of a download a proxy cut short. The expiry shortens this source's own interval, so a
//! list that changes every eight hours is not fetched once a day. The title and the version go in
//! the record an operator reads, because a question about one bad rule starts with which version
//! of which list.
//!
//! Nothing here is a refusal. A header that declares none of it is an ordinary file, and every
//! field comes back as nothing.

/// How many lines at the top of a body are read as its header.
///
/// Both publishers write ten to thirteen. The bound is what stops a body of a million comment
/// lines being scanned for a key that is not there, and a body whose first rule is on line 200 is
/// a body whose header this does not need to read.
const MAX_LINES: usize = 64;

/// The longest header line this reads.
///
/// A line longer than this is skipped rather than examined, because examining it means lower-casing
/// a key of that length. It is the reader's own line bound, so a header line this skips is a line
/// the body reader would call too long as well. Found by review of a header with no byte bound at
/// all.
const MAX_LINE: usize = crate::MAX_LINE;

/// The most a title or a version this keeps can be.
///
/// They go in a record an operator reads and in an artifact on disk. A publisher who writes a
/// kilobyte of title gets the first 200 bytes of it.
const MAX_TEXT: usize = 200;

/// The longest expiry that means anything, in minutes.
///
/// A year. Past that a publisher is saying "never", and the configured interval is what decides
/// anyway, because the rule is one-sided: a declared expiry can only shorten it.
const MAX_MINUTES: u32 = 365 * 24 * 60;

/// What the comments at the top of a body declared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    /// How many entries the publisher counted.
    pub declared: Option<u32>,
    /// How long the publisher says the file stays current, in minutes.
    pub expires: Option<u32>,
    /// The list's own name for itself.
    pub title: Option<String>,
    /// The list's own version.
    pub version: Option<String>,
}

/// Read the header of a body.
///
/// Only the comments before the first rule. A `# Entries:` line in the middle of a body is a
/// comment somebody wrote, not a declaration about the file, and reading one would let a source
/// change what a gate compares against by writing a line.
#[must_use]
pub fn read(body: &[u8]) -> Header {
    let mut found = Header::default();
    for (at, line) in body.split(|byte| *byte == b'\n').enumerate() {
        if at >= MAX_LINES {
            break;
        }
        let line = trim(line.strip_suffix(b"\r").unwrap_or(line));
        // A blank line inside a header is a blank line: oisd writes one between its keys and its
        // sentences. The first line that is neither blank nor a comment is where the body starts.
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_LINE {
            continue;
        }
        // Every spelling of a comment the body reader ignores, so the two agree about where a
        // header ends. A list in the Adblock Plus form starts with `[Adblock Plus 2.0]` and writes
        // its comments with `!`, and stopping at either of those hid every declaration below it.
        // Found by review.
        let Some(comment) = strip_comment(line) else {
            break;
        };
        let Some((key, value)) = split(trim(comment)) else {
            continue;
        };
        // The publishers spell these in a fixed case, and a spelling of `entries:` costs nothing
        // to accept.
        let key = key.to_ascii_lowercase();
        let value = trim(value);
        match key.as_slice() {
            b"number of entries" | b"entries" => {
                found.declared = found.declared.or_else(|| number(value));
            }
            b"expires" => found.expires = found.expires.or_else(|| minutes(value)),
            b"title" => found.title = found.title.take().or_else(|| text(value)),
            b"version" => found.version = found.version.take().or_else(|| text(value)),
            _ => {}
        }
    }
    found
}

/// A comment line without its marker, or nothing where the line is not a comment.
///
/// The three markers `crate::line` ignores: `#` in a hosts or domains file, `!` in an Adblock Plus
/// one, and the `[Adblock Plus 2.0]` line such a file starts with. A bracketed line holds no key
/// and a value, so it comes back as nothing to read rather than as the end of the header.
fn strip_comment(line: &[u8]) -> Option<&[u8]> {
    match line.first()? {
        b'#' | b'!' => line.get(1..),
        b'[' => Some(b""),
        _ => None,
    }
}

/// One header line as a key and a value, split at the first colon.
///
/// A value can hold colons of its own: oisd's version is a number and HaGeZi's homepage is a URL.
/// So the first colon is the boundary and the rest is the value.
fn split(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = line.iter().position(|byte| *byte == b':')?;
    let key = trim(line.get(..at)?);
    let value = line.get(at + 1..)?;
    match key.is_empty() {
        true => None,
        false => Some((key, value)),
    }
}

/// A plain number, or nothing.
///
/// Nothing for a number with anything else in it. A publisher writing `about 200000` is declaring
/// nothing this can compare against, and guessing at it would make the gate refuse a good body.
fn number(value: &[u8]) -> Option<u32> {
    let text = core::str::from_utf8(value).ok()?;
    text.trim().parse::<u32>().ok()
}

/// An expiry as minutes.
///
/// The forms the publishers write are `8 hours` and `1 hours`, so a number and a unit. Days,
/// hours and minutes are read, in the singular and the plural, because a publisher who writes
/// `1 hour` means the same thing as one who writes `1 hours`. A unit this does not know is
/// nothing rather than a guess: reading `8 fortnights` as 8 minutes would fetch a list 20 times
/// a day.
fn minutes(value: &[u8]) -> Option<u32> {
    let text = core::str::from_utf8(value)
        .ok()?
        .trim()
        .to_ascii_lowercase();
    let (count, unit) = text.split_once(char::is_whitespace)?;
    let count: u32 = count.trim().parse().ok()?;
    let unit = unit.trim();
    let each = match unit.trim_end_matches('s') {
        "minute" | "min" => 1,
        "hour" | "hr" => 60,
        "day" => 24 * 60,
        "week" => 7 * 24 * 60,
        _ => return None,
    };
    let minutes = count.saturating_mul(each).min(MAX_MINUTES);
    // Zero is a publisher saying the file is never current, which is not a statement this can act
    // on: the interval it would give is no interval at all.
    (minutes > 0).then_some(minutes)
}

/// A title or a version, bounded, or nothing where it is empty.
///
/// Text this server puts in a record and a log line, so a control byte in it is refused rather
/// than passed on. A publisher's own title is words, and a title with an escape sequence in it is
/// a title somebody wrote to move a terminal cursor.
fn text(value: &[u8]) -> Option<String> {
    let text = core::str::from_utf8(value).ok()?.trim();
    if text.is_empty() || text.chars().any(char::is_control) {
        return None;
    }
    // A title that fits is kept whole. A longer one is cut on a character boundary rather than a
    // byte one, so a title of names in another script is shortened and not broken.
    let cut = match text.len() <= MAX_TEXT {
        true => text.len(),
        false => text
            .char_indices()
            .map(|(at, _)| at)
            .take_while(|at| *at <= MAX_TEXT)
            .last()
            .unwrap_or(0),
    };
    Some(text.get(..cut).unwrap_or(text).trim_end().to_string())
}

/// The bytes without the ASCII whitespace at either end.
fn trim(line: &[u8]) -> &[u8] {
    let from = line
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(line.len());
    let to = line
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(from, |at| at + 1);
    line.get(from..to).unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// HaGeZi's header, as their file writes it.
    #[test]
    fn the_hagezi_header_reads() {
        let body = b"# Title: HaGeZi's Multi PRO - extended protection (recommended)\n\
                     # Homepage: https://github.com/hagezi/dns-blocklists\n\
                     # Expires: 8 hours\n\
                     # Last modified: 15 Sep 2026 08:23 UTC\n\
                     # Version: 2026.0915.0823.41\n\
                     # Syntax: Domains (without subdomains)\n\
                     # Number of entries: 224572\n\
                     #\n\
                     ads.example.com\n";
        let found = read(body);
        assert_eq!(found.declared, Some(224_572));
        assert_eq!(found.expires, Some(8 * 60));
        assert_eq!(
            found.title.as_deref(),
            Some("HaGeZi's Multi PRO - extended protection (recommended)")
        );
        assert_eq!(found.version.as_deref(), Some("2026.0915.0823.41"));
    }

    /// oisd's header, which spells two of the keys differently and puts the version first.
    #[test]
    fn the_oisd_header_reads() {
        let body = b"# Version: 202609151217\n\
                     # Title: oisd small\n\
                     # Syntax: Domains (wildcards) without *.\n\
                     # Entries: 56071\n\
                     # Last modified: 2026-09-15T12:17:04+0000\n\
                     # Expires: 1 hours\n\
                     # Homepage: https://oisd.nl\n\
                     \n\
                     # All domains and their subdomains should be blocked\n\
                     \n\
                     0--foodwarez.da.ru\n";
        let found = read(body);
        assert_eq!(found.declared, Some(56_071));
        assert_eq!(found.expires, Some(60));
        assert_eq!(found.title.as_deref(), Some("oisd small"));
        assert_eq!(found.version.as_deref(), Some("202609151217"));
    }

    /// A header declaring none of it is an ordinary file.
    #[test]
    fn a_body_with_no_header_declares_nothing() {
        assert_eq!(
            read(b"ads.example.com\nmore.example.net\n"),
            Header::default()
        );
        assert_eq!(read(b""), Header::default());
        assert_eq!(
            read(b"# just a comment\n\nads.example.com\n"),
            Header::default()
        );
    }

    /// A declaration after the first rule is a comment somebody wrote, not a header.
    ///
    /// Reading one would let the body of a source change what a gate compares against by writing
    /// a line in the middle of itself.
    #[test]
    fn a_declaration_below_the_first_rule_is_not_read() {
        let body = b"# Entries: 2\n\
                     ads.example.com\n\
                     # Entries: 999999\n\
                     # Expires: 1 minutes\n\
                     more.example.net\n";
        let found = read(body);
        assert_eq!(found.declared, Some(2), "the header's own count");
        assert_eq!(
            found.expires, None,
            "past the first rule nothing is a header"
        );
    }

    /// The first of two declarations of one key wins.
    ///
    /// A publisher who writes a key twice is one this server reads once, and taking the first is
    /// what makes the answer the same whatever follows.
    #[test]
    fn the_first_declaration_of_a_key_wins() {
        let body = b"# Entries: 100\n# Entries: 200\n# Title: first\n# Title: second\nx.example\n";
        let found = read(body);
        assert_eq!(found.declared, Some(100));
        assert_eq!(found.title.as_deref(), Some("first"));
    }

    /// Every expiry form, and what each one is worth in minutes.
    #[test]
    fn an_expiry_reads_as_minutes() {
        let of = |text: &str| read(format!("# Expires: {text}\nx.example\n").as_bytes()).expires;
        assert_eq!(of("8 hours"), Some(480));
        assert_eq!(of("1 hours"), Some(60));
        assert_eq!(of("1 hour"), Some(60));
        assert_eq!(of("30 minutes"), Some(30));
        assert_eq!(of("1 min"), Some(1));
        assert_eq!(of("2 days"), Some(2880));
        assert_eq!(of("1 week"), Some(10_080));
        assert_eq!(of("4 HOURS"), Some(240), "the unit is not case-sensitive");

        // What is not an expiry this can act on.
        assert_eq!(of("0 hours"), None, "never current is not an interval");
        assert_eq!(of("8"), None, "a number with no unit says nothing");
        assert_eq!(of("soon"), None);
        assert_eq!(
            of("8 fortnights"),
            None,
            "a unit this does not know is not minutes"
        );
        assert_eq!(of("-3 hours"), None);
        assert_eq!(
            of("100000 weeks"),
            Some(MAX_MINUTES),
            "an expiry past a year is a year, and the interval decides anyway"
        );
    }

    /// A count that is not a plain number declares nothing.
    #[test]
    fn a_count_that_is_not_a_number_declares_nothing() {
        let of = |text: &str| read(format!("# Entries: {text}\nx.example\n").as_bytes()).declared;
        assert_eq!(of("224572"), Some(224_572));
        assert_eq!(of("  224572  "), Some(224_572), "whitespace either side");
        assert_eq!(of("about 200000"), None);
        assert_eq!(of("224,572"), None, "a separator is not a digit");
        assert_eq!(of("-1"), None);
        assert_eq!(of("99999999999999"), None, "past what a count can be");
        assert_eq!(of(""), None);
    }

    /// A title with a control byte in it is not kept, and a long one is cut.
    #[test]
    fn a_title_is_words_and_nothing_else() {
        let of = |text: &str| read(format!("# Title: {text}\nx.example\n").as_bytes()).title;
        assert_eq!(of("oisd small"), Some(String::from("oisd small")));
        assert_eq!(of("  spaced  "), Some(String::from("spaced")));
        assert_eq!(of(""), None);
        assert_eq!(
            of("clear\u{1b}[2J"),
            None,
            "an escape sequence in a title is a title that moves a terminal cursor"
        );

        let long = "a".repeat(500);
        let kept = of(&long).expect("a long title is cut rather than dropped");
        assert!(kept.len() <= MAX_TEXT, "{} bytes", kept.len());
    }

    /// The header of a list in the Adblock Plus form reads, marker and all.
    ///
    /// Such a file starts with `[Adblock Plus 2.0]` and writes its comments with `!`. The body
    /// reader ignores both, and a header reader that stopped at either would read nothing from one
    /// of those files. Found by review.
    #[test]
    fn an_adblock_header_reads() {
        let body = b"[Adblock Plus 2.0]\n\
                     ! Title: somebody's list\n\
                     ! Expires: 4 days\n\
                     ! Entries: 4200\n\
                     ||ads.example.com^\n";
        let found = read(body);
        assert_eq!(found.declared, Some(4200));
        assert_eq!(found.expires, Some(4 * 24 * 60));
        assert_eq!(found.title.as_deref(), Some("somebody's list"));
    }

    /// A line longer than the reader's own bound is skipped rather than examined.
    ///
    /// Examining it means lower-casing a key of that length, and a body is megabytes. Found by
    /// review.
    #[test]
    fn a_line_past_the_bound_is_skipped() {
        let mut body = String::from("# ");
        body.push_str(&"k".repeat(crate::MAX_LINE + 10));
        body.push_str(": 1\n# Entries: 7\nx.example\n");
        assert_eq!(
            read(body.as_bytes()).declared,
            Some(7),
            "the long line is skipped and the header carries on"
        );
    }

    /// A key with no colon, and a line that is only a colon, are not declarations.
    #[test]
    fn a_line_that_is_not_a_key_and_a_value_is_skipped() {
        let body = b"# no colon here\n# : nothing\n# Entries: 7\nx.example\n";
        assert_eq!(read(body).declared, Some(7));
    }

    /// A header of a thousand comment lines is not scanned to the end of it.
    #[test]
    fn only_the_first_lines_are_read_as_a_header() {
        let mut body = String::new();
        for at in 0..MAX_LINES + 10 {
            body.push_str(&format!("# filler {at}\n"));
        }
        body.push_str("# Entries: 7\nx.example\n");
        assert_eq!(
            read(body.as_bytes()).declared,
            None,
            "a declaration past the bound is not read"
        );
    }

    /// A body that is not text reads as a header of nothing rather than a panic.
    #[test]
    fn bytes_that_are_not_text_declare_nothing() {
        let body = [
            b'#', b' ', b'E', b'n', b't', b'r', b'i', b'e', b's', b':', 0xff, 0xfe,
        ];
        assert_eq!(read(&body), Header::default());
    }
}
