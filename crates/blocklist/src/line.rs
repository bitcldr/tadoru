//! One line of a published list, and what it says.
//!
//! A line is classified on its own rather than by the file it is in. Real lists mix the
//! forms, and a file with one hosts line in it is not a hosts file to everybody who
//! publishes one.
//!
//! | Line                        | Answer      | Means                             |
//! | --------------------------- | ----------- | --------------------------------- |
//! | `0.0.0.0 ads.example.com`   | Block       | Block `ads.example.com`           |
//! | `127.0.0.1 ads.example.com` | Block       | The same. The address is ignored  |
//! | `192.0.2.10 printer.local`  | Ignored     | A real mapping in a hosts file    |
//! | `ads.example.com`           | Block       | Block it, subtree by the setting  |
//! | `*.ads.example.com`         | Block       | Block it and every name under it  |
//! | `# a comment`               | Ignored     | Also `!`, which Adblock lists use |
//! | `[Adblock Plus]`            | Ignored     | A header line in square brackets  |
//! | An Adblock Plus rule        | Unsupported | Read by `03-abp-syntax.md`        |
//! | `local=/ads.example.com/`   | Unsupported | The dnsmasq form, which nothing reads |
//!
//! A line is bytes rather than text. A list from the internet holds whatever bytes its
//! publisher wrote, so a line that is not a name is counted rather than repaired. Reading
//! it lossily first turns a broken byte into a question mark and then into a name nobody
//! published.
//!
//! See `docs/04-blocking-and-first-deploy/01-blocklist-engine.md`.

use std::net::IpAddr;

use crate::name::{Name, NameProblem};

/// The longest line this reads, in bytes.
///
/// A rule of that length is not a name, and the limit stops one line from holding a
/// megabyte.
pub const MAX_LINE: usize = 1024;

/// The addresses a hosts line uses to mean "block this".
///
/// Any other address is a real mapping in somebody's hosts file, and reading it as a block
/// turns a local name into a refusal.
const BLOCKING: &[&str] = &["0.0.0.0", "127.0.0.1", "::1"];

/// The names every hosts-format list starts with, which are the machine's own.
///
/// The `ip6-` names are the ones a hosts file gives loopback over IPv6, and StevenBlack's
/// list carries them behind `::1`. Without them here, `::1 ip6-localhost` becomes a block
/// of a name the publisher meant as the machine's own. Found by review.
const OWN: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
];

/// The dialect a source is read as.
///
/// One value today. `03-abp-syntax.md` adds `Abp`, which reads only the Adblock Plus forms
/// and counts everything else, for a source an operator knows the shape of.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Format {
    /// Classify each line on its own.
    #[default]
    Auto,
}

/// What a source says about reading its own body.
///
/// The `subtree` rule is here because a plain name does not say what it covers. A name in
/// an Adblock rule does say, and so does a `*.name` line, and both of those win over this
/// setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub format: Format,
    /// Whether a plain name means that name and every name under it.
    pub subtree: bool,
}

impl Default for Reading {
    /// Subtree, because that is what both publishers mean by their plain-domain files. An
    /// entry for `example.com` blocks `subdomain.example.com` and does not block
    /// `thiseexample.com`.
    fn default() -> Self {
        Self {
            format: Format::Auto,
            subtree: true,
        }
    }
}

/// Why a line that looks like a rule is not one.
///
/// A detail enum, not the crate error: reading a line is not a `Result`, and the crate has
/// one error type (`BlocklistError`). It carries a `Display` for the message an import shows
/// about one line (`06-rust-style.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// The name in it is not a name.
    Name(NameProblem),
    /// Too many bytes to be a rule, refused without being read.
    Length { bytes: usize, limit: usize },
    /// A byte outside UTF-8 somewhere in the line.
    NotText,
    /// Fields this cannot read as one rule, such as a name with a stray token after it.
    Fields { fields: usize },
}

impl core::fmt::Display for Invalid {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Name(problem) => write!(out, "{problem}"),
            Self::Length { bytes, limit } => {
                write!(out, "the line is {bytes} bytes, and this reads {limit}")
            }
            Self::NotText => write!(out, "it holds a byte outside UTF-8"),
            Self::Fields { fields } => write!(
                out,
                "this holds {fields} fields, and a rule is one name or an address and a name"
            ),
        }
    }
}

/// One line in, one answer out.
///
/// Five answers rather than a `Result`, because three of them are not errors and an
/// operator reads all six counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// Block this name, and every name under it where `subtree`.
    Block { name: Name, subtree: bool },
    /// Allow this name, whatever a block rule says. `03-abp-syntax.md` reads the `@@` rules
    /// that produce one from a body, and an operator's own entries arrive as one.
    Allow { name: Name, subtree: bool },
    /// A comment, a header line, a blank line, a real hosts mapping, or one of the
    /// machine's own names.
    Ignored,
    /// A rule this build does not read: Adblock Plus until `03-abp-syntax.md`, and the
    /// dnsmasq form, which nothing reads yet.
    Unsupported,
    /// It looks like a rule and is not a usable name.
    Invalid(Invalid),
}

/// Read one line as a single answer.
///
/// A line arrives without its ending. This is for the fuzz target and for a caller that
/// wants one answer. `Compiler` reads a body with `read_each`, because a hosts line holds
/// one address and one or more names, and each name is a rule of its own. This returns the
/// first of those.
pub fn read_line(line: &[u8], reading: Reading) -> Line {
    let mut first = None;
    read_each(line, reading, |read| {
        if first.is_none() {
            first = Some(read);
        }
    });
    // A line that yields nothing is a blank line or a comment, which is ignored.
    first.unwrap_or(Line::Ignored)
}

/// Read one line, and give each rule it holds to `emit`.
///
/// One `Line` per rule, so a hosts line of one address and three names is three calls. A
/// comment, a blank line, an unsupported line and an invalid line are each one call, so a
/// caller counts what it is given.
pub fn read_each(line: &[u8], reading: Reading, mut emit: impl FnMut(Line)) {
    // Length first, so a megabyte on one line is refused without being scanned for
    // anything else.
    if line.len() > MAX_LINE {
        emit(Line::Invalid(Invalid::Length {
            bytes: line.len(),
            limit: MAX_LINE,
        }));
        return;
    }
    // The whole line has to be text. A list from the internet holds whatever bytes its
    // publisher wrote, and a byte outside UTF-8 anywhere in the line, even in a comment
    // after the rule, makes the line one this cannot read. Found by review of a rule whose
    // trailing comment held a bad byte and was read as a block anyway.
    if core::str::from_utf8(line).is_err() {
        emit(Line::Invalid(Invalid::NotText));
        return;
    }
    // One dialect today, and this is what makes the next one arrive as a compile error
    // rather than as a setting nobody reads. `03-abp-syntax.md` adds `Format::Abp`.
    let Format::Auto = reading.format;

    let trimmed = trim(line);
    let Some(first) = trimmed.first() else {
        // A blank line, or whitespace only. Counted as ignored, the same as a comment.
        emit(Line::Ignored);
        return;
    };
    // A comment, in either spelling, and the header line an Adblock list starts with.
    if matches!(first, b'#' | b'!' | b'[') {
        emit(Line::Ignored);
        return;
    }
    if unsupported(trimmed) {
        emit(Line::Unsupported);
        return;
    }

    // A note after the rule, which hosts files carry. What is left can be nothing, and
    // then the line was a rule-shaped comment.
    let body = match trimmed.iter().position(|byte| *byte == b'#') {
        Some(at) => trim(&trimmed[..at]),
        None => trimmed,
    };

    let mut fields = body
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty());
    let Some(first) = fields.next() else {
        return;
    };

    match read_address(first) {
        // A hosts line: an address, then one or more names. Every name after a blocking
        // address is a rule (RFC 952 lets a host line carry aliases), and a name that is
        // itself an address is a line somebody left behind. A non-blocking address is a
        // real mapping, so the whole line is ignored.
        Some(address) => {
            if !blocking(&address) {
                emit(Line::Ignored);
                return;
            }
            let mut names = 0;
            for field in fields {
                names += 1;
                emit(read_rule(field, reading));
            }
            // An address and nothing after it, such as `0.0.0.0` on its own or the
            // `0.0.0.0 0.0.0.0` a hosts file ends with. There is no name to block.
            if names == 0 {
                emit(Line::Ignored);
            }
        }
        // One field that is a name, and a rule for it. A second field here would have
        // been the address branch, so anything after the first is a stray token, and the
        // count says so rather than dropping it.
        None => {
            let extra = fields.count();
            if extra > 0 {
                emit(Line::Invalid(Invalid::Fields { fields: 1 + extra }));
            } else {
                emit(read_rule(first, reading));
            }
        }
    }
}

/// One name field, with the leading `*.` of a wildcard rule if it has one.
///
/// A field that is itself an address is a line somebody left behind, not a name. `Ignored`
/// rather than a block of a name of four numbers.
fn read_rule(field: &[u8], reading: Reading) -> Line {
    if read_address(field).is_some() {
        return Line::Ignored;
    }
    let (text, subtree) = match field.strip_prefix(b"*.") {
        // The line says what it covers, whatever the source's setting says.
        Some(under) => (under, true),
        None => (field, reading.subtree),
    };
    if own(text) {
        return Line::Ignored;
    }
    match Name::new(text) {
        Ok(name) => Line::Block { name, subtree },
        Err(problem) => Line::Invalid(Invalid::Name(problem)),
    }
}

/// Whether this line is a form another feature reads, or none does.
///
/// Adblock Plus writes `||name^`, `@@||name^` and `/regular expression/`, and its modifiers
/// follow a `$`. The dnsmasq forms are `local=/name/`, `address=/name/1.2.3.4` and
/// `server=/name/`, which all carry `=/`. None of those bytes belongs in a name, so a line
/// holding one is a rule in another dialect rather than a broken name.
fn unsupported(line: &[u8]) -> bool {
    line.starts_with(b"||")
        || line.starts_with(b"@@")
        || line.starts_with(b"/")
        || line.contains(&b'^')
        || line.contains(&b'$')
        || windows_has(line, b"=/")
        || cosmetic(line)
}

/// Whether this line is an Adblock element-hiding rule.
///
/// `example.com##.ad` hides an element on that page and says nothing about the name. The
/// note-cutting below reads everything before a `#` as the rule, which turned such a line
/// into a block of the whole domain. The three spellings are `##`, `#@#` and `#?#`.
fn cosmetic(line: &[u8]) -> bool {
    windows_has(line, b"##") || windows_has(line, b"#@#") || windows_has(line, b"#?#")
}

/// Whether `needle` is somewhere in `line`.
fn windows_has(line: &[u8], needle: &[u8]) -> bool {
    line.windows(needle.len()).any(|window| window == needle)
}

/// One address field, or `None` where it is not an address.
fn read_address(field: &[u8]) -> Option<IpAddr> {
    let text = core::str::from_utf8(field).ok()?;
    text.parse().ok()
}

/// Whether this address is one of the three that mean "block".
fn blocking(address: &IpAddr) -> bool {
    BLOCKING
        .iter()
        .filter_map(|text| text.parse::<IpAddr>().ok())
        .any(|blocking| blocking == *address)
}

/// Whether this name is one of the machine's own.
fn own(text: &[u8]) -> bool {
    let text = text.strip_suffix(b".").unwrap_or(text);
    OWN.iter()
        .any(|name| name.as_bytes().eq_ignore_ascii_case(text))
}

/// The line without the ASCII whitespace at either end.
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

    fn read(line: &str) -> Line {
        read_line(line.as_bytes(), Reading::default())
    }

    fn exact(line: &str) -> Line {
        read_line(
            line.as_bytes(),
            Reading {
                format: Format::Auto,
                subtree: false,
            },
        )
    }

    fn blocks(line: &str) -> (String, bool) {
        match read(line) {
            Line::Block { name, subtree } => (name.to_string(), subtree),
            other => panic!("{line} read as {other:?}"),
        }
    }

    fn all(line: &str) -> Vec<Line> {
        let mut out = Vec::new();
        read_each(line.as_bytes(), Reading::default(), |read| out.push(read));
        out
    }

    /// A hosts line and a plain name reach the same rule.
    #[test]
    fn the_three_forms_reach_the_same_name() {
        assert_eq!(
            blocks("ads.example.com"),
            (String::from("ads.example.com"), true)
        );
        assert_eq!(
            blocks("0.0.0.0 ads.example.com"),
            (String::from("ads.example.com"), true)
        );
        assert_eq!(
            blocks("127.0.0.1\tads.example.com"),
            (String::from("ads.example.com"), true)
        );
        assert_eq!(
            blocks("::1 ads.example.com"),
            (String::from("ads.example.com"), true)
        );
    }

    /// The source's setting decides what a plain name covers, and a `*.` line decides for
    /// itself.
    #[test]
    fn a_wildcard_line_covers_the_subtree_whatever_the_setting_says() {
        assert_eq!(
            blocks("*.ads.example.com"),
            (String::from("ads.example.com"), true)
        );
        assert_eq!(
            exact("*.ads.example.com"),
            Line::Block {
                name: Name::new(b"ads.example.com").unwrap(),
                subtree: true
            }
        );
        assert_eq!(
            exact("ads.example.com"),
            Line::Block {
                name: Name::new(b"ads.example.com").unwrap(),
                subtree: false
            }
        );
    }

    /// A hosts line pointing at a real address is a mapping, not a block.
    #[test]
    fn a_hosts_line_to_a_real_address_is_ignored() {
        assert_eq!(read("192.0.2.10 printer.example.com"), Line::Ignored);
        assert_eq!(read("10.0.0.1 nas.example.com"), Line::Ignored);
        assert_eq!(read("fe80::1 device.example.com"), Line::Ignored);
    }

    /// A hosts line carries one address and one or more names, each a rule (RFC 952). All
    /// of them are read, rather than the first and a silent drop of the rest.
    #[test]
    fn a_hosts_line_reads_every_name() {
        let read = all("0.0.0.0 ads.example.com tracker.example.net");
        let blocked: Vec<String> = read
            .iter()
            .filter_map(|line| match line {
                Line::Block { name, .. } => Some(name.to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(blocked, vec!["ads.example.com", "tracker.example.net"]);
    }

    /// The `/etc/hosts` machine-local line an aggregated hosts file starts with. The address
    /// is loopback and every name is the machine's own, so nothing is blocked.
    #[test]
    fn the_etc_hosts_loopback_line_blocks_nothing() {
        for line in all("::1 localhost ip6-localhost ip6-loopback") {
            assert_eq!(
                line,
                Line::Ignored,
                "a machine-local name was read as a block"
            );
        }
    }

    /// A name that is itself an address is a line somebody left behind, in either position.
    #[test]
    fn a_name_that_is_an_address_is_ignored() {
        assert_eq!(read("0.0.0.0"), Line::Ignored);
        assert_eq!(all("0.0.0.0 0.0.0.0"), vec![Line::Ignored]);
        assert_eq!(all("127.0.0.1 ::1"), vec![Line::Ignored]);
    }

    #[test]
    fn what_is_ignored() {
        assert_eq!(read(""), Line::Ignored);
        assert_eq!(read("   \t "), Line::Ignored);
        assert_eq!(read("# a comment"), Line::Ignored);
        assert_eq!(read("  # an indented comment"), Line::Ignored);
        assert_eq!(read("! an Adblock comment"), Line::Ignored);
        assert_eq!(read("[Adblock Plus 2.0]"), Line::Ignored);
        assert_eq!(read("127.0.0.1 localhost"), Line::Ignored);
        assert_eq!(read("::1 localhost.localdomain"), Line::Ignored);
        assert_eq!(read("broadcasthost"), Line::Ignored);
        assert_eq!(read("LOCALHOST."), Line::Ignored);
    }

    /// A note after the rule goes, and the rule is read.
    #[test]
    fn a_note_after_a_rule_is_not_part_of_it() {
        assert_eq!(
            blocks("ads.example.com # the television"),
            (String::from("ads.example.com"), true)
        );
        assert_eq!(
            blocks("0.0.0.0 ads.example.com # the television"),
            (String::from("ads.example.com"), true)
        );
    }

    /// An element-hiding rule holds a name and says nothing about it. Reading the part
    /// before the `#` as a rule blocked the whole domain.
    #[test]
    fn an_element_hiding_rule_is_not_a_block() {
        assert_eq!(read("example.com##.ad-banner"), Line::Unsupported);
        assert_eq!(read("example.com#@#.ad-banner"), Line::Unsupported);
        assert_eq!(read("example.com#?#div:has(> .ad)"), Line::Unsupported);
    }

    /// A bare address is a line somebody left behind, not a name.
    #[test]
    fn a_bare_address_is_ignored() {
        assert_eq!(read("0.0.0.0"), Line::Ignored);
        assert_eq!(read("192.0.2.1"), Line::Ignored);
        assert_eq!(read("::1"), Line::Ignored);
    }

    #[test]
    fn what_this_build_does_not_read() {
        assert_eq!(read("||ads.example.com^"), Line::Unsupported);
        assert_eq!(read("@@||clicks.example.com^"), Line::Unsupported);
        assert_eq!(read("/ads[0-9]*\\.example\\.com/"), Line::Unsupported);
        assert_eq!(read("||example.com^$third-party"), Line::Unsupported);
        assert_eq!(read("local=/ads.example.com/"), Line::Unsupported);
        assert_eq!(read("address=/ads.example.com/0.0.0.0"), Line::Unsupported);
        assert_eq!(read("server=/example.com/192.0.2.1"), Line::Unsupported);
    }

    #[test]
    fn what_is_invalid() {
        assert_eq!(
            read("ads example.com net"),
            Line::Invalid(Invalid::Fields { fields: 3 }),
            "three fields with no address is not one rule"
        );
        assert!(matches!(
            read("ads..example.com"),
            Line::Invalid(Invalid::Name(NameProblem::EmptyLabel))
        ));
        assert!(matches!(
            read("*"),
            Line::Invalid(Invalid::Name(NameProblem::Character { byte: b'*' }))
        ));
    }

    /// A line that is not UTF-8 is invalid rather than read as a name with a question mark
    /// in it. The bad byte in a trailing comment counts too, so a rule beside it is not read.
    #[test]
    fn a_line_that_is_not_utf8_is_invalid() {
        assert_eq!(
            read_line(b"ads.ex\xffample.com", Reading::default()),
            Line::Invalid(Invalid::NotText)
        );
        assert_eq!(
            read_line(b"ads.example.com # \xff", Reading::default()),
            Line::Invalid(Invalid::NotText),
            "a bad byte in the comment makes the whole line one this cannot read"
        );
    }

    /// A megabyte on one line is refused without being read.
    #[test]
    fn a_line_too_long_is_invalid_before_it_is_read() {
        let long = vec![b'a'; MAX_LINE + 1];
        assert_eq!(
            read_line(&long, Reading::default()),
            Line::Invalid(Invalid::Length {
                bytes: MAX_LINE + 1,
                limit: MAX_LINE
            })
        );

        let huge = vec![b'a'; 1024 * 1024];
        assert!(matches!(
            read_line(&huge, Reading::default()),
            Line::Invalid(Invalid::Length { .. })
        ));
    }

    /// The publishers' own example, which is the promise an operator relies on.
    #[test]
    fn a_name_with_a_trailing_dot_and_upper_case_is_the_same_rule() {
        assert_eq!(
            blocks("Ads.Example.COM."),
            (String::from("ads.example.com"), true)
        );
    }
}
