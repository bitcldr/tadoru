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
    ///
    /// A plain name, a hosts line and an Adblock rule are all read, each as what it is. A list that
    /// mixes them is real, and this is what reads it (`03-abp-syntax.md`).
    #[default]
    Auto,
    /// Read the Adblock Plus forms and count everything else.
    ///
    /// For a source an operator knows the shape of. A hosts line in the middle of an Adblock list is
    /// then counted as invalid rather than read, which is how somebody notices a list changed shape.
    Abp,
}

/// What a line this build did not read was.
///
/// A shape rather than a sentence, so the counts are a fixed set and every source answers the same
/// fields. One number called `unsupported` cannot say "nine modifier rules and 22 regular
/// expressions", which is the answer an operator needs (`03-abp-syntax.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// A rule carrying a modifier this build does not read: `$important`, `$dnstype`, `$client`,
    /// `$denyallow`, and every other one but `$badfilter`.
    Modifier,
    /// A regular expression, which `07-regex-rules.md` reads.
    Regex,
    /// A pattern with a wildcard in it, which `07-regex-rules.md` reads.
    Wildcard,
    /// A pattern that starts with a dot, which means the names under a name and not the name. The
    /// four sets have no place for it yet.
    LeadingDot,
    /// A rule about an element on a page. A name lookup cannot honor one, ever.
    Cosmetic,
    /// A rule about a URL: a path, a scheme, or a port. The same.
    Url,
    /// A shape this build has no name for, which includes the dnsmasq form.
    Other,
}

/// How many lines of each shape a body held.
///
/// The tally of `Unread`, which is what a report carries. It is a struct rather than a map so that
/// the artifact writes a fixed number of fields and the API answers the same ones for every source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnreadCounts {
    pub modifier: u32,
    pub regex: u32,
    pub wildcard: u32,
    pub leading_dot: u32,
    pub cosmetic: u32,
    pub url: u32,
    pub other: u32,
}

impl UnreadCounts {
    /// Count one line of this shape.
    pub fn saw(&mut self, shape: Unread) {
        let at = match shape {
            Unread::Modifier => &mut self.modifier,
            Unread::Regex => &mut self.regex,
            Unread::Wildcard => &mut self.wildcard,
            Unread::LeadingDot => &mut self.leading_dot,
            Unread::Cosmetic => &mut self.cosmetic,
            Unread::Url => &mut self.url,
            Unread::Other => &mut self.other,
        };
        *at = at.saturating_add(1);
    }

    /// Every shape, counted together.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.modifier
            .saturating_add(self.regex)
            .saturating_add(self.wildcard)
            .saturating_add(self.leading_dot)
            .saturating_add(self.cosmetic)
            .saturating_add(self.url)
            .saturating_add(self.other)
    }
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
    /// What every rule of the body does. `Block` keeps the side that each line wrote, and
    /// `Allow` makes every rule an allow rule.
    ///
    /// The compile applies it, not the line reader. A line still answers with the side it
    /// wrote, so a plain name reads as a block here too, and `Compiler` moves it. A list of
    /// names to allow is a list of plain names, so the action decides what a rule does, not the
    /// form of the line (`11-console-parity/02-allow-and-block-lists.md`).
    pub action: crate::Action,
}

impl Default for Reading {
    /// Subtree, because that is what both publishers mean by their plain-domain files. An
    /// entry for `example.com` blocks `subdomain.example.com` and does not block
    /// `thiseexample.com`. And block, which is what every source did before a source could
    /// allow.
    fn default() -> Self {
        Self {
            format: Format::Auto,
            subtree: true,
            action: crate::Action::Block,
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
    /// A line in a source read as Adblock that is not one of the Adblock forms.
    ///
    /// Only where the source names `format = "abp"`. A hosts line in the middle of an Adblock list is
    /// counted rather than read, which is how somebody notices the list changed shape
    /// (`03-abp-syntax.md`).
    NotAdblock,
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
            Self::NotAdblock => write!(
                out,
                "this source is read as Adblock, and that is not one of the forms it holds"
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
    /// Remove this rule from this source before the sets are built.
    ///
    /// What `||name^$badfilter` is, and `@@||name^$badfilter` beside it. It cancels a rule the same
    /// list holds somewhere else, and reading it as a rule would turn a cancellation into the thing
    /// it was cancelling (`03-abp-syntax.md`).
    ///
    /// `allow` says which side it cancels. The design read only the block form, on the grounds that a
    /// modified exception must not be read as an exception. Review pointed out that cancelling an
    /// exception is not reading one: it can only make this server block more, which is the safe
    /// direction, and leaving it out let a publisher's cancelled exception keep allowing a name.
    Cancel {
        name: Name,
        subtree: bool,
        allow: bool,
    },
    /// A rule this build does not read, and which shape it was: the dnsmasq form, and the Adblock
    /// constructs a name lookup cannot honor.
    Unsupported(Unread),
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
    // The Adblock forms, which say their own shape. A line that carries one of the marks of that
    // syntax is read as that syntax, whichever format the source names: the marks are not name
    // characters, so nothing else can hold them (`03-abp-syntax.md`).
    if adblock_shaped(trimmed) {
        emit(read_abp(trimmed, reading.format));
        return;
    }
    // And with `format = "abp"`, a line that is not one of those forms is not a rule at all. A hosts
    // line in the middle of an Adblock list is how somebody notices the list changed shape.
    if reading.format == Format::Abp {
        emit(Line::Invalid(Invalid::NotAdblock));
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
fn adblock_shaped(line: &[u8]) -> bool {
    line.starts_with(b"||")
        || line.starts_with(b"@@")
        || line.starts_with(b"/")
        || line.starts_with(b"|")
        || line.starts_with(b".")
        || line.contains(&b'^')
        || line.contains(&b'$')
        || windows_has(line, b"=/")
        || cosmetic(line)
}

/// One Adblock Plus line, as the one answer it is.
///
/// Three forms are read: `||name^`, `||name`, and either of those behind `@@`. A fourth,
/// `||name^$badfilter`, is a cancellation. Everything else is counted with its shape, because a name
/// lookup cannot honor a rule about a path, an element or a pattern (`03-abp-syntax.md`).
///
/// `||` anchors the pattern at a name boundary, which is what makes the rule about a name rather than
/// about a substring. Without the caret the syntax means a prefix, so `||example.com` also matches
/// `example.com.evil.test` in a browser. This reads it as the name and the names under it and nothing
/// else: narrower than the syntax allows, and narrower is the safe direction.
pub fn read_abp(line: &[u8], format: Format) -> Line {
    // An element rule first. Its `##` would otherwise read as a comment marker inside a pattern.
    if cosmetic(line) {
        return Line::Unsupported(Unread::Cosmetic);
    }
    let allow = line.starts_with(b"@@");
    let rest = match allow {
        true => &line[2..],
        false => line,
    };
    // A regular expression is a pattern between two slashes, with the modifiers after it. After the
    // `@@`, because `@@/regex/` is an exception written as one and a version of this that looked
    // before the prefix called it something else.
    //
    // The end is found from the last `$` rather than the first: a `$` inside a regular expression is
    // the end-of-string anchor, and cutting at the first one turned six of the AdGuard filter's 22
    // expressions into something else. Both found by review.
    if rest.len() > 1 && rest.starts_with(b"/") {
        let bare = match rest.iter().rposition(|byte| *byte == b'$') {
            Some(at) => &rest[..at],
            None => rest,
        };
        if bare.ends_with(b"/") || rest.ends_with(b"/") {
            return Line::Unsupported(Unread::Regex);
        }
    }
    // The two anchors this build reads are `||`, which is a name boundary. A single `|` anchors the
    // start of a URL, and what follows it is a URL.
    let Some(pattern) = rest.strip_prefix(b"||".as_slice()) else {
        if rest.starts_with(b".") {
            return Line::Unsupported(Unread::LeadingDot);
        }
        if rest.starts_with(b"|") || windows_has(rest, b"://") {
            return Line::Unsupported(Unread::Url);
        }
        // A shape this reader has no name for. In a source read as Adblock that is a line the list
        // should not hold, rather than an Adblock construct this build skips: `format = "abp"` is
        // what an operator writes to see a list that changed shape. Found by review.
        return match format {
            Format::Abp => Line::Invalid(Invalid::NotAdblock),
            Format::Auto => Line::Unsupported(Unread::Other),
        };
    };

    // The modifiers, which follow a `$`. `$badfilter` cancels a rule inside this source, and every
    // other one names something the four sets cannot hold.
    let (pattern, modifiers) = match pattern.iter().position(|byte| *byte == b'$') {
        Some(at) => (&pattern[..at], Some(&pattern[at + 1..])),
        None => (pattern, None),
    };
    let cancels = match modifiers {
        // `$badfilter` and nothing else. `$badfilter,important` is two modifiers, and the second one
        // is not read, so the line is not either.
        Some(modifiers) => match modifiers == b"badfilter" {
            true => true,
            false => return Line::Unsupported(Unread::Modifier),
        },
        None => false,
    };

    // The end anchor, which says the address ends here. `||name^|` and `||name|` are both a rule
    // about the host and nothing after it, which is what this server reads a rule as. The AdGuard DNS
    // filter writes 194 of its 207 exceptions that way, and a reader without this called every one of
    // them a rule about a URL. Found by reading the real list.
    let pattern = pattern.strip_suffix(b"|".as_slice()).unwrap_or(pattern);
    // The separator character, which at the end of a host pattern says the host ends there.
    let pattern = pattern.strip_suffix(b"^".as_slice()).unwrap_or(pattern);
    if pattern.contains(&b'^') {
        // A caret inside the pattern is a rule about what follows the host.
        return Line::Unsupported(Unread::Url);
    }
    if pattern.contains(&b'*') {
        return Line::Unsupported(Unread::Wildcard);
    }
    if pattern.contains(&b'/') || pattern.contains(&b':') || pattern.contains(&b'?') {
        return Line::Unsupported(Unread::Url);
    }
    if pattern.is_empty() {
        return Line::Unsupported(Unread::Other);
    }

    // And the name itself, through the same checks every source name goes through.
    match Name::new(pattern) {
        // Subtree whatever the source's own setting says: `||name^` means the name and the names
        // under it, which is why the domains-only variants of these lists live in folders their
        // publishers call wildcard.
        Ok(name) => match (allow, cancels) {
            (allow, true) => Line::Cancel {
                name,
                subtree: true,
                allow,
            },
            (true, false) => Line::Allow {
                name,
                subtree: true,
            },
            (false, false) => Line::Block {
                name,
                subtree: true,
            },
        },
        Err(problem) => Line::Invalid(Invalid::Name(problem)),
    }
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
                ..Reading::default()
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
        for rule in [
            "example.com##.ad-banner",
            "example.com#@#.ad-banner",
            "example.com#?#div:has(> .ad)",
        ] {
            assert_eq!(read(rule), Line::Unsupported(Unread::Cosmetic), "{rule}");
        }
    }

    /// The three Adblock forms this build reads, and what each one becomes.
    ///
    /// `||name^` and `||name` are one rule about one name and the names under it. Without the caret
    /// the syntax means a prefix, and this reads it narrower on purpose: blocking a stranger's name
    /// because a list mentioned a prefix of it is a rule nobody wrote (`03-abp-syntax.md`).
    #[test]
    fn the_adblock_forms_this_build_reads() {
        for rule in ["||ads.example.com^", "||ads.example.com"] {
            assert_eq!(
                read(rule),
                Line::Block {
                    name: Name::new(b"ads.example.com").unwrap(),
                    subtree: true,
                },
                "{rule}"
            );
        }
        for rule in ["@@||good.example.com^", "@@||good.example.com"] {
            assert_eq!(
                read(rule),
                Line::Allow {
                    name: Name::new(b"good.example.com").unwrap(),
                    subtree: true,
                },
                "{rule}"
            );
        }
        // A subtree rule whatever the source says, because the form says so itself.
        assert_eq!(
            read_line(
                b"||ads.example.com^",
                Reading {
                    format: Format::Auto,
                    subtree: false,
                    ..Reading::default()
                },
            ),
            Line::Block {
                name: Name::new(b"ads.example.com").unwrap(),
                subtree: true,
            }
        );
        // A `$badfilter` line is a cancellation rather than a rule. Reading it as a block would turn
        // a cancellation into the thing it was cancelling.
        assert_eq!(
            read("||pl.ua^$badfilter"),
            Line::Cancel {
                name: Name::new(b"pl.ua").unwrap(),
                subtree: true,
                allow: false,
            }
        );
        // And the same for an exception. Cancelling one can only make this server block more, which
        // is the safe direction (`03-abp-syntax.md`). Found by review.
        assert_eq!(
            read("@@||pl.ua^$badfilter"),
            Line::Cancel {
                name: Name::new(b"pl.ua").unwrap(),
                subtree: true,
                allow: true,
            }
        );
    }

    /// A name written with the root dot is the same name.
    ///
    /// `||example.com.^` and `||example.com^` are one rule, because `example.com.` is how the same
    /// name is written with the root on the end. Review read this as a rule about a wider name, and
    /// the two are the same name in DNS: the reader takes the root dot off every name it reads, from
    /// a plain line as well as from an Adblock rule.
    #[test]
    fn the_root_dot_is_the_same_name() {
        let plain = read("||example.com^");
        let rooted = read("||example.com.^");
        assert_eq!(plain, rooted);
        assert_eq!(
            rooted,
            Line::Block {
                name: Name::new(b"example.com").unwrap(),
                subtree: true,
            }
        );
        // And the same in a plain line, which is where the rule comes from.
        assert_eq!(read("example.com."), read("example.com"));
    }

    /// Every Adblock shape this build counts, with the shape it is counted as.
    #[test]
    fn the_adblock_shapes_this_build_counts() {
        for (rule, shape) in [
            // A modifier other than `$badfilter`, block or exception alike.
            ("||ads.example.com^$important", Unread::Modifier),
            ("||ads.example.com^$dnstype=AAAA", Unread::Modifier),
            ("||ads.example.com^$badfilter,important", Unread::Modifier),
            // An exception carrying any other modifier: reading it as a plain exception would allow
            // more than the publisher wrote.
            ("@@||x.example.com^$dnstype=AAAA", Unread::Modifier),
            // A regular expression, in either spelling and with modifiers after it.
            ("@@/^ads[0-9]+\\.example\\.com/", Unread::Regex),
            ("/^ads[0-9]+\\.example\\.com/$important", Unread::Regex),
            // A bare `$` with nothing after it is a modifier list this build does not read.
            ("||ads.example.com^$", Unread::Modifier),
            // `$badfilter` written twice is two modifiers, and the second is not read.
            ("||ads.example.com^$badfilter,badfilter", Unread::Modifier),
            // And the spelling matters: the syntax is lower case.
            ("||ads.example.com^$BADFILTER", Unread::Modifier),
            // Two separators, which is a rule about what follows the host.
            ("||ads.example.com^^", Unread::Url),
            // An anchor with no pattern behind it.
            ("@@||", Unread::Other),
            // A pattern that is not a name.
            ("/^ads[0-9]+\\.example\\.com/", Unread::Regex),
            ("||ads.*.example.com^", Unread::Wildcard),
            (".ads.example.com^", Unread::LeadingDot),
            ("||ads.example.com/track^", Unread::Url),
            ("|http://ads.example.com/x", Unread::Url),
            ("||ads.example.com:8080^", Unread::Url),
            ("||ads.example.com^/path", Unread::Url),
            // A form this build has no name for.
            ("@@ads.example.com", Unread::Other),
            ("||^", Unread::Other),
        ] {
            assert_eq!(read(rule), Line::Unsupported(shape), "{rule}");
        }
    }

    /// A source read as Adblock counts a hosts line rather than reading it.
    ///
    /// That is what naming the format buys: a list that changed shape is visible instead of half
    /// read (`03-abp-syntax.md`).
    #[test]
    fn a_source_read_as_adblock_reads_nothing_else() {
        let abp = Reading {
            format: Format::Abp,
            ..Reading::default()
        };
        assert_eq!(
            read_line(b"||ads.example.com^", abp),
            Line::Block {
                name: Name::new(b"ads.example.com").unwrap(),
                subtree: true,
            }
        );
        assert_eq!(
            read_line(b"0.0.0.0 ads.example.com", abp),
            Line::Invalid(Invalid::NotAdblock)
        );
        assert_eq!(
            read_line(b"ads.example.com", abp),
            Line::Invalid(Invalid::NotAdblock)
        );
        // A comment is a comment in either dialect.
        assert_eq!(read_line(b"! Title: a list", abp), Line::Ignored);
        assert_eq!(read_line(b"", abp), Line::Ignored);
    }

    /// A bare address is a line somebody left behind, not a name.
    #[test]
    fn a_bare_address_is_ignored() {
        assert_eq!(read("0.0.0.0"), Line::Ignored);
        assert_eq!(read("192.0.2.1"), Line::Ignored);
        assert_eq!(read("::1"), Line::Ignored);
    }

    /// The dnsmasq forms, which nothing reads yet.
    #[test]
    fn what_this_build_does_not_read() {
        assert_eq!(
            read("local=/ads.example.com/"),
            Line::Unsupported(Unread::Other)
        );
        assert_eq!(
            read("address=/ads.example.com/0.0.0.0"),
            Line::Unsupported(Unread::Other)
        );
        assert_eq!(
            read("server=/example.com/192.0.2.1"),
            Line::Unsupported(Unread::Other)
        );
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
