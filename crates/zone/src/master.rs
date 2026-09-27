//! The RFC 1035 master file format, read into records.
//!
//! One pass makes entries out of the text, and a second pass makes a record out of each entry.
//! An entry is the tokens of one record, which is one line unless parentheses join several.
//! Splitting it that way keeps the quoting rules in one place: a comment, a quoted string and
//! a line that continues are all decided while the text is cut up, and never again.
//!
//! Every refusal names the line it happened on. The file is text somebody wrote by hand, so a
//! message that says only "invalid" costs them a search.

use std::net::{Ipv4Addr, Ipv6Addr};

use dns_proto::{Class, Name, RData, Record, RecordType, Soa, Ttl, TxtData};

/// The record types a zone of this build holds.
///
/// The ones a homelab writes by hand. A file holding another type is refused rather than read
/// as opaque data, so nobody discovers the gap from a missing answer
/// (`04-blocking-and-first-deploy/10-local-zone-lite.md`). TXT is in the list rather than beside
/// it, so the reader and `manual/zones.md` read one list.
const HELD: [RecordType; 7] = [
    RecordType::SOA,
    RecordType::NS,
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::PTR,
    RecordType::TXT,
];

/// The directives a master file of this build carries, each taking one value.
///
/// One list, because the reader and the manual page have to agree about it.
const DIRECTIVES: [&str; 2] = ["$TTL", "$ORIGIN"];

/// The class words a record line can carry. Both mean the internet class.
///
/// `CLASS1` is the numbered spelling of IN (RFC 3597 section 5), so it is the same class and not a
/// refusal. Review found it refused. Both words are matched without case, the way `IN` already
/// was, because `is_class` below reads every class word without case as well. One list, because
/// `manual/zones.md` publishes it.
const ACCEPTED_CLASSES: [&str; 2] = ["IN", "CLASS1"];

/// The longest character string a TXT record holds (RFC 1035 section 3.3).
const MAX_STRING: usize = 255;

/// The longest payload any record holds, because RDLENGTH is two bytes (RFC 1035 section
/// 4.1.3).
///
/// One TXT record takes as many strings as somebody types, and 256 strings of 255 bytes each
/// pass this. The reader refuses that here rather than letting the answer fail to write later,
/// which is where review found it.
const MAX_RDATA: usize = 65_535;

/// The most words one entry holds, which bounds what one line allocates.
///
/// Only a TXT record takes many words, and each of its strings carries at least its own length
/// byte, so [`MAX_RDATA`] strings is the most any valid record reaches. The eight is the owner,
/// the lifetime, the class and the type, with room to spare. Review found the reader holding
/// every word of a line before it read the record, so one line of two million words allocated
/// all of them to be refused for having four too many.
const MAX_WORDS: usize = MAX_RDATA + 8;

/// Why one line of a master file does not read.
///
/// A detail enum, not the crate error, which is [`ZoneError`](crate::ZoneError)
/// (`06-rust-style.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// A `(` with no `)`, or a `)` with no `(`.
    UnmatchedParenthesis,
    /// A `"` with no `"` before the end of the line.
    UnterminatedString,
    /// Bytes that are not text. The file is read as text, so this is the one refusal that
    /// cannot come from what somebody typed.
    NotText,
    /// A line with an owner and nothing else.
    NothingAfterTheOwner,
    /// The first entry of the file left its owner out, so there is no earlier one to take.
    NoOwner,
    /// A word starting with `$` that is not `$TTL` or `$ORIGIN`.
    UnknownDirective { word: String },
    /// A directive with nothing after it.
    EmptyDirective { word: String },
    /// A directive with more after it than the one value it takes. Ignoring the rest hides a
    /// typing mistake in the line that says what every relative name below it means.
    ExtraAfterDirective { word: String },
    /// A lifetime that is not a number of seconds inside the range a lifetime holds.
    BadTtl { word: String },
    /// No `$TTL` and no lifetime on the record, so nothing says how long it lasts.
    NoTtl,
    /// A class other than IN. This server answers for the internet.
    Class { word: String },
    /// A word where a type belongs that is not a type at all.
    UnknownType { word: String },
    /// A type this build does not hold in a zone.
    TypeNotHeld { rtype: RecordType },
    /// A quoted word where a name, a number or an address belongs. Quoting is for the strings
    /// of a TXT record, and a quoted name hides whether its dots separate labels.
    QuotedWord,
    /// Text that is not a domain name.
    BadName { text: String },
    /// Text that is not an address of the record's own kind.
    BadAddress { word: String },
    /// Text that is not one of the numbers a SOA record carries.
    BadNumber { word: String },
    /// Fewer words than the type needs.
    MissingWords { rtype: RecordType },
    /// More words than the type takes.
    ExtraWords { rtype: RecordType },
    /// A TXT string over 255 bytes, which no record can carry.
    StringTooLong { bytes: usize, limit: usize },
    /// A TXT record with no strings at all.
    NoStrings,
    /// A payload no record can carry, because its length is two bytes on the wire.
    RdataTooLong { bytes: usize, limit: usize },
    /// More records than one zone of this build holds. Refused here, at the line that passes
    /// the limit, so a file of any size cannot grow the records in memory first.
    TooManyRecords { limit: usize },
    /// More words on one line than any record takes, refused as the line is cut into words.
    TooManyWords { limit: usize },
    /// Two words with nothing between them, such as `"left""right"`. An entry separates its
    /// items by a space or a tab (RFC 1035 section 5.1), so this is a missing space.
    JoinedWords,
    /// A backslash before the end of a line. A word does not carry the line end, so escaping it
    /// would let one word run into the next line and leave the line count behind.
    EscapedLineEnd,
    /// An owner name starting with `*`, which RFC 1034 section 4.3.3 gives a meaning this build
    /// does not have. Compiling it as a label named `*` is worse than refusing it: the zone then
    /// answers for the one name nobody asks for, and answers NXDOMAIN for every name the line was
    /// written to cover. Wildcards arrive with the authoritative zones of phase 09. Found by
    /// review.
    WildcardOwner { text: String },
}

impl core::fmt::Display for Problem {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnmatchedParenthesis => write!(out, "a parenthesis has no partner"),
            Self::UnterminatedString => write!(out, "a quoted string does not end on its line"),
            Self::NotText => write!(out, "it holds bytes that are not text"),
            Self::NothingAfterTheOwner => write!(out, "it holds a name and no record"),
            Self::NoOwner => {
                write!(
                    out,
                    "it starts with a space, and no earlier line gives it a name"
                )
            }
            Self::UnknownDirective { word } => {
                write!(out, "{word} is not a directive this build reads")
            }
            Self::EmptyDirective { word } => write!(out, "{word} says nothing"),
            Self::ExtraAfterDirective { word } => {
                write!(out, "{word} takes one value, and this line holds more")
            }
            Self::BadTtl { word } => {
                write!(out, "{word} is not a number of seconds a lifetime holds")
            }
            Self::NoTtl => write!(
                out,
                "it carries no lifetime, and no $TTL line above it gives one"
            ),
            Self::Class { word } => write!(out, "{word} is not the IN class"),
            Self::UnknownType { word } => write!(out, "{word} is not a record type"),
            Self::TypeNotHeld { rtype } => {
                write!(out, "{rtype} is a type this build does not hold in a zone")
            }
            Self::QuotedWord => write!(
                out,
                "a quoted word belongs to a TXT record, not to a name or a number"
            ),
            Self::BadName { text } => write!(out, "{text} is not a domain name"),
            Self::WildcardOwner { text } => write!(
                out,
                "{text} is a wildcard owner, and this build answers for the names it holds \
                 rather than for a pattern. Write the names out"
            ),
            Self::BadAddress { word } => write!(out, "{word} is not an address of that kind"),
            Self::BadNumber { word } => write!(out, "{word} is not a number"),
            Self::MissingWords { rtype } => write!(out, "a {rtype} record needs more words"),
            Self::ExtraWords { rtype } => write!(out, "a {rtype} record takes fewer words"),
            Self::StringTooLong { bytes, limit } => {
                write!(
                    out,
                    "a string of {bytes} bytes passes the {limit} one holds"
                )
            }
            Self::NoStrings => write!(out, "a TXT record carries at least one string"),
            Self::RdataTooLong { bytes, limit } => {
                write!(
                    out,
                    "a record of {bytes} bytes passes the {limit} one holds"
                )
            }
            Self::TooManyRecords { limit } => {
                write!(out, "the file passes the {limit} records one zone holds")
            }
            Self::TooManyWords { limit } => {
                write!(out, "it holds more than the {limit} words any record takes")
            }
            Self::JoinedWords => write!(out, "two words have no space between them"),
            Self::EscapedLineEnd => write!(out, "a backslash escapes the end of the line"),
        }
    }
}

/// One refusal, and the line it happened on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub line: usize,
    pub problem: Problem,
}

impl core::fmt::Display for Refused {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(out, "line {}: {}", self.line, self.problem)
    }
}

/// One word of an entry, with the quoting it arrived under.
///
/// The text keeps its backslashes. What an escape means depends on where the word is used: a
/// name reads them as `dns-proto` does, and a TXT string reads them as bytes. Decoding them
/// here would take that choice away.
#[derive(Debug, Clone)]
struct Word {
    text: String,
    quoted: bool,
}

/// The words of one record, and the line they started on.
#[derive(Debug)]
struct Entry {
    line: usize,
    /// True when the line began with a space or a tab, which means the owner is the one the
    /// entry above it used.
    indented: bool,
    words: Vec<Word>,
}

/// Read a master file into records.
///
/// `apex` is the zone's own name, which is the origin every relative name is read against
/// until a `$ORIGIN` line changes it.
pub fn read(text: &str, apex: &Name<'_>) -> Result<Vec<Record<'static>>, Refused> {
    let mut origin = apex.clone().into_owned();
    let mut every_ttl: Option<Ttl> = None;
    // The last lifetime a record stated for itself, which a record with none inherits when no
    // `$TTL` line gives one (RFC 1035 section 5.1).
    let mut last_ttl: Option<Ttl> = None;
    let mut owner: Option<Name<'static>> = None;
    let mut records = Vec::new();

    let mut cut = Cut::new(text);
    while let Some(entry) = cut.next_entry()? {
        let line = entry.line;
        let refuse = |problem: Problem| Refused { line, problem };
        let Some(first) = entry.words.first() else {
            continue;
        };

        if !entry.indented && first.text.starts_with('$') {
            let Some(value) = entry.words.get(1) else {
                return Err(refuse(Problem::EmptyDirective {
                    word: first.text.clone(),
                }));
            };
            if !DIRECTIVES.contains(&first.text.as_str()) {
                return Err(refuse(Problem::UnknownDirective {
                    word: first.text.clone(),
                }));
            }
            // Both directives take one value. A third word is a mistake, and reading the line
            // and dropping the rest of it hides the mistake. Review found that.
            if entry.words.len() > 2 {
                return Err(refuse(Problem::ExtraAfterDirective {
                    word: first.text.clone(),
                }));
            }
            match first.text.as_str() {
                "$TTL" => every_ttl = Some(ttl_of(value, line)?),
                _ => origin = name_of(value, &origin, line)?,
            }
            continue;
        }

        // The owner, then the lifetime and the class in either order, then the type.
        let mut rest = entry.words.as_slice();
        let at = match entry.indented {
            true => owner.clone().ok_or_else(|| refuse(Problem::NoOwner))?,
            false => {
                let (first, tail) = rest.split_first().ok_or_else(|| refuse(Problem::NoOwner))?;
                rest = tail;
                let named = name_of(first, &origin, line)?;
                // The first label of the name, not the text that wrote it. `\052` is the same
                // label written as an escape, and `@` under `$ORIGIN *.example.` is that name
                // without writing a star at all. Review found all three walking past a text
                // test.
                //
                // The owner alone, because `*` inside the payload of a record is a name like
                // any other: a CNAME target spelled that way names a host, and nothing here
                // promises it exists.
                if named.labels().next() == Some(b"*".as_slice()) {
                    return Err(refuse(Problem::WildcardOwner {
                        text: named.to_string(),
                    }));
                }
                named
            }
        };
        owner = Some(at.clone());

        let mut ttl = None;
        loop {
            let Some(word) = rest.first() else {
                return Err(refuse(Problem::NothingAfterTheOwner));
            };
            if word.quoted {
                break;
            }
            if ttl.is_none() && word.text.bytes().all(|byte| byte.is_ascii_digit()) {
                ttl = Some(ttl_of(word, line)?);
                rest = rest.get(1..).unwrap_or_default();
                continue;
            }
            if is_class(&word.text) {
                if !ACCEPTED_CLASSES
                    .iter()
                    .any(|name| word.text.eq_ignore_ascii_case(name))
                {
                    return Err(refuse(Problem::Class {
                        word: word.text.clone(),
                    }));
                }
                rest = rest.get(1..).unwrap_or_default();
                continue;
            }
            break;
        }
        // The record's own lifetime, then `$TTL`, then the last one a record stated. RFC 1035
        // section 5.1 defines the last of those and RFC 2308 section 4 added `$TTL`, so a file
        // written to either rule reads. Review found the third fallback missing.
        let stated = ttl;
        let ttl = stated
            .or(every_ttl)
            .or(last_ttl)
            .ok_or_else(|| refuse(Problem::NoTtl))?;
        if stated.is_some() {
            last_ttl = stated;
        }

        let (word, rest) = rest
            .split_first()
            .ok_or_else(|| refuse(Problem::NothingAfterTheOwner))?;
        if word.quoted {
            return Err(refuse(Problem::QuotedWord));
        }
        let rtype = RecordType::parse(&word.text).ok_or_else(|| {
            refuse(Problem::UnknownType {
                word: word.text.clone(),
            })
        })?;
        if !HELD.contains(&rtype) {
            return Err(refuse(Problem::TypeNotHeld { rtype }));
        }

        let rdata = rdata_of(rtype, rest, &origin, line)?;
        // The limit stops the reader here, at the line that passes it, rather than after the
        // whole file is records in memory. A file of any size then costs the text and one
        // entry, which is what review asked for.
        if records.len() >= crate::MAX_RECORDS {
            return Err(refuse(Problem::TooManyRecords {
                limit: crate::MAX_RECORDS,
            }));
        }
        records.push(Record::new(at, Class::IN, ttl, rdata));
    }

    Ok(records)
}

/// True for a word that names a class, which is what tells a class from a type.
///
/// `CLASS1` is the numbered form (RFC 3597 section 5). Every class word is refused except IN,
/// so this decides where the refusal comes from rather than what the class is.
fn is_class(text: &str) -> bool {
    const NAMED: [&str; 6] = ["IN", "CH", "CS", "HS", "NONE", "ANY"];
    if NAMED.iter().any(|name| text.eq_ignore_ascii_case(name)) {
        return true;
    }
    match text.split_at_checked(5) {
        Some((head, digits)) => {
            head.eq_ignore_ascii_case("CLASS")
                && !digits.is_empty()
                && digits.bytes().all(|byte| byte.is_ascii_digit())
        }
        None => false,
    }
}

/// The payload of one record, from the words after its type.
fn rdata_of(
    rtype: RecordType,
    words: &[Word],
    origin: &Name<'static>,
    line: usize,
) -> Result<RData<'static>, Refused> {
    let refuse = |problem: Problem| Refused { line, problem };
    let one = |wanted: usize| -> Result<(), Refused> {
        match words.len() {
            len if len < wanted => Err(refuse(Problem::MissingWords { rtype })),
            len if len > wanted => Err(refuse(Problem::ExtraWords { rtype })),
            _ => Ok(()),
        }
    };
    let word = |at: usize| -> Result<&Word, Refused> {
        words
            .get(at)
            .ok_or_else(|| refuse(Problem::MissingWords { rtype }))
    };

    match rtype {
        RecordType::A => {
            one(1)?;
            let word = word(0)?;
            let address: Ipv4Addr = plain(word, line)?.parse().map_err(|_| {
                refuse(Problem::BadAddress {
                    word: word.text.clone(),
                })
            })?;
            Ok(RData::A(address))
        }
        RecordType::AAAA => {
            one(1)?;
            let word = word(0)?;
            let address: Ipv6Addr = plain(word, line)?.parse().map_err(|_| {
                refuse(Problem::BadAddress {
                    word: word.text.clone(),
                })
            })?;
            Ok(RData::Aaaa(address))
        }
        RecordType::NS => {
            one(1)?;
            Ok(RData::Ns(name_of(word(0)?, origin, line)?))
        }
        RecordType::CNAME => {
            one(1)?;
            Ok(RData::Cname(name_of(word(0)?, origin, line)?))
        }
        RecordType::PTR => {
            one(1)?;
            Ok(RData::Ptr(name_of(word(0)?, origin, line)?))
        }
        RecordType::SOA => {
            one(7)?;
            Ok(RData::Soa(Soa {
                mname: name_of(word(0)?, origin, line)?,
                rname: name_of(word(1)?, origin, line)?,
                serial: number_of(word(2)?, line)?,
                refresh: number_of(word(3)?, line)?,
                retry: number_of(word(4)?, line)?,
                expire: number_of(word(5)?, line)?,
                minimum: number_of(word(6)?, line)?,
            }))
        }
        RecordType::TXT => {
            if words.is_empty() {
                return Err(refuse(Problem::NoStrings));
            }
            let mut bytes = Vec::new();
            for word in words {
                let string = string_of(word, line)?;
                // The length prefix is what makes it a character string, and the check above
                // is what keeps the prefix in one byte.
                bytes.push(u8::try_from(string.len()).map_err(|_| {
                    refuse(Problem::StringTooLong {
                        bytes: string.len(),
                        limit: MAX_STRING,
                    })
                })?);
                bytes.extend_from_slice(&string);
                // Checked inside the loop, so a line with thousands of strings on it stops at
                // the limit rather than building the whole payload first.
                if bytes.len() > MAX_RDATA {
                    return Err(refuse(Problem::RdataTooLong {
                        bytes: bytes.len(),
                        limit: MAX_RDATA,
                    }));
                }
            }
            let txt = TxtData::new(&bytes).ok_or_else(|| refuse(Problem::NoStrings))?;
            Ok(RData::Txt(txt.into_owned()))
        }
        // `read` checks the type against what this build holds before it gets here, so this
        // arm is the compiler's, not an operator's.
        other => Err(refuse(Problem::TypeNotHeld { rtype: other })),
    }
}

/// The text of a word that must not be quoted.
fn plain(word: &Word, line: usize) -> Result<&str, Refused> {
    match word.quoted {
        true => Err(Refused {
            line,
            problem: Problem::QuotedWord,
        }),
        false => Ok(&word.text),
    }
}

/// One lifetime, in seconds.
fn ttl_of(word: &Word, line: usize) -> Result<Ttl, Refused> {
    let bad = || Refused {
        line,
        problem: Problem::BadTtl {
            word: word.text.clone(),
        },
    };
    plain(word, line)?
        .parse::<u32>()
        .ok()
        .and_then(Ttl::new)
        .ok_or_else(bad)
}

/// One of the numbers a SOA record carries.
fn number_of(word: &Word, line: usize) -> Result<u32, Refused> {
    plain(word, line)?.parse::<u32>().map_err(|_| Refused {
        line,
        problem: Problem::BadNumber {
            word: word.text.clone(),
        },
    })
}

/// One name, absolute already or made absolute with the origin.
fn name_of(word: &Word, origin: &Name<'static>, line: usize) -> Result<Name<'static>, Refused> {
    let text = plain(word, line)?;
    let bad = || Refused {
        line,
        problem: Problem::BadName {
            text: String::from(text),
        },
    };

    if text == "@" {
        return Ok(origin.clone());
    }
    if absolute(text) {
        return Name::from_text(text).ok_or_else(bad);
    }
    // A relative name is the text, then the origin. The origin's own text ends in the root
    // dot, so the root origin is the one case that needs no separator.
    let joined = match origin.is_root() {
        true => format!("{text}."),
        false => format!("{text}.{origin}"),
    };
    Name::from_text(&joined).ok_or_else(bad)
}

/// True for text that already ends at the root.
///
/// An odd run of backslashes in front of the last dot escapes it, so `a\.` is one label and
/// `a\\.` is a label and the root.
fn absolute(text: &str) -> bool {
    let Some(head) = text.strip_suffix('.') else {
        return false;
    };
    let slashes = head.len() - head.trim_end_matches('\\').len();
    slashes % 2 == 0
}

/// One character string of a TXT record, with its escapes read as bytes.
///
/// The escapes are the ones `Name::from_text` reads, for the same reason: this is the other
/// half of RFC 1035 section 5.1. They are decoded here rather than while the words are cut
/// out, because a name needs them left alone.
fn string_of(word: &Word, line: usize) -> Result<Vec<u8>, Refused> {
    let bad = || Refused {
        line,
        problem: Problem::BadName {
            text: word.text.clone(),
        },
    };
    let raw = word.text.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0;
    while pos < raw.len() {
        let byte = *raw.get(pos).ok_or_else(bad)?;
        if byte != b'\\' {
            out.push(byte);
            pos += 1;
            continue;
        }
        let next = *raw.get(pos + 1).ok_or_else(bad)?;
        if !next.is_ascii_digit() {
            out.push(next);
            pos += 2;
            continue;
        }
        let digits = raw.get(pos + 1..pos + 4).ok_or_else(bad)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return Err(bad());
        }
        let value = digits
            .iter()
            .fold(0u16, |sum, digit| sum * 10 + u16::from(digit - b'0'));
        out.push(u8::try_from(value).map_err(|_| bad())?);
        pos += 4;
    }

    if out.len() > MAX_STRING {
        return Err(Refused {
            line,
            problem: Problem::StringTooLong {
                bytes: out.len(),
                limit: MAX_STRING,
            },
        });
    }
    Ok(out)
}

/// Cuts the text into entries: the words of one record, and where it started.
///
/// A comment runs to the end of its line. Parentheses join lines into one entry, and a quoted
/// string holds spaces, semicolons and parentheses without any of them meaning what they
/// usually mean.
///
/// One entry at a time rather than all of them, so the text and one entry are all the reader
/// holds. A file of a million lines cost a vector of a million entries before that, and the
/// record limit came too late to stop it (review found it).
struct Cut<'a> {
    raw: &'a [u8],
    pos: usize,
    /// How many `(` are still waiting for their `)`. Above zero, a newline continues the entry.
    open: usize,
    line: usize,
    /// The entry being built, handed over the moment its line ends.
    current: Option<Entry>,
    indented: bool,
}

impl<'a> Cut<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            raw: text.as_bytes(),
            pos: 0,
            open: 0,
            line: 1,
            current: None,
            indented: false,
        }
    }

    /// The next entry, or `None` at the end of the text.
    fn next_entry(&mut self) -> Result<Option<Entry>, Refused> {
        while self.pos < self.raw.len() {
            let byte = *self.raw.get(self.pos).unwrap_or(&b'\n');
            match byte {
                b'\n' => {
                    self.pos += 1;
                    self.line += 1;
                    if self.open == 0 {
                        self.indented = false;
                        if let Some(entry) = self.current.take() {
                            return Ok(Some(entry));
                        }
                    }
                }
                b' ' | b'\t' | b'\r' => {
                    self.pos += 1;
                    if self.current.is_none() {
                        self.indented = true;
                    }
                }
                b';' => {
                    while self.pos < self.raw.len() && self.raw.get(self.pos) != Some(&b'\n') {
                        self.pos += 1;
                    }
                }
                b'(' => {
                    self.open += 1;
                    self.pos += 1;
                }
                b')' => {
                    self.open = self.open.checked_sub(1).ok_or(Refused {
                        line: self.line,
                        problem: Problem::UnmatchedParenthesis,
                    })?;
                    self.pos += 1;
                }
                b'"' => {
                    let (bytes, next) = quoted(self.raw, self.pos, self.line)?;
                    push_word(&mut self.current, self.line, self.indented, bytes, true)?;
                    self.pos = next;
                    separated(self.raw, self.pos, self.line)?;
                }
                _ => {
                    let (bytes, next) = bare(self.raw, self.pos, self.line)?;
                    push_word(&mut self.current, self.line, self.indented, bytes, false)?;
                    self.pos = next;
                    separated(self.raw, self.pos, self.line)?;
                }
            }
        }

        if self.open > 0 {
            return Err(Refused {
                line: self.line,
                problem: Problem::UnmatchedParenthesis,
            });
        }
        Ok(self.current.take())
    }
}

/// Add one word to the entry being built, starting the entry where there is none.
fn push_word(
    current: &mut Option<Entry>,
    line: usize,
    indented: bool,
    bytes: Vec<u8>,
    quoted: bool,
) -> Result<(), Refused> {
    let text = String::from_utf8(bytes).map_err(|_| Refused {
        line,
        problem: Problem::NotText,
    })?;
    let entry = current.get_or_insert_with(|| Entry {
        line,
        indented,
        words: Vec::new(),
    });
    if entry.words.len() >= MAX_WORDS {
        return Err(Refused {
            line,
            problem: Problem::TooManyWords { limit: MAX_WORDS },
        });
    }
    entry.words.push(Word { text, quoted });
    Ok(())
}

/// Refuse a word that starts where the one before it ended.
///
/// An entry separates its items by a space or a tab (RFC 1035 section 5.1). Reading `"left""right"`
/// as two strings accepts a line that is missing a space, and review found the reader doing it.
fn separated(raw: &[u8], pos: usize, line: usize) -> Result<(), Refused> {
    match raw.get(pos) {
        None | Some(b' ' | b'\t' | b'\r' | b'\n' | b';' | b'(' | b')') => Ok(()),
        Some(_) => Err(Refused {
            line,
            problem: Problem::JoinedWords,
        }),
    }
}

/// One unquoted word, with its escapes left as they are written.
fn bare(raw: &[u8], mut pos: usize, line: usize) -> Result<(Vec<u8>, usize), Refused> {
    let mut out = Vec::new();
    while let Some(&byte) = raw.get(pos) {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'(' | b')' | b'"' => break,
            b'\\' => {
                pos += 1;
                let Some(&escaped) = raw.get(pos) else { break };
                // A word does not carry the line end, escaped or not. Review found this arm
                // taking the next byte whatever it was, the same as the quoted arm did, so an
                // unquoted word ran into the next line and the line count stayed behind.
                if escaped == b'\n' {
                    return Err(Refused {
                        line,
                        problem: Problem::EscapedLineEnd,
                    });
                }
                out.push(b'\\');
                out.push(escaped);
                pos += 1;
            }
            plain => {
                out.push(plain);
                pos += 1;
            }
        }
    }
    Ok((out, pos))
}

/// One quoted word, without its quotes and with its escapes left as they are written.
fn quoted(raw: &[u8], mut pos: usize, line: usize) -> Result<(Vec<u8>, usize), Refused> {
    let unterminated = || Refused {
        line,
        problem: Problem::UnterminatedString,
    };
    // Step over the opening quote.
    pos += 1;
    let mut out = Vec::new();
    loop {
        let byte = *raw.get(pos).ok_or_else(unterminated)?;
        match byte {
            b'"' => return Ok((out, pos + 1)),
            // A string that runs to the end of its line is a missing quote rather than a
            // string that spans lines. Reading it as the second turns one typing mistake into
            // a file that means something else.
            b'\n' => return Err(unterminated()),
            b'\\' => {
                pos += 1;
                let escaped = *raw.get(pos).ok_or_else(unterminated)?;
                // An escape does not carry the line end either. Review found this arm taking the
                // next byte whatever it was, so a backslash before the line end stored the line
                // end and walked into the next line, which the arm above refuses.
                if escaped == b'\n' {
                    return Err(Refused {
                        line,
                        problem: Problem::EscapedLineEnd,
                    });
                }
                out.push(b'\\');
                out.push(escaped);
                pos += 1;
            }
            plain => {
                out.push(plain);
                pos += 1;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap_or_else(|| panic!("a name this test wrote: {text}"))
    }

    fn records(text: &str) -> Result<Vec<Record<'static>>, Refused> {
        read(text, &name("home.arpa"))
    }

    /// The one record of a file, so a test says what it reads and nothing else.
    fn one(text: &str) -> Record<'static> {
        let read = records(&format!("$TTL 300\n{text}\n")).unwrap_or_else(|refused| {
            panic!("{refused}");
        });
        assert_eq!(read.len(), 1, "one record: {read:?}");
        read.into_iter().next().expect("the one record")
    }

    fn refusal(text: &str) -> Refused {
        records(&format!("$TTL 300\n{text}\n")).expect_err("a refusal")
    }

    #[test]
    fn reads_every_type_this_build_holds() {
        assert_eq!(
            one("nas IN A 192.168.1.10").rdata,
            RData::A("192.168.1.10".parse().unwrap())
        );
        assert_eq!(
            one("nas IN AAAA 2001:db8::10").rdata,
            RData::Aaaa("2001:db8::10".parse().unwrap())
        );
        assert_eq!(
            one("files IN CNAME nas").rdata,
            RData::Cname(name("nas.home.arpa"))
        );
        assert_eq!(one("@ IN NS ns").rdata, RData::Ns(name("ns.home.arpa")));
        assert_eq!(
            one("10 IN PTR nas").rdata,
            RData::Ptr(name("nas.home.arpa"))
        );
        let RData::Soa(soa) = one("@ IN SOA ns admin ( 7 3600 600 604800 300 )").rdata else {
            panic!("a SOA record");
        };
        assert_eq!(soa.mname, name("ns.home.arpa"));
        assert_eq!(soa.serial, 7);
        assert_eq!(soa.minimum, 300);
    }

    #[test]
    fn a_relative_name_and_an_absolute_name_mean_one_record() {
        let relative = one("nas IN A 192.168.1.10");
        let absolute = one("nas.home.arpa. IN A 192.168.1.10");
        assert_eq!(relative.name, absolute.name);
        assert_eq!(relative.name.to_string(), "nas.home.arpa.");
    }

    #[test]
    fn the_at_sign_is_the_origin() {
        assert_eq!(one("@ IN A 192.168.1.2").name, name("home.arpa"));
    }

    #[test]
    fn an_origin_line_changes_what_a_relative_name_means() {
        let read = records("$TTL 300\n$ORIGIN iot\nlight IN A 192.168.1.30\n").unwrap();
        assert_eq!(read[0].name, name("light.iot.home.arpa"));

        // And an absolute origin replaces it rather than joining it.
        let read = records("$TTL 300\n$ORIGIN example.com.\nwww IN A 192.0.2.1\n").unwrap();
        assert_eq!(read[0].name, name("www.example.com"));
    }

    #[test]
    fn a_line_that_starts_with_a_space_takes_the_owner_above_it() {
        let read = records("$TTL 300\nnas IN A 192.168.1.10\n\tIN AAAA 2001:db8::10\n").unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!(read[1].name, name("nas.home.arpa"));
    }

    #[test]
    fn an_indented_first_record_has_no_owner_to_take() {
        let refused = records("$TTL 300\n\tIN A 192.168.1.10\n").expect_err("no owner anywhere");
        assert_eq!(refused.problem, Problem::NoOwner);
        assert_eq!(refused.line, 2);
    }

    #[test]
    fn the_lifetime_comes_from_the_record_then_from_the_file() {
        assert_eq!(one("nas IN A 192.168.1.10").ttl.seconds(), 300, "from $TTL");
        assert_eq!(
            one("nas 60 IN A 192.168.1.10").ttl.seconds(),
            60,
            "the record's own"
        );
        assert_eq!(
            one("nas IN 60 A 192.168.1.10").ttl.seconds(),
            60,
            "either order"
        );

        let refused = records("nas IN A 192.168.1.10\n").expect_err("nothing gives a lifetime");
        assert_eq!(refused.problem, Problem::NoTtl);
    }

    /// RFC 1035 section 5.1: a record with no lifetime of its own takes the last one a record
    /// stated. A file written before `$TTL` existed uses that rule, and review found it
    /// refused.
    #[test]
    fn a_record_with_no_lifetime_takes_the_last_one_stated() {
        let read = records(
            "@ 300 IN SOA ns admin ( 1 3600 600 604800 300 )\n   IN NS ns\nnas 60 IN A 192.168.1.10\nprinter IN A 192.168.1.11\n",
        )
        .unwrap_or_else(|refused| panic!("{refused}"));
        let seconds: Vec<u32> = read.iter().map(|record| record.ttl.seconds()).collect();
        assert_eq!(seconds, vec![300, 300, 60, 60]);

        // `$TTL` still wins over the last one stated, which is the rule RFC 2308 section 4
        // added and what every file written this century means.
        let read = records("nas 60 IN A 192.168.1.10\n$TTL 300\nprinter IN A 192.168.1.11\n")
            .unwrap_or_else(|refused| panic!("{refused}"));
        assert_eq!(read.last().expect("the second record").ttl.seconds(), 300);
    }

    #[test]
    fn a_class_other_than_in_is_refused() {
        assert!(matches!(
            refusal("nas CH A 192.168.1.10").problem,
            Problem::Class { .. }
        ));
        assert!(matches!(
            refusal("nas CLASS3 A 192.168.1.10").problem,
            Problem::Class { .. }
        ));
        assert_eq!(one("nas IN A 192.168.1.10").class, Class::IN);
        assert_eq!(
            one("nas A 192.168.1.10").class,
            Class::IN,
            "the class can be left out"
        );
        // `CLASS1` is IN written the numbered way (RFC 3597 section 5), so it is the same class.
        // Review found it refused along with the classes this server does not answer for.
        assert_eq!(
            one("nas CLASS1 A 192.168.1.10").class,
            Class::IN,
            "the numbered spelling of IN"
        );
        // Every other class word is read without case, so this one is too. Review asked for the
        // test, because the accepted list is matched without case and nothing exercised it.
        assert_eq!(
            one("nas class1 A 192.168.1.10").class,
            Class::IN,
            "the numbered spelling in lower case"
        );
    }

    #[test]
    fn a_comment_and_a_blank_line_hold_no_record() {
        let read = records("$TTL 300\n; a comment\n\n   \nnas IN A 192.168.1.10 ; and one here\n")
            .unwrap();
        assert_eq!(read.len(), 1);
    }

    #[test]
    fn parentheses_join_lines_into_one_record() {
        let read = records(
            "$TTL 300\n@ IN SOA ns admin (\n 1 ; the serial\n 3600\n 600\n 604800\n 300 )\n",
        )
        .unwrap();
        assert_eq!(read.len(), 1);
        let RData::Soa(soa) = &read[0].rdata else {
            panic!("a SOA record");
        };
        assert_eq!(soa.expire, 604_800);
    }

    #[test]
    fn a_parenthesis_without_a_partner_is_refused() {
        assert_eq!(
            records("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300\n")
                .expect_err("no closing parenthesis")
                .problem,
            Problem::UnmatchedParenthesis
        );
        assert_eq!(
            refusal("@ IN SOA ns admin ) 1 3600 600 604800 300").problem,
            Problem::UnmatchedParenthesis
        );
    }

    #[test]
    fn a_txt_record_holds_its_strings() {
        let RData::Txt(txt) = one("note IN TXT \"hello world\"").rdata else {
            panic!("a TXT record");
        };
        assert_eq!(txt.strings().collect::<Vec<_>>(), vec![b"hello world"]);

        let RData::Txt(txt) = one("note IN TXT \"one\" \"two\"").rdata else {
            panic!("two strings");
        };
        assert_eq!(
            txt.strings().collect::<Vec<_>>(),
            vec![b"one".as_slice(), b"two".as_slice()]
        );

        let RData::Txt(txt) = one("note IN TXT bare").rdata else {
            panic!("an unquoted string is one string");
        };
        assert_eq!(txt.strings().collect::<Vec<_>>(), vec![b"bare"]);
    }

    #[test]
    fn a_quoted_string_holds_what_would_otherwise_end_it() {
        let RData::Txt(txt) = one("note IN TXT \"a ; b ( c \\\" d\"").rdata else {
            panic!("a TXT record");
        };
        assert_eq!(
            txt.strings().collect::<Vec<_>>(),
            vec![b"a ; b ( c \" d".as_slice()],
            "a semicolon, a parenthesis and an escaped quote are all content"
        );
    }

    #[test]
    fn a_string_over_255_bytes_is_refused() {
        let long = "a".repeat(MAX_STRING + 1);
        assert!(matches!(
            refusal(&format!("note IN TXT \"{long}\"")).problem,
            Problem::StringTooLong { .. }
        ));
        let edge = "a".repeat(MAX_STRING);
        one(&format!("note IN TXT \"{edge}\""));
    }

    #[test]
    fn a_string_that_does_not_end_on_its_line_is_refused() {
        assert_eq!(
            refusal("note IN TXT \"open").problem,
            Problem::UnterminatedString
        );
        assert_eq!(
            records("$TTL 300\nnote IN TXT \"open\nnas IN A 192.168.1.10\n")
                .expect_err("the quote never closes")
                .problem,
            Problem::UnterminatedString
        );
    }

    #[test]
    fn an_unknown_type_is_refused_and_names_the_word_and_the_line() {
        let refused = refusal("nas IN WIDGET 1");
        assert_eq!(
            refused.problem,
            Problem::UnknownType {
                word: String::from("WIDGET")
            }
        );
        assert_eq!(refused.line, 2);
        assert!(refused.to_string().contains("line 2"), "{refused}");
        assert!(refused.to_string().contains("WIDGET"), "{refused}");
    }

    #[test]
    fn a_type_this_build_does_not_hold_is_refused_by_name() {
        for (text, rtype) in [
            ("nas IN MX 10 mail", RecordType::MX),
            ("nas IN SRV 0 0 443 nas", RecordType::SRV),
            ("nas IN TYPE9999 1", RecordType::new(9999)),
        ] {
            assert_eq!(
                refusal(text).problem,
                Problem::TypeNotHeld { rtype },
                "{text}"
            );
        }
    }

    #[test]
    fn a_type_reads_in_any_case() {
        assert_eq!(
            one("nas in aaaa 2001:db8::10").rdata,
            RData::Aaaa("2001:db8::10".parse().unwrap())
        );
    }

    #[test]
    fn the_wrong_number_of_words_is_refused() {
        assert_eq!(
            refusal("nas IN A 192.168.1.10 192.168.1.11").problem,
            Problem::ExtraWords {
                rtype: RecordType::A
            }
        );
        assert_eq!(
            refusal("nas IN A").problem,
            Problem::MissingWords {
                rtype: RecordType::A
            }
        );
        assert_eq!(
            refusal("@ IN SOA ns admin 1 3600 600").problem,
            Problem::MissingWords {
                rtype: RecordType::SOA
            }
        );
        assert_eq!(refusal("nas").problem, Problem::NothingAfterTheOwner);
    }

    #[test]
    fn an_address_of_the_wrong_kind_is_refused() {
        assert!(matches!(
            refusal("nas IN A 2001:db8::10").problem,
            Problem::BadAddress { .. }
        ));
        assert!(matches!(
            refusal("nas IN AAAA 192.168.1.10").problem,
            Problem::BadAddress { .. }
        ));
    }

    #[test]
    fn a_number_that_is_not_a_number_is_refused() {
        assert!(matches!(
            refusal("@ IN SOA ns admin ( 1h 3600 600 604800 300 )").problem,
            Problem::BadNumber { .. }
        ));
    }

    #[test]
    fn a_lifetime_outside_the_range_is_refused() {
        assert!(matches!(
            records("$TTL 4294967295\nnas IN A 192.168.1.10\n")
                .expect_err("over the 31 bits a lifetime holds")
                .problem,
            Problem::BadTtl { .. }
        ));
    }

    #[test]
    fn a_directive_this_build_does_not_read_is_refused() {
        assert!(matches!(
            records("$INCLUDE other.zone\n")
                .expect_err("no includes here")
                .problem,
            Problem::UnknownDirective { .. }
        ));
        assert!(matches!(
            records("$TTL\n").expect_err("nothing after it").problem,
            Problem::EmptyDirective { .. }
        ));
    }

    #[test]
    fn a_word_after_what_a_directive_takes_is_refused() {
        // Reading the value and dropping the rest of the line hides a mistake in the file.
        // Review found both directives doing that.
        assert!(matches!(
            records("$ORIGIN iot.home.arpa. garbage\n")
                .expect_err("one value, not two")
                .problem,
            Problem::ExtraAfterDirective { .. }
        ));
        assert!(matches!(
            records("$TTL 300 600\n")
                .expect_err("one value, not two")
                .problem,
            Problem::ExtraAfterDirective { .. }
        ));
    }

    #[test]
    fn a_txt_record_over_the_rdata_limit_is_refused() {
        // RDLENGTH is 16 bits, so a record over 65,535 bytes cannot go on the wire. The reader
        // refuses it while it reads the strings, rather than holding the whole thing first.
        let string = format!("\"{}\"", "a".repeat(MAX_STRING));
        let strings = vec![string; 300].join(" ");
        let refused = refusal(&format!("note IN TXT {strings}"));
        assert!(
            matches!(
                refused.problem,
                Problem::RdataTooLong {
                    limit: MAX_RDATA,
                    ..
                }
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_line_of_more_words_than_any_record_takes_is_refused() {
        // Review found every word of a line held before the record was read, so a line of two
        // million words allocated all of them first. The bound is on the words, not the record.
        let words = vec!["x"; MAX_WORDS + 2].join(" ");
        let refused = refusal(&format!("host IN A 192.168.1.10 {words}"));
        assert_eq!(refused.problem, Problem::TooManyWords { limit: MAX_WORDS });
    }

    #[test]
    fn two_words_with_no_space_between_them_are_refused() {
        // Reading them as two words accepts a line that is missing a space, and a TXT record
        // whose strings run together means something else than the line says. Review found it.
        assert_eq!(
            refusal("note IN TXT \"left\"\"right\"").problem,
            Problem::JoinedWords
        );
        assert_eq!(
            refusal("note IN TXT left\"right\"").problem,
            Problem::JoinedWords
        );

        // A parenthesis and a comment are not words, so they still need no space.
        one("note IN TXT \"left\" \"right\"");
        one("host IN A 192.168.1.10;the one host");
        assert_eq!(
            records("$TTL 300\n@ IN SOA ns admin (1 3600 600 604800 300)\n")
                .expect("a soa with no space inside its parentheses")
                .len(),
            1
        );
    }

    #[test]
    fn a_word_does_not_carry_the_line_end_after_an_escape() {
        // Review found both escape arms taking the next byte whatever it was, so a backslash
        // before the line end stored the line end and read on into the next line. The word then
        // held a byte no name holds, and every later refusal named a line above the true one.
        assert_eq!(
            records("$TTL 300\nnote IN TXT \"first\\\nsecond\"\n")
                .expect_err("a quoted string that runs past its line")
                .problem,
            Problem::EscapedLineEnd
        );
        assert_eq!(
            records("$TTL 300\nnote IN TXT first\\\nsecond\n")
                .expect_err("an unquoted word that runs past its line")
                .problem,
            Problem::EscapedLineEnd
        );

        // An escape of anything else still reads, including an escaped backslash at the end.
        assert_eq!(
            records("$TTL 300\nnote IN TXT one\\.two\n")
                .expect("an escaped dot inside a word")
                .len(),
            1
        );
    }

    #[test]
    fn a_quoted_name_is_refused() {
        assert_eq!(refusal("nas IN CNAME \"nas\"").problem, Problem::QuotedWord);
        assert_eq!(
            refusal("\"nas\" IN A 192.168.1.10").problem,
            Problem::QuotedWord
        );
    }

    #[test]
    fn a_name_with_an_escaped_dot_is_one_label() {
        let record = one("odd\\.name IN A 192.168.1.10");
        assert_eq!(record.name.label_count(), 3, "the escaped dot is content");
        assert_eq!(record.name.to_string(), "odd\\.name.home.arpa.");
    }

    #[test]
    fn a_name_that_is_not_a_name_is_refused() {
        assert!(matches!(
            refusal("nas.. IN A 192.168.1.10").problem,
            Problem::BadName { .. }
        ));
    }

    /// A wildcard owner is refused rather than compiled into a label named `*`.
    ///
    /// RFC 1034 section 4.3.3 gives it a meaning this build does not have, so the line used to
    /// answer for the one name nobody asks for and NXDOMAIN for every name it was written to
    /// cover. Phase 09 is where the meaning arrives. Found by review.
    #[test]
    fn a_wildcard_owner_is_refused() {
        for text in [
            "*.home.arpa. IN A 192.168.1.10",
            "* IN A 192.168.1.10",
            // The same label written as an escape, which a text test walks past. The escape is
            // decimal (RFC 1035 section 5.1), so the star is `\042` rather than the `\052` of
            // its octal value. Review named the octal one, and the octal one is the digit 4.
            "\\042 IN A 192.168.1.10",
            "\\042.sub IN A 192.168.1.10",
        ] {
            assert!(
                matches!(refusal(text).problem, Problem::WildcardOwner { .. }),
                "{text} compiled into a name"
            );
        }

        // And the star arriving through the origin rather than through the owner.
        assert!(matches!(
            records("$TTL 300\n$ORIGIN *.example.\n@ IN A 192.168.1.10\n")
                .expect_err("the origin made a wildcard owner")
                .problem,
            Problem::WildcardOwner { .. }
        ));

        // Inside a payload it is a name like any other, and nothing here promises it exists.
        let record = one("alias IN CNAME *.example.");
        assert_eq!(record.name.to_string(), "alias.home.arpa.");
        let dns_proto::RData::Cname(target) = &record.rdata else {
            panic!("a CNAME record");
        };
        assert_eq!(target.to_string(), "*.example.", "the target lost its star");
    }

    #[test]
    fn never_panics_on_arbitrary_text() {
        // The shapes a fuzz target reaches quickly, kept here so a change to the reader runs
        // them without a nightly toolchain.
        for text in [
            "",
            "\n",
            "(",
            ")",
            "\"",
            "\\",
            "$",
            "$TTL",
            "$ORIGIN",
            ";",
            "@",
            "@ IN",
            "@ IN SOA",
            "\t",
            "a\0b IN A 1.2.3.4",
            "nas IN A (((",
            "nas IN TXT \"\\",
            "\u{1F600} IN A 1.2.3.4",
            "$TTL 1\n@ IN SOA . . 0 0 0 0 0\n",
            "$ORIGIN .\nnas IN A 1.2.3.4\n",
        ] {
            let _ = records(text);
        }
    }

    /// The heading the type table sits under. The scan reads that table and no other.
    const TYPES: &str = "## The types you can write";

    /// The count words, by how many. The page opens its types section with one of them.
    const COUNTS: [&str; 11] = [
        "None", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten",
    ];

    /// The manual page names every type this reader holds, in its table and in its sentence.
    ///
    /// Three ways the page goes wrong, and one assertion each. A type missing from the table. A
    /// row for a type this build refuses, which sends somebody to write one. A sentence that
    /// disagrees with the table it introduces, count included.
    ///
    /// The rows come from the one table of the types section rather than from a search of the
    /// page, so another table cannot add a type or hide one.
    #[test]
    fn the_manual_names_every_type() {
        let page = crate::manual::section(TYPES);

        let mut rows = Vec::new();
        for line in page
            .lines()
            .skip_while(|line| !line.starts_with("| ---"))
            .skip(1)
            .take_while(|line| line.starts_with('|'))
        {
            let cell = line.split('|').nth(1).unwrap_or_default().trim();
            let rtype = RecordType::parse(cell).unwrap_or_else(|| {
                panic!("the type table of manual/zones.md has a row for {cell}")
            });
            rows.push(rtype);
        }
        assert!(
            !rows.is_empty(),
            "the types section of manual/zones.md has no table"
        );
        assert_eq!(rows, HELD, "the type table of manual/zones.md");

        // The sentence the table sits under, count and names. `Six: SOA, ... TXT` passed while
        // the count was thrown away, which review found.
        let sentence = page
            .lines()
            .find(|line| line.contains(": "))
            .expect("the types section opens with a sentence naming them");
        let (count, names) = sentence
            .trim_end_matches('.')
            .split_once(": ")
            .expect("a count, then the names");
        let named: Vec<&str> = names
            .split(',')
            .flat_map(|part| part.split(" and "))
            .map(str::trim)
            .collect();
        let want: Vec<String> = HELD.iter().map(RecordType::to_string).collect();
        assert_eq!(named, want, "the sentence above the type table");
        assert_eq!(
            count,
            COUNTS
                .get(HELD.len())
                .copied()
                .unwrap_or("a count this test cannot spell"),
            "the count the sentence opens with"
        );
    }

    /// The manual page names both directives, and nothing this reader refuses.
    ///
    /// Read from the code spans of the prose, because an example carries a directive as well.
    #[test]
    fn the_manual_names_every_directive() {
        let prose = crate::manual::prose();
        let mut said: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        // The scan below is a parity count of one character, which two of them in a row break. A
        // double-backtick span would then hide a directive from this test, so refuse one instead
        // of reading it wrong. The page has no need of one.
        assert!(
            !prose.contains("``"),
            "manual/zones.md holds a double-backtick span, which this test cannot read"
        );
        // A backslash in front of one hides it from the parity count the same way.
        assert!(
            !prose.contains("\\`"),
            "manual/zones.md escapes a backtick, which this test cannot read"
        );
        // Every span this counts is between two of them, so an odd number means the parity below
        // reads prose as code from that point on.
        assert!(
            prose.matches('`').count().is_multiple_of(2),
            "manual/zones.md leaves a code span open"
        );
        for (index, span) in prose.split('`').enumerate() {
            if index % 2 == 0 {
                continue; // Outside a code span.
            }
            match span.split_whitespace().next() {
                Some(word) if word.starts_with('$') => said.insert(word),
                _ => continue,
            };
        }
        let want: std::collections::BTreeSet<&str> = DIRECTIVES.iter().copied().collect();
        assert_eq!(said, want, "the directives of manual/zones.md");

        // And the count the page states beside them, which a third directive leaves stale.
        let count = COUNTS
            .get(DIRECTIVES.len())
            .copied()
            .expect("a count this test can spell")
            .to_lowercase();
        let said = format!("{count} directives this build reads");
        assert!(
            crate::manual::flowed().contains(&said),
            "manual/zones.md does not say {said:?}"
        );
    }

    /// The manual page names every class word a record line can carry, and no other.
    ///
    /// Read from the class sentence rather than from the whole page, because `IN` is in an example
    /// on nearly every line. Review found this list unheld.
    #[test]
    fn the_manual_names_every_class() {
        let sentence = crate::manual::flowed()
            .split(". ")
            .find(|part| part.starts_with("The class is"))
            .map(str::to_string)
            .expect("manual/zones.md has a sentence starting `The class is`");
        let mut said: Vec<&str> = Vec::new();
        for (index, span) in sentence.split('`').enumerate() {
            if index % 2 == 1 {
                said.push(span);
            }
        }
        assert_eq!(
            said,
            ACCEPTED_CLASSES.to_vec(),
            "the class words of manual/zones.md"
        );
    }

    /// The manual page names the two lengths one record answers to.
    ///
    /// Each phrase carries its subject, so the two numbers cannot swap places and still pass.
    #[test]
    fn the_manual_names_every_length() {
        let page = crate::manual::flowed();
        for text in [
            format!(
                "TXT string holds {} bytes at most",
                crate::manual::number(MAX_STRING)
            ),
            format!(
                "record's data holds {} bytes",
                crate::manual::number(MAX_RDATA)
            ),
        ] {
            assert!(
                page.contains(&text),
                "manual/zones.md does not say {text:?}"
            );
        }
    }

    /// Each record of a type this build holds, written as text by `dns-proto`, reads back as the
    /// same record. The two halves of RFC 1035 section 5.1 then hold each other to one form. The
    /// names carry each byte a master file reads as something else, and every type in `HELD` has
    /// a case, so a type added there without one fails here.
    #[test]
    fn a_written_record_reads_back_as_the_same_record() {
        let name = |text: &str| Name::from_text(text).unwrap();
        let odd = name(r#"a\;b\(c\)\"d\@\$\001\ e.home.arpa"#);
        let second: &[u8] = b"a \"b\" \\c\x01;(\x7f\xff";
        let mut txt = vec![5];
        txt.extend_from_slice(b"hello");
        txt.push(u8::try_from(second.len()).unwrap());
        txt.extend_from_slice(second);
        // An empty string between the two, which is still a string.
        txt.push(0);
        let written = [
            RData::A("192.0.2.1".parse().unwrap()),
            RData::Aaaa("2001:db8::1".parse().unwrap()),
            RData::Ns(odd.clone()),
            RData::Cname(name("Target.EXAMPLE")),
            RData::Ptr(Name::root()),
            RData::Soa(Soa {
                mname: name(r"\@.Home.arpa"),
                rname: odd.clone(),
                serial: 7,
                refresh: 3600,
                retry: 900,
                expire: 604_800,
                minimum: 300,
            }),
            RData::Txt(TxtData::new(&txt).unwrap().into_owned()),
        ];
        let mut types: Vec<RecordType> = written.iter().map(RData::record_type).collect();
        let mut held = HELD.to_vec();
        types.sort_by_key(|rtype| rtype.value());
        held.sort_by_key(|rtype| rtype.value());
        assert_eq!(types, held, "a held type without a case");
        for rdata in written {
            let record = Record {
                name: odd.clone(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata,
            };
            let line = record.to_string();
            let read = one(&line);
            // The wire bytes, because `==` on a record reads names without case.
            let (mut wrote, mut again) = (Vec::new(), Vec::new());
            record.rdata.write(&mut wrote);
            read.rdata.write(&mut again);
            assert_eq!(again, wrote, "{line}");
            assert_eq!(read, record, "{line}");
            assert!(read.name.eq_exact(&record.name), "{line}");
        }
    }
}
