//! The RFC 1035 master file format, read into records.
//!
//! One pass makes entries out of the text, and a second pass makes a record out of each entry.
//! An entry is the tokens of one record, which is one line unless parentheses join several.
//! Splitting it that way keeps the quoting rules in one place: a comment, a quoted string and
//! a line that continues are all decided while the text is cut up, and never again.
//!
//! Every refusal names the line it happened on. The file is text somebody wrote by hand, so a
//! message that says only "invalid" costs them a search.
//!
//! The words of the data after the type are read by `dns-proto` (`RData::from_text`), beside the
//! wire codec of each type (`docs/00-project/02-decisions.md`, ADR-066). This file keeps the syntax
//! of the file itself: the words, the directives, the owner, the lifetime and the class.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use dns_proto::text::{self, TextError, Word};
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};

use crate::document::{self, Comment, Document, Held, Lifetime, Mark};

mod line;

pub use line::{Line, LineError, read_line, read_owner};

/// The record types a zone of this build reads in a text form.
///
/// The ones a homelab writes by hand, and the two that a delegation and a mapping need: DS beside
/// the NS set of a cut, and DNAME (`09-authoritative-zones/01-zone-lookup.md`). The record catalog
/// adds the types of a real domain, such as MX, SRV and DHCID
/// (`09-authoritative-zones/02-record-catalog.md`). Any other type that is not a signer type or a
/// meta type reads from the generic form of RFC 3597 alone, as its bytes or as the variant that
/// `dns-proto` decodes (ADR-066), and its text form is refused with a message that names the
/// generic form. TXT is in the list rather than beside it, so the reader and `manual/zones.md`
/// read one list.
pub(crate) const HELD: [RecordType; 22] = [
    RecordType::SOA,
    RecordType::NS,
    RecordType::DS,
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::DNAME,
    RecordType::PTR,
    RecordType::TXT,
    RecordType::MX,
    RecordType::SRV,
    RecordType::HINFO,
    RecordType::RP,
    RecordType::NAPTR,
    RecordType::APL,
    RecordType::CAA,
    RecordType::TLSA,
    RecordType::SSHFP,
    RecordType::SVCB,
    RecordType::HTTPS,
    RecordType::URI,
    RecordType::DHCID,
];

/// Whether records of `rtype` come from signing a zone, which a zone file never holds and an update
/// never adds (ADR-066).
pub fn made_by_a_signer(rtype: RecordType) -> bool {
    SIGNED.contains(&rtype)
}

/// Whether `rtype` is no data of a record: OPT, the meta types 128 to 255, and the reserved 0 and
/// 65535. A zone file refuses them, and so does the replay of the journal.
pub(crate) fn not_record_data(rtype: RecordType) -> bool {
    let reserved = matches!(rtype.value(), 0 | u16::MAX);
    reserved || rtype.is_pseudo() || (128..=255).contains(&rtype.value())
}

/// The DNSSEC types that a signer makes from the records of a zone (RFC 4035 section 2). A zone
/// file never holds them: a signed zone keeps them in a file it generates beside the source
/// (ADR-066). DS stays in `HELD`, because it is the data of the parent at a cut.
pub(crate) const SIGNED: [RecordType; 5] = [
    RecordType::RRSIG,
    RecordType::NSEC,
    RecordType::DNSKEY,
    RecordType::NSEC3,
    RecordType::NSEC3PARAM,
];

/// The directives a master file of this build carries. `$TTL` and `$ORIGIN` take one value, and
/// `$INCLUDE` takes a file and an origin of its own.
///
/// One list, because the reader and the manual page have to agree about it.
const DIRECTIVES: [&str; 3] = ["$TTL", "$ORIGIN", "$INCLUDE"];

/// The class words a record line can carry. Both mean the internet class.
///
/// `CLASS1` is the numbered spelling of IN (RFC 3597 section 5), so it is the same class and not a
/// refusal. Review found it refused. Both words are matched without case, the way `IN` already
/// was, because `is_class` below reads every class word without case as well. One list, because
/// `manual/zones.md` publishes it.
const ACCEPTED_CLASSES: [&str; 2] = ["IN", "CLASS1"];

/// The most words one entry holds, which bounds what one line allocates.
///
/// Only a TXT record takes many words, and each of its strings carries at least its own length
/// byte, so [`RData::MAX_LEN`] strings is the most any valid record reaches. The eight is the owner,
/// the lifetime, the class and the type, with room to spare. Review found the reader holding
/// every word of a line before it read the record, so one line of two million words allocated
/// all of them to be refused for having four too many.
const MAX_WORDS: usize = RData::MAX_LEN + 8;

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
    /// A word starting with `$` that is not `$TTL`, `$ORIGIN` or `$INCLUDE`.
    UnknownDirective { word: String },
    /// A directive with nothing after it.
    EmptyDirective { word: String },
    /// A directive with more after it than it takes. Ignoring the rest hides a typing mistake in
    /// the line that says what every relative name below it means.
    ExtraAfterDirective { word: String },
    /// An `$INCLUDE` of a name that is not a `*.zone` file of the zone's own directory, as
    /// [`Files::is_file_name`] reads it: a path, a name that starts with a dot, or another character.
    IncludeName { file: String },
    /// An `$INCLUDE` of a file that the zone's directory does not hold.
    IncludeMissing { file: String },
    /// An `$INCLUDE` of a file that is already open above it, which would read forever.
    IncludeLoop { file: String },
    /// An `$INCLUDE` deeper than the files of one zone nest.
    IncludeDepth { limit: usize },
    /// More files read than one zone reads, each `$INCLUDE` counted.
    TooManyFiles { limit: usize },
    /// More text read than one zone reads, the start and each `$INCLUDE` counted.
    TooMuchText { limit: usize },
    /// A lifetime that is not a number of seconds inside the range a lifetime holds.
    BadTtl { word: String },
    /// No `$TTL` and no lifetime on the record, so nothing says how long it lasts.
    NoTtl,
    /// A class other than IN. This server answers for the internet.
    Class { word: String },
    /// A word where a type belongs that is not a type at all.
    UnknownType { word: String },
    /// A type with no text form in this build, written in a text form. It reads from the generic
    /// form alone.
    TypeNotHeld { rtype: RecordType },
    /// A DNSSEC type that a signer makes, which a zone file never holds (ADR-066).
    SignedType { rtype: RecordType },
    /// OPT, a type from 128 to 255, or the reserved 0 and 65535: a question type, the metadata of
    /// a message, or no type at all, which is no data of a record (RFC 6895 section 3.1).
    NotRecordData { rtype: RecordType },
    /// A quoted word where a name, a number or an address belongs. Quoting is for the strings
    /// of a TXT record, and a quoted name hides whether its dots separate labels.
    QuotedWord,
    /// Text that is not a domain name.
    BadName { text: String },
    /// Text that is not an address of the record's own kind.
    BadAddress { word: String },
    /// Text that is not one of the numbers a record carries.
    BadNumber { word: String },
    /// A timer of a SOA record that is not a lifetime.
    BadLifetime { word: String },
    /// Text that is not a DNSSEC algorithm, as a number or as a mnemonic.
    BadAlgorithm { word: String },
    /// Text that is not bytes in hex.
    BadHex { word: String },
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
    /// Text that is not strict base64.
    BadBase64 { word: String },
    /// A word of an APL record that is not `[!]family:address/prefix`.
    BadAplItem { word: String },
    /// A record that breaks a rule of its type, in either form.
    BreaksRule {
        rtype: RecordType,
        rule: &'static str,
    },
    /// A word of an SVCB or HTTPS record that is not a parameter of RFC 9460 section 2.1.
    BadParam { word: String, problem: &'static str },
    /// Parameters of an SVCB or HTTPS record that break a rule of RFC 9460 together.
    Binding {
        rtype: RecordType,
        error: dns_proto::SvcbError,
    },
    /// The generic form of RFC 3597 with a length that is not the count of its bytes.
    GenericLength { declared: usize, found: usize },
    /// The generic form of a type, holding bytes that are not a record of that type.
    NotItsType { rtype: RecordType, problem: String },
    /// An ANAME written in the generic form. ANAME has no type number, so `\#` cannot hold it.
    AnameGeneric,
    /// An ANAME with no target, or with more than the one name it holds.
    AnameWords,
    /// More records than one zone of this build holds. Refused here, at the line that passes
    /// the limit, so a file of any size cannot grow the records in memory first.
    TooManyRecords { limit: usize },
    /// More words on one line than any record takes, refused as the line is cut into words.
    TooManyWords { limit: usize },
    /// Two words with nothing between them, such as `"left""right"`. An entry separates its
    /// items by a space or a tab (RFC 1035 section 5.1), so this is a missing space.
    JoinedWords,
    /// A backslash before the end of a line. A word does not carry the line end, so escaping it
    /// would let one word run into the next line and leave the line count behind. Before a CRLF
    /// line end, the reader takes the backslash as the escape of the CR, as every build did, and
    /// [`crate::Zone::check_new_text`] refuses a new text with it (ADR-174).
    EscapedLineEnd,
    /// A backslash at the very end of a file, with no line end after it, which escapes nothing.
    /// The reader of a zone never refuses with it: it reads such a file as every build did, with
    /// [`crate::ZoneWarning::DanglingEscape`]. [`crate::Zone::check_new_text`] refuses a new text
    /// with it (ADR-173).
    DanglingEscape,
    /// An `;off` line that holds no record.
    OffEmpty,
    /// An `;off` line whose record starts with a blank and so names no owner. A record turned off
    /// names its own owner (ADR-069).
    OffWithoutOwner,
    /// An `;off` line that holds a directive. Only a record is turned off.
    OffDirective,
    /// An `;off` line that holds an ANAME, which this build does not turn off.
    OffAname,
    /// An `;off` line that holds a SOA. A zone holds one SOA, and an update moves its serial, so a
    /// SOA turned off could never be turned on beside the served one.
    OffSoa,
    /// A line after a record turned off that starts with a blank. It takes the owner of the line
    /// above the `;off` line, as in a tool that reads the mark as a comment, and a person reads it
    /// as a line of the record turned off (ADR-069).
    OwnerAfterOff,
    /// A comment that opens with `;refreshed=` and holds no time after it of the one form
    /// `YYYY-MM-DDTHH:MM:SSZ`, from 1970-01-01T00:00:01Z to 9999-12-31T23:59:59Z. `text` is the
    /// word after the `=` (ADR-156).
    RefreshedForm { text: String },
    /// A comment that opens with a `;refreshed=` mark and holds a second one, right after the time
    /// or at the start of a later word. A record has one time.
    RefreshedTwice,
    /// A `;refreshed=` mark on a line where no record ends: a line of its own, a line inside
    /// parentheses, or a directive.
    RefreshedPlace,
    /// A `;refreshed=` mark on an `;off` line. A record turned off has no time.
    RefreshedOff,
    /// A `;refreshed=` mark on the SOA, which never ages.
    RefreshedSoa,
    /// A `;refreshed=` mark on an ANAME, which has no record on the wire and never ages.
    RefreshedAname,
    /// In a zone with `record_expiry`, a comment whose `;expires=` mark holds no time after it of
    /// the one form `YYYY-MM-DDTHH:MM:SSZ`, from 1970-01-01T00:00:01Z to 9999-12-31T23:59:59Z.
    /// `text` is the word after the `=` (ADR-334 point 1).
    ExpiresForm { text: String },
    /// In a zone with `record_expiry`, a comment with an `;expires=` mark that holds a second one,
    /// right after the time or at the start of a later word. A record has one expiry time.
    ExpiresTwice,
    /// In a zone with `record_expiry`, a `;expires=` mark where no record ends: on a line of its
    /// own, inside parentheses, or on a directive. Or a later word of a comment that opens with a
    /// `;refreshed=` mark that starts `;expires=`, where the mark goes right after that mark.
    ExpiresPlace,
    /// In a zone with `record_expiry`, a word that starts `;refreshed=` after the `;expires=` mark
    /// of a comment. The `;refreshed=` mark comes first.
    ExpiresBeforeRefreshed,
    /// In a zone with `record_expiry`, a `;expires=` mark on the SOA, which never leaves its zone.
    ExpiresSoa,
    /// In a zone with `record_expiry`, a `;expires=` mark on an ANAME, which the journal cannot
    /// remove.
    ExpiresAname,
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
            Self::ExtraAfterDirective { word } if word == "$INCLUDE" => {
                write!(
                    out,
                    "{word} takes a file and an origin, and this line holds more"
                )
            }
            Self::ExtraAfterDirective { word } => {
                write!(out, "{word} takes one value, and this line holds more")
            }
            Self::IncludeName { file } => write!(
                out,
                "{file} is not a file of this zone: name a *.zone file of the zone's directory, in \
                 letters, digits, - and _ with no leading dot"
            ),
            Self::IncludeMissing { file } => {
                write!(out, "{file} is not a file of the zone's directory")
            }
            Self::IncludeLoop { file } => {
                write!(
                    out,
                    "{file} is already open above this line, so it would read forever"
                )
            }
            Self::IncludeDepth { limit } => {
                write!(
                    out,
                    "it includes a file deeper than the {limit} levels one zone nests"
                )
            }
            Self::TooManyFiles { limit } => {
                write!(
                    out,
                    "it passes the {limit} files one zone reads, each include counted"
                )
            }
            Self::TooMuchText { limit } => write!(
                out,
                "it passes the {limit} bytes of text one zone reads, each include counted"
            ),
            Self::BadTtl { word } => write!(
                out,
                "{word} is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 \
                 seconds"
            ),
            Self::NoTtl => write!(
                out,
                "it carries no lifetime, and no $TTL line above it gives one"
            ),
            Self::Class { word } => write!(out, "{word} is not the IN class"),
            Self::UnknownType { word } => write!(out, "{word} is not a record type"),
            Self::TypeNotHeld { rtype } => write!(
                out,
                "{rtype} has no text form in this build, so write its data in the generic form: \\# \
                 with the length of the data and its bytes in hex"
            ),
            Self::SignedType { rtype } => write!(
                out,
                "{rtype} records come from signing a zone, and a zone file does not hold them"
            ),
            Self::NotRecordData { rtype } => write!(
                out,
                "{rtype} is reserved, a question type or the metadata of a message, not the data \
                 of a record"
            ),
            Self::QuotedWord => write!(
                out,
                "a quoted word belongs to a TXT record, not to a name or a number"
            ),
            Self::BadName { text } => write!(out, "{text} is not a domain name"),
            Self::BadAddress { word } => write!(out, "{word} is not an address of that kind"),
            Self::BadNumber { word } => write!(out, "{word} is not a number"),
            Self::BadLifetime { word } => write!(
                out,
                "{word} is not a lifetime: write seconds, or units such as 1h30m"
            ),
            Self::BadAlgorithm { word } => write!(out, "{word} is not a DNSSEC algorithm"),
            Self::BadHex { word } => write!(out, "{word} is not bytes in hex"),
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
            Self::BadBase64 { word } => write!(out, "{word} is not bytes in base64"),
            Self::BadAplItem { word } => write!(
                out,
                "{word} is not an APL item, which reads [!]family:address/prefix"
            ),
            Self::BreaksRule { rtype, rule } => {
                write!(out, "a {rtype} record breaks a rule of its type: {rule}")
            }
            Self::BadParam { word, problem } => {
                write!(out, "{word} is not a parameter of SVCB or HTTPS: {problem}")
            }
            Self::Binding { rtype, error } => {
                write!(out, "a {rtype} record breaks RFC 9460: {error}")
            }
            Self::GenericLength { declared, found } => {
                write!(
                    out,
                    "the generic form declares {declared} bytes and holds {found}"
                )
            }
            Self::NotItsType { rtype, problem } => {
                write!(out, "the generic form holds no {rtype} record: {problem}")
            }
            Self::AnameGeneric => write!(
                out,
                "an ANAME record has no type number, so the generic form cannot hold it. Write the \
                 target as a name"
            ),
            Self::AnameWords => write!(out, "an ANAME record holds one name, its target"),
            Self::TooManyRecords { limit } => {
                write!(out, "the file passes the {limit} records one zone holds")
            }
            Self::TooManyWords { limit } => {
                write!(out, "it holds more than the {limit} words any record takes")
            }
            Self::JoinedWords => write!(out, "two words have no space between them"),
            Self::EscapedLineEnd => write!(out, "a backslash escapes the end of the line"),
            Self::DanglingEscape => write!(
                out,
                "the file ends in a backslash that escapes nothing. Remove it if it was not \
                 meant, or write \"\" for an empty word or \\\\ for a backslash"
            ),
            Self::OffEmpty => write!(out, "the ;off line holds no record"),
            Self::OffWithoutOwner => write!(
                out,
                "the record of the ;off line starts with a space. A record turned off names its \
                 owner"
            ),
            Self::OffDirective => write!(
                out,
                "the ;off line holds a directive, and only a record is turned off"
            ),
            Self::OffAname => write!(
                out,
                "the ;off line holds an ANAME record, and this build turns no ANAME off. Delete \
                 the line, or write the record without the mark"
            ),
            Self::OffSoa => write!(
                out,
                "the ;off line holds a SOA record, and a zone holds one SOA. Change the SOA \
                 record itself"
            ),
            Self::OwnerAfterOff => write!(
                out,
                "it starts with a space after an ;off line, so it takes the owner of the line \
                 above the ;off line and not the owner of the record turned off. Write its owner"
            ),
            Self::RefreshedForm { text } => write!(
                out,
                "the mark ;refreshed={text} holds no time of the form YYYY-MM-DDTHH:MM:SSZ in UTC, \
                 from 1970-01-01T00:00:01Z to 9999-12-31T23:59:59Z"
            ),
            Self::RefreshedTwice => write!(
                out,
                "the comment holds a second ;refreshed= mark, and a record has one time. Keep one \
                 mark"
            ),
            Self::RefreshedPlace => write!(
                out,
                "a ;refreshed= mark goes in the comment of the line where a record ends, outside \
                 parentheses"
            ),
            Self::RefreshedOff => write!(
                out,
                "the ;off line holds a ;refreshed= mark, and a record turned off has no time. \
                 Delete the mark"
            ),
            Self::RefreshedSoa => write!(
                out,
                "the SOA record holds a ;refreshed= mark, and the SOA never ages. Delete the mark"
            ),
            Self::RefreshedAname => write!(
                out,
                "the ANAME record holds a ;refreshed= mark, and an ANAME never ages. Delete the \
                 mark"
            ),
            Self::ExpiresForm { text } => write!(
                out,
                "the mark ;expires={text} holds no time of the form YYYY-MM-DDTHH:MM:SSZ in UTC, \
                 from 1970-01-01T00:00:01Z to 9999-12-31T23:59:59Z"
            ),
            Self::ExpiresTwice => write!(
                out,
                "the comment holds a second ;expires= mark, and a record has one expiry time. Keep \
                 one mark"
            ),
            Self::ExpiresPlace => write!(
                out,
                "a ;expires= mark goes first in the comment of the line where a record ends, or \
                 right after its ;refreshed= mark, outside parentheses"
            ),
            Self::ExpiresBeforeRefreshed => write!(
                out,
                "the comment holds a ;refreshed= word after the ;expires= mark. Write the \
                 ;refreshed= mark first, then the ;expires= mark, then the comment"
            ),
            Self::ExpiresSoa => write!(
                out,
                "the SOA record holds a ;expires= mark, and the SOA never leaves its zone. Delete \
                 the mark"
            ),
            Self::ExpiresAname => write!(
                out,
                "the ANAME record holds a ;expires= mark, and an ANAME takes no expiry time. \
                 Delete the mark"
            ),
        }
    }
}

/// The refusal of the data of a record, which `dns-proto` reads (ADR-066). The data reader knows
/// no line, so the variants keep the meaning and this file adds the line.
impl From<TextError> for Problem {
    fn from(problem: TextError) -> Self {
        match problem {
            TextError::QuotedWord => Self::QuotedWord,
            TextError::BadName { text } => Self::BadName { text },
            TextError::BadAddress { word } => Self::BadAddress { word },
            TextError::BadNumber { word } => Self::BadNumber { word },
            TextError::BadLifetime { word } => Self::BadLifetime { word },
            TextError::BadAlgorithm { word } => Self::BadAlgorithm { word },
            TextError::BadHex { word } => Self::BadHex { word },
            TextError::MissingWords { rtype } => Self::MissingWords { rtype },
            TextError::ExtraWords { rtype } => Self::ExtraWords { rtype },
            TextError::StringTooLong { bytes, limit } => Self::StringTooLong { bytes, limit },
            TextError::NoStrings => Self::NoStrings,
            TextError::RdataTooLong { bytes, limit } => Self::RdataTooLong { bytes, limit },
            TextError::NoTextForm { rtype } => Self::TypeNotHeld { rtype },
            TextError::GenericLength { declared, found } => Self::GenericLength { declared, found },
            TextError::NotItsType { rtype, problem } => Self::NotItsType { rtype, problem },
            TextError::BadBase64 { word } => Self::BadBase64 { word },
            TextError::BreaksRule { rtype, rule } => Self::BreaksRule { rtype, rule },
            TextError::BadAplItem { word } => Self::BadAplItem { word },
            TextError::PairedWord => Self::JoinedWords,
            TextError::BadParam { word, problem } => Self::BadParam { word, problem },
            TextError::Binding { rtype, error } => Self::Binding { rtype, error },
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

/// The words of one record, and the line they started on.
#[derive(Debug)]
struct Entry {
    line: usize,
    /// The bytes of the entry in its text, from the start of its first line to the end of its
    /// last, the line end included.
    span: Range<usize>,
    /// True when the line began with a space or a tab, which means the owner is the one the
    /// entry above it used. A blank after a `(` that opens the entry counts too, unless the `(`
    /// stands at the start of its line and the first word can be no lifetime, class or type
    /// ([`names_an_owner`]).
    indented: bool,
    /// Whether the entry is the record of an `;off` line (ADR-069).
    off: bool,
    words: Vec<Word>,
    /// The bytes of each word in its text, a quoted word with its quotes.
    places: Vec<Range<usize>>,
    /// The comment on the line where the entry ends, with its `;refreshed=` mark (ADR-156).
    comment: Option<Comment>,
    /// The byte after the last word, `(` or `)` of the line where the entry ends, where a mark of
    /// a line with no comment goes (rule 5 of [`document::Document::apply`]). An escaped blank, a
    /// quoted word and a `;` inside quotes are part of their word.
    words_end: usize,
}

/// What the master files of a zone hold: the records, and the ANAME records apart from them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct File {
    pub records: Vec<Record<'static>>,
    pub anames: Vec<crate::Aname>,
    /// The records turned off, each written after the mark `;off ` (ADR-069).
    pub off: Vec<Record<'static>>,
    /// The time of each record of `records` that a `;refreshed=` mark gives one, by its place in
    /// `records`, in the order of the text (ADR-156). A `Refreshed`, so a time that no mark holds
    /// never leaves the reader (review B1N-005).
    pub refreshed: Vec<(usize, crate::Refreshed)>,
    /// The comment of each record of `records` that has one, by its place in `records`, in the
    /// order of the text: the text after the marks of the comment on the line where the record
    /// ends (ADR-334 point 1). A comment on a line of its own, inside parentheses, or on the line of
    /// a directive or an ANAME is no comment of a record.
    pub comments: Vec<(usize, crate::RecordComment)>,
    /// The comment of each record of `off`, by its place in `off`: the comment of its `;off` line,
    /// after the record.
    pub off_comments: Vec<(usize, crate::RecordComment)>,
    /// The expiry time of each record of `records` that a `;expires=` mark gives one, by its place
    /// in `records`, in the order of the text. Only a read of a zone with `record_expiry` gives
    /// one ([`Files::with_record_expiry`], ADR-334 point 2).
    pub expiries: Vec<(usize, crate::Expiry)>,
    /// The expiry time of each record of `off` that the `;expires=` mark of its `;off` line gives
    /// one, by its place in `off`.
    pub off_expiries: Vec<(usize, crate::Expiry)>,
    /// Whether the reader read the mark `;expires=`, for a zone with `record_expiry`
    /// ([`Files::with_record_expiry`]).
    pub record_expiry: bool,
    /// The files of the map that no `$INCLUDE` reached, by name.
    pub unread: Vec<String>,
    /// Whether an `$INCLUDE` line read another file, so the records come from more than one file.
    pub split: bool,
    /// Each file that ends in a backslash that escapes nothing, by its name, with the line of that
    /// backslash, once for each file, in the order that the reader met them (ADR-173). The reader
    /// drops the backslash, as every build did.
    pub dangling: Vec<(String, usize)>,
    /// Each file with a backslash right before a CRLF line end, which escapes the CR, once for each
    /// file, in the order that the reader met them (ADR-174). The word keeps the CR, as in every
    /// build.
    pub crlf_escapes: Vec<CrlfEscapes>,
    /// The line where each record of `records` starts, by its place, where the read asked for the
    /// lines ([`Files::for_import`]). Empty otherwise, so the read of a zone keeps none.
    pub lines: Vec<usize>,
    /// The line of the first ANAME, where the read asked for the lines.
    pub first_aname: Option<usize>,
}

/// The lines of one master file that end in a backslash right before a CRLF line end (ADR-174).
/// The backslash escapes the CR, so the word before it holds byte 13. The first line and a count,
/// and no list, so a file of a million such lines costs the reader no more than one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlfEscapes {
    /// The name of the file.
    pub file: String,
    /// The first line that ends so.
    pub line: usize,
    /// How many lines of the file end so, the first one included.
    pub lines: usize,
}

/// The master files of one zone, by file name. The reader starts from [`Files::START`], and an
/// `$INCLUDE` line names another file of the map (`09-authoritative-zones/04-zone-files.md`).
/// `zone` opens no file: `config` reads the files of a zone directory, and hands them over here.
#[derive(Debug, Clone)]
pub struct Files<'a> {
    files: BTreeMap<&'a str, &'a str>,
    /// Whether the zone has `record_expiry`, so the reader reads the mark `;expires=`. In any other
    /// zone the text is a comment (ADR-334 point 2).
    record_expiry: bool,
    /// The most records that the read takes, the records turned off and the ANAME lines counted:
    /// [`crate::MAX_RECORDS`] for a zone, and less for the merge of a file ([`Files::for_import`]).
    record_limit: usize,
    /// Whether the read keeps the line of each record ([`File::lines`]).
    lines: bool,
}

impl<'a> Files<'a> {
    /// The file the reader starts from.
    pub const START: &'static str = "records.zone";

    /// The files of a zone that is one file, [`Files::START`]. Every map starts here, so every
    /// map holds the file the reader starts from.
    pub fn one(text: &'a str) -> Self {
        Self {
            files: BTreeMap::from([(Self::START, text)]),
            record_expiry: false,
            record_limit: crate::MAX_RECORDS,
            lines: false,
        }
    }

    /// The file `text` to merge into a zone (`11-console-parity/01-zone-editing.md`, "The import
    /// into a zone that exists"): one file, the mark `;expires=` read whatever the zone says, so the
    /// zone judges it, at most `limit` records, and the line of each record kept.
    pub(crate) fn for_import(text: &'a str, limit: usize) -> Self {
        Self {
            record_expiry: true,
            record_limit: limit,
            lines: true,
            ..Self::one(text)
        }
    }

    /// These files as the files of a zone with `record_expiry` set to `on`, which its `zone.toml`
    /// gives. With it on, the reader reads the mark `;expires=` and refuses each misplaced one.
    /// With it off, as [`Files::one`] starts, the text `;expires=` is a comment, as in every build
    /// before (ADR-334 point 2).
    #[must_use]
    pub fn with_record_expiry(self, on: bool) -> Self {
        Self {
            record_expiry: on,
            ..self
        }
    }

    /// Add the file `name` with its text, in place of one of that name.
    pub fn insert(&mut self, name: &'a str, text: &'a str) {
        self.files.insert(name, text);
    }

    /// Whether `name` is a name that an `$INCLUDE` can give: a `*.zone` file of the zone's own
    /// directory, with no leading dot, in letters, digits, `-`, `_` and `.` alone. `config` asks it
    /// of the files of a directory, so the files a zone holds and the files an include can name are
    /// one set. The characters are the ones a bare word of a line carries as they are, so a path, a
    /// space, a quote or an escape is never part of a name. Review found a file called
    /// `my hosts.zone` that the directory held and no line could name.
    pub fn is_file_name(name: &str) -> bool {
        name.ends_with(".zone")
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    }
}

/// A refusal, and the file of the zone whose line it is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFile {
    pub file: String,
    pub refused: Refused,
}

/// An `$INCLUDE` line: the file it names, and the origin the file reads against.
struct Include {
    line: usize,
    file: String,
    origin: Name<'static>,
}

/// Read one master file into records, for the tests of a line.
///
/// `apex` is the zone's own name, which is the origin every relative name is read against
/// until a `$ORIGIN` line changes it. An `$INCLUDE` line is refused here, because one text holds
/// no other file to name.
#[cfg(test)]
pub fn read(text: &str, apex: &Name<'_>) -> Result<File, Refused> {
    read_files(&Files::one(text), apex).map_err(|in_file| in_file.refused)
}

/// Read the master files of one zone into records, from [`Files::START`] through every
/// `$INCLUDE` (RFC 1035 section 5.1).
///
/// An included file reads against the origin that its line names, or against the origin in force
/// where none is named, and starts with the owner in force. Both come back after it, as RFC 1035
/// section 5.1 says for the origin and as BIND does for the owner. `$TTL` and the last lifetime a
/// record stated carry on across files, as BIND reads them. A refusal names the file whose line
/// it is about.
pub fn read_files(files: &Files<'_>, apex: &Name<'_>) -> Result<File, InFile> {
    read_into(files, apex, None)
}

/// [`read_files`], with the [`Document`] of [`Files::START`] beside the records: the span of each
/// entry, whether it wrote its owner, and what it holds (`04-zone-files.md`).
pub(crate) fn read_document(
    files: &Files<'_>,
    apex: &Name<'_>,
) -> Result<(File, Document), InFile> {
    let mut document = Document::new(start_of(files), files.record_expiry);
    let file = read_into(files, apex, Some(&mut document))?;
    Ok((file, document))
}

/// The line and the problem of the first backslash that a new text holds right before a line end
/// (ADR-174), or at its very end where it escapes nothing (ADR-173), or `None`. A line end comes
/// first, because each one comes before the last line. [`crate::Zone::check_new_text`] names the
/// zone and the file of it, and the merge of a file names the line alone.
pub(crate) fn new_text_refusal(text: &str) -> Option<(usize, Problem)> {
    match line_end_escapes(text).next() {
        Some(escape) => Some((escape.line, Problem::EscapedLineEnd)),
        None => dangling_line(text).map(|line| (line, Problem::DanglingEscape)),
    }
}

/// The line of a backslash at the very end of `text` that escapes nothing, or `None` where the text
/// does not end so (ADR-173). A lexical pass of its own, by the rules of [`bare`], so an error of
/// the text before its end hides nothing: the check of a new text refuses the backslash though
/// the records do not read, and the read refuses the rest where it reads the file.
///
/// No escape, quoted string or comment runs past a line end, so each line starts outside all
/// three, and the last line decides. Only the parentheses that the lines above it leave open come
/// in: a line that opens with the mark `;off ` after blanks holds a record after the mark
/// (`Cut::off_entry`) where no parenthesis is open, and is a comment inside one (review RBSC-001).
/// In a line, a `;` opens a comment to its end, a `"` a quoted string to the next `"`, and a
/// backslash escapes the byte after it, inside a quoted string too. A backslash with no byte
/// after it outside a quoted string or a comment escapes nothing. Where the cut reads the whole
/// text, it marks that same backslash.
pub(crate) fn dangling_line(text: &str) -> Option<usize> {
    let mut lines = text.split('\n');
    let last = lines.next_back().unwrap_or_default().as_bytes();
    let mut open = 0;
    let mut line = 1;
    for above in lines {
        line += 1;
        // A record turned off outside parentheses is one line, whose parentheses close on it or
        // are refused there, so it leaves none open.
        if open == 0 && off_record(above.as_bytes()).is_some() {
            continue;
        }
        lex_line(above.as_bytes(), &mut open);
    }
    let record = match open {
        0 => off_record(last).unwrap_or(last),
        _ => last,
    };
    lex_line(record, &mut open).then_some(line)
}

/// One backslash right before a line end, which escapes the CR of a CRLF line end (ADR-174) or the
/// LF of a line end alone: the line of it, and the byte of the backslash in the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LineEndEscape {
    pub(crate) line: usize,
    pub(crate) at: usize,
}

/// Each backslash of `text` right before a CRLF line end that escapes the CR, in the order of the
/// text (ADR-174). A lexical pass of its own over every line, by the rules of [`bare`] and of
/// [`dangling_line`], so an error of the text hides nothing.
///
/// No escape, quoted string or comment runs past a line end, so each line starts outside all
/// three, and only the parentheses that the lines above leave open carry over. A line counts where
/// its last byte before the LF is a CR, and the bytes before that CR end in a backslash that
/// escapes nothing, outside a quoted string and a comment ([`lex_line`]). A line that opens with
/// the mark `;off ` where no parenthesis is open holds a record after the mark, whose parentheses
/// close on its line, and is a comment inside parentheses (`Cut::off_entry`). The last line has no
/// LF after it, so it never counts. Where the cut reads the whole text, the first line and the
/// count of the pass are those of its mark.
pub(crate) fn crlf_escapes(text: &str) -> LineEndScan<'_> {
    LineEndScan {
        text: text.as_bytes(),
        at: 0,
        line: 1,
        open: 0,
        lf: false,
    }
}

/// Each backslash of `text` right before its line end, a CRLF or an LF alone, in the order of the
/// text: the escapes of [`crlf_escapes`], and each backslash right before an LF, which the reader
/// refuses with [`Problem::EscapedLineEnd`]. The same pass, so the lines come in order whatever
/// their line ends. The check of a new text refuses the first of them (ADR-174 point 3, reviews
/// REC-001 and RECA-002).
pub(crate) fn line_end_escapes(text: &str) -> LineEndScan<'_> {
    LineEndScan {
        lf: true,
        ..crlf_escapes(text)
    }
}

/// The line and the byte of each backslash of `text` right before a CRLF line end, by the scan of
/// [`crlf_escapes`], for the fuzz targets alone: they hold the scan to the cut and to the text that
/// `Document::apply` writes (ADR-174, reviews ECP-002 and ECP-004).
#[cfg(fuzzing)]
pub fn crlf_escapes_for_fuzzing(text: &str) -> Vec<(usize, usize)> {
    crlf_escapes(text)
        .map(|escape| (escape.line, escape.at))
        .collect()
}

/// The iterator of [`crlf_escapes`] and [`line_end_escapes`], one line at a time, which holds no
/// list.
pub(crate) struct LineEndScan<'t> {
    text: &'t [u8],
    /// The byte where the next line starts.
    at: usize,
    /// The number of that line.
    line: usize,
    /// The parentheses that the lines above leave open.
    open: usize,
    /// Whether a backslash right before an LF alone counts too.
    lf: bool,
}

impl Iterator for LineEndScan<'_> {
    type Item = LineEndEscape;

    fn next(&mut self) -> Option<LineEndEscape> {
        loop {
            let start = self.at;
            let rest = self.text.get(start..)?;
            let end = rest.iter().position(|&byte| byte == b'\n')?;
            let bytes = rest.get(..end).unwrap_or_default();
            let line = self.line;
            self.at = start + end + 1;
            self.line += 1;
            let body = bytes.strip_suffix(b"\r");
            let counts = body.is_some() || self.lf;
            let escaped = match (self.open, off_record(bytes)) {
                // A record turned off is one line, whose parentheses close on it or are refused
                // there, so it leaves none open.
                (0, Some(record)) => {
                    counts && {
                        let record = record.strip_suffix(b"\r").unwrap_or(record);
                        lex_line(record, &mut 0)
                    }
                }
                _ => lex_line(body.unwrap_or(bytes), &mut self.open) && counts,
            };
            if escaped {
                // The backslash is the last byte before the line end: before the CR of a CRLF, or
                // before the LF.
                let length = body.unwrap_or(bytes).len();
                return Some(LineEndEscape {
                    line,
                    at: (start + length).saturating_sub(1),
                });
            }
        }
    }
}

/// The bytes after the mark `;off ` that opens `line` after the blanks of the cut, a space, a tab
/// or a CR, or `None` where no mark opens it.
fn off_record(line: &[u8]) -> Option<&[u8]> {
    let blanks = line.iter().take_while(|byte| comment_blank(byte)).count();
    line.get(blanks..)
        .unwrap_or_default()
        .strip_prefix(b";off ")
}

/// Read one line by the rules of [`bare`]: count into `open` each parenthesis outside a quoted
/// string, a comment and an escape, and say whether the line ends in a backslash that escapes
/// nothing, outside a quoted string and a comment.
fn lex_line(line: &[u8], open: &mut usize) -> bool {
    let mut bytes = line.iter();
    let mut quoted = false;
    while let Some(&byte) = bytes.next() {
        match (quoted, byte) {
            (_, b'\\') => {
                if bytes.next().is_none() {
                    return !quoted;
                }
            }
            (false, b';') => return false,
            (_, b'"') => quoted = !quoted,
            (false, b'(') => *open += 1,
            (false, b')') => *open = open.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// The text of [`Files::START`]. [`Files::one`] puts the start in every map, and nothing takes a
/// file out.
fn start_of<'a>(files: &Files<'a>) -> &'a str {
    files.files.get(Files::START).copied().unwrap_or_default()
}

/// The records of the files, with the entries of the start noted in `document` where there is one.
fn read_into(
    files: &Files<'_>,
    apex: &Name<'_>,
    document: Option<&mut Document>,
) -> Result<File, InFile> {
    let start = start_of(files);
    // The start counts against the text of the zone as an include does. `config` bounds one file
    // at 16 MiB, and this holds the bound for every other caller. The refusal is about the whole
    // file, so it names the first line.
    if start.len() > crate::MAX_TEXT_BYTES {
        return Err(InFile {
            file: Files::START.to_owned(),
            refused: Refused {
                line: 1,
                problem: Problem::TooMuchText {
                    limit: crate::MAX_TEXT_BYTES,
                },
            },
        });
    }
    let mut reader = Reader {
        files,
        every_ttl: None,
        last_ttl: None,
        file: File::default(),
        read: 1,
        bytes: start.len(),
        reached: BTreeSet::from([Files::START]),
        document,
    };
    let mut chain = vec![Files::START];
    reader.read_file(
        Files::START,
        start,
        apex.clone().into_owned(),
        None,
        false,
        &mut chain,
    )?;
    let mut file = reader.file;
    // `read` counts the start and each `$INCLUDE`, so more than one is a zone that includes.
    file.split = reader.read > 1;
    file.record_expiry = files.record_expiry;
    file.unread = files
        .files
        .keys()
        .filter(|name| !reader.reached.contains(*name))
        .map(|name| (*name).to_owned())
        .collect();
    Ok(file)
}

/// What the reader of a zone carries from file to file.
struct Reader<'f, 'a, 'd> {
    files: &'f Files<'a>,
    /// The lifetime of `$TTL`, for a record that states none.
    every_ttl: Option<Ttl>,
    /// The last lifetime a record stated for itself, which a record with none inherits when no
    /// `$TTL` line gives one (RFC 1035 section 5.1).
    last_ttl: Option<Ttl>,
    file: File,
    /// How many files the zone read, each `$INCLUDE` counted.
    read: usize,
    /// How many bytes of text the zone read, each `$INCLUDE` counted.
    bytes: usize,
    /// The files that the start or an `$INCLUDE` reached.
    reached: BTreeSet<&'a str>,
    /// The document of the start, where the caller asked for one.
    document: Option<&'d mut Document>,
}

impl<'a> Reader<'_, 'a, '_> {
    /// Read one file, `name`, against `origin`, with `owner` as the owner of an indented first
    /// line. `chain` holds the files that included it, the start first.
    fn read_file(
        &mut self,
        name: &str,
        text: &str,
        mut origin: Name<'static>,
        mut owner: Option<Name<'static>>,
        mut after_off: bool,
        chain: &mut Vec<&'a str>,
    ) -> Result<(), InFile> {
        let in_file = |refused: Refused| InFile {
            file: name.to_owned(),
            refused,
        };
        // The start is the one file of the document, and no include reads it again.
        let in_start = name == Files::START;
        let mut cut = Cut::new(text).with_expiry(self.files.record_expiry);
        // Whether an `;off` record came last, with no record since. A directive does not end it,
        // and an `$INCLUDE` passes it into the file it reads, whose first line comes next.
        while let Some(entry) = cut.next_entry().map_err(in_file)? {
            let directive = !entry.indented
                && entry
                    .words
                    .first()
                    .is_some_and(|word| word.text().starts_with('$'));
            if after_off && entry.indented && !entry.off {
                return Err(in_file(Refused {
                    line: entry.line,
                    problem: Problem::OwnerAfterOff,
                }));
            }
            after_off = entry.off || (after_off && directive);
            let comment = entry
                .comment
                .as_ref()
                .and_then(|comment| record_comment(text, comment));
            let Some(include) = self
                .entry(&entry, comment, &mut origin, &mut owner, in_start)
                .map_err(in_file)?
            else {
                continue;
            };
            if let Some(document) = self.document.as_mut().filter(|_| in_start) {
                document.include();
            }
            let (file, text) = self.included(&include, chain).map_err(in_file)?;
            chain.push(file);
            self.read_file(file, text, include.origin, owner.clone(), after_off, chain)?;
            chain.pop();
        }
        // A file that two `$INCLUDE` lines read has one mark: the cut of its bytes gives it.
        if let Some(line) = cut.dangling
            && !self.file.dangling.iter().any(|(file, _)| file == name)
        {
            self.file.dangling.push((name.to_owned(), line));
        }
        if let Some(line) = cut.crlf_first
            && !self
                .file
                .crlf_escapes
                .iter()
                .any(|escapes| escapes.file == name)
        {
            self.file.crlf_escapes.push(CrlfEscapes {
                file: name.to_owned(),
                line,
                lines: cut.crlf_count,
            });
        }
        if let Some(document) = self.document.as_mut().filter(|_| in_start) {
            document.end(origin);
        }
        Ok(())
    }

    /// The file that an `$INCLUDE` line names, and its text, under the rules of
    /// `04-zone-files.md`: a `*.zone` file of the same directory, no deeper than
    /// [`crate::MAX_INCLUDE_DEPTH`], no file twice in one chain, and [`crate::MAX_FILES`] files and
    /// [`crate::MAX_TEXT_BYTES`] bytes in all.
    fn included(
        &mut self,
        include: &Include,
        chain: &[&'a str],
    ) -> Result<(&'a str, &'a str), Refused> {
        let refuse = |problem: Problem| Refused {
            line: include.line,
            problem,
        };
        let name = include.file.as_str();
        if !Files::is_file_name(name) {
            return Err(refuse(Problem::IncludeName {
                file: name.to_owned(),
            }));
        }
        let Some((&file, &text)) = self.files.files.get_key_value(name) else {
            return Err(refuse(Problem::IncludeMissing {
                file: name.to_owned(),
            }));
        };
        if chain.contains(&file) {
            return Err(refuse(Problem::IncludeLoop {
                file: name.to_owned(),
            }));
        }
        // The chain holds the start and the files above this one, so its length is the depth of
        // the file this line would include.
        if chain.len() > crate::MAX_INCLUDE_DEPTH {
            return Err(refuse(Problem::IncludeDepth {
                limit: crate::MAX_INCLUDE_DEPTH,
            }));
        }
        self.read += 1;
        if self.read > crate::MAX_FILES {
            return Err(refuse(Problem::TooManyFiles {
                limit: crate::MAX_FILES,
            }));
        }
        self.bytes = self.bytes.saturating_add(text.len());
        if self.bytes > crate::MAX_TEXT_BYTES {
            return Err(refuse(Problem::TooMuchText {
                limit: crate::MAX_TEXT_BYTES,
            }));
        }
        self.reached.insert(file);
        Ok((file, text))
    }

    /// Read one entry into the file, or say which file it includes. `comment` is the comment of
    /// the line where the entry ends, after its marks, which the record of the entry takes.
    /// `origin` and `owner` are those of the file the entry is in. `in_start` says the entry is one
    /// of the document.
    fn entry(
        &mut self,
        entry: &Entry,
        comment: Option<crate::RecordComment>,
        origin: &mut Name<'static>,
        owner: &mut Option<Name<'static>>,
        in_start: bool,
    ) -> Result<Option<Include>, Refused> {
        let line = entry.line;
        let refuse = |problem: Problem| Refused { line, problem };
        let Some(first) = entry.words.first() else {
            return Ok(None);
        };
        if entry.off && entry.indented {
            return Err(refuse(Problem::OffWithoutOwner));
        }
        if entry.off && first.text().starts_with('$') {
            return Err(refuse(Problem::OffDirective));
        }

        if !entry.indented && first.text().starts_with('$') {
            let Some(value) = entry.words.get(1) else {
                return Err(refuse(Problem::EmptyDirective {
                    word: first.text().to_owned(),
                }));
            };
            if !DIRECTIVES.contains(&first.text()) {
                return Err(refuse(Problem::UnknownDirective {
                    word: first.text().to_owned(),
                }));
            }
            // `$INCLUDE` takes a file and an origin of its own. The other two take one value. A
            // word past that is a mistake, and reading the line and dropping the rest of it hides
            // the mistake. Review found that.
            let include = first.text() == "$INCLUDE";
            if entry.words.len() > if include { 3 } else { 2 } {
                return Err(refuse(Problem::ExtraAfterDirective {
                    word: first.text().to_owned(),
                }));
            }
            match first.text() {
                "$TTL" => self.every_ttl = Some(ttl_of(value, line)?),
                "$INCLUDE" => {
                    let file = plain(value, line)?.to_owned();
                    let at = match entry.words.get(2) {
                        Some(word) => name_of(word, origin, line)?,
                        None => origin.clone(),
                    };
                    return Ok(Some(Include {
                        line,
                        file,
                        origin: at,
                    }));
                }
                _ => *origin = name_of(value, origin, line)?,
            }
            return Ok(None);
        }

        // The owner, then the lifetime and the class in either order, then the type.
        let mut rest = entry.words.as_slice();
        let at = match entry.indented {
            true => owner.clone().ok_or_else(|| refuse(Problem::NoOwner))?,
            false => {
                let (first, tail) = rest.split_first().ok_or_else(|| refuse(Problem::NoOwner))?;
                rest = tail;
                name_of(first, origin, line)?
            }
        };
        // A record turned off leaves the owner of the lines below as it was, as a reader that
        // reads the mark as a comment leaves it.
        if !entry.off {
            *owner = Some(at.clone());
        }

        // One lifetime and one class at most, in either order (RFC 1035 section 5.1). A second
        // class word is the type, so `IN ANY` names the type ANY.
        let mut ttl = None;
        let mut class = false;
        // The word after the owner, where a lifetime goes in, and the place of the lifetime word.
        let after_owner = usize::from(!entry.indented);
        let mut at_word = after_owner;
        let mut ttl_word = None;
        loop {
            let Some(word) = rest.first() else {
                return Err(refuse(Problem::NothingAfterTheOwner));
            };
            if word.quoted() {
                break;
            }
            if ttl.is_none() && is_lifetime(word.text()) {
                ttl = Some(ttl_of(word, line)?);
                ttl_word = Some(at_word);
                rest = rest.get(1..).unwrap_or_default();
                at_word += 1;
                continue;
            }
            if !class && is_class(word.text()) {
                class = true;
                if !ACCEPTED_CLASSES
                    .iter()
                    .any(|name| word.text().eq_ignore_ascii_case(name))
                {
                    return Err(refuse(Problem::Class {
                        word: word.text().to_owned(),
                    }));
                }
                rest = rest.get(1..).unwrap_or_default();
                at_word += 1;
                continue;
            }
            break;
        }
        // The record's own lifetime, then `$TTL`, then the last one a record stated. RFC 1035
        // section 5.1 defines the last of those and RFC 2308 section 4 added `$TTL`, so a file
        // written to either rule reads. Review found the third fallback missing.
        let stated = ttl;
        let place = |at: usize| entry.places.get(at).cloned().unwrap_or_default();
        let lifetime = match (ttl_word, self.every_ttl) {
            (Some(at), _) => Lifetime::Stated(place(at)),
            (None, Some(_)) => Lifetime::Every,
            (None, None) => Lifetime::Last,
        };
        let words = document::Words {
            lifetime,
            after_owner: place(after_owner).start,
            // A SOA names two servers before its serial.
            serial: Some(place(at_word + 3)).filter(|range| !range.is_empty()),
            comment: entry.comment.clone(),
            words_end: entry.words_end,
        };
        let ttl = stated
            .or(self.every_ttl)
            .or(self.last_ttl)
            .ok_or_else(|| refuse(Problem::NoTtl))?;
        // The same for the last lifetime that a record stated.
        if stated.is_some() && !entry.off {
            self.last_ttl = stated;
        }

        let (word, rest) = rest
            .split_first()
            .ok_or_else(|| refuse(Problem::NothingAfterTheOwner))?;
        plain(word, line)?;
        // ANAME has no type number (ADR-068), so its word names it here rather than a type. Its
        // data is one name, the target, and the generic form of RFC 3597 has no number to write.
        if word.text().eq_ignore_ascii_case("ANAME") {
            if entry.off {
                return Err(refuse(Problem::OffAname));
            }
            let target = match rest {
                [first, ..] if generic(first) => {
                    return Err(refuse(Problem::AnameGeneric));
                }
                [target] => name_of(target, origin, line)?,
                _ => return Err(refuse(Problem::AnameWords)),
            };
            if self.records() >= self.files.record_limit {
                return Err(refuse(Problem::TooManyRecords {
                    limit: self.files.record_limit,
                }));
            }
            if self.files.lines && self.file.first_aname.is_none() {
                self.file.first_aname = Some(line);
            }
            let aname = crate::Aname {
                owner: at,
                ttl,
                target,
            };
            self.kept(entry, origin, in_start, words, || {
                Held::Aname(aname.clone())
            });
            self.file.anames.push(aname);
            return Ok(None);
        }
        let rtype = RecordType::parse(word.text()).ok_or_else(|| {
            refuse(Problem::UnknownType {
                word: word.text().to_owned(),
            })
        })?;
        // OPT and the types 128 to 255 are no data of a record, and a signer makes the DNSSEC types
        // of `SIGNED` (ADR-066). Neither is a type that this build lacks, so each refusal names its
        // own reason. The type word decides, so `TYPE46 \# ...` is refused as RRSIG is.
        if not_record_data(rtype) {
            return Err(refuse(Problem::NotRecordData { rtype }));
        }
        if SIGNED.contains(&rtype) {
            return Err(refuse(Problem::SignedType { rtype }));
        }
        if entry.off && rtype == RecordType::SOA {
            return Err(refuse(Problem::OffSoa));
        }
        // A type with no text form here reads from the generic form alone, as its bytes, or as
        // its variant where `dns-proto` decodes the type (ADR-066). Its text form is refused, and
        // the message names the generic form.
        if !HELD.contains(&rtype) && !rest.first().is_some_and(generic) {
            return Err(refuse(Problem::TypeNotHeld { rtype }));
        }

        let rdata =
            RData::from_text(rtype, rest, origin).map_err(|problem| refuse(problem.into()))?;
        // The limit stops the reader here, at the line that passes it, rather than after the
        // whole file is records in memory. A file of any size then costs the text and one
        // entry, which is what review asked for.
        if self.records() >= self.files.record_limit {
            return Err(refuse(Problem::TooManyRecords {
                limit: self.files.record_limit,
            }));
        }
        let record = Record::new(at, Class::IN, ttl, rdata);
        // The document holds a record turned off as an entry of its own, which no change removes,
        // and whose inherited lifetime and the owner below it `apply` keeps.
        let expiry = entry
            .comment
            .as_ref()
            .and_then(|comment| comment.expiry.as_ref());
        if entry.off {
            self.kept(entry, origin, in_start, words, || Held::Off(record.clone()));
            if let Some(comment) = comment {
                self.file.off_comments.push((self.file.off.len(), comment));
            }
            if let Some(expiry) = expiry {
                self.file
                    .off_expiries
                    .push((self.file.off.len(), expiry.time));
            }
            self.file.off.push(record);
            return Ok(None);
        }
        let words = document::Words {
            // A SOA in the generic form has no serial word to change.
            serial: words
                .serial
                .filter(|_| rtype == RecordType::SOA && !rest.first().is_some_and(generic)),
            ..words
        };
        self.kept(entry, origin, in_start, words, || {
            Held::Record(record.clone())
        });
        // The cut refused a mark on an `;off` line, a directive, a SOA and an ANAME, so a mark
        // here is the time of a served record.
        if let Some(mark) = entry
            .comment
            .as_ref()
            .and_then(|comment| comment.mark.as_ref())
        {
            self.file
                .refreshed
                .push((self.file.records.len(), mark.time));
        }
        if let Some(comment) = comment {
            self.file.comments.push((self.file.records.len(), comment));
        }
        // The cut refused an `;expires=` mark on a directive, a SOA and an ANAME (ADR-334).
        if let Some(expiry) = expiry {
            self.file
                .expiries
                .push((self.file.records.len(), expiry.time));
        }
        if self.files.lines {
            self.file.lines.push(line);
        }
        self.file.records.push(record);
        Ok(None)
    }

    /// The records read so far, the ANAME records and the records turned off included, which
    /// count toward the limit of the read together ([`crate::MAX_RECORDS`] for a zone).
    fn records(&self) -> usize {
        self.file.records.len() + self.file.anames.len() + self.file.off.len()
    }

    /// Note what `entry` holds in the document, where there is one and the entry is of its text.
    fn kept(
        &mut self,
        entry: &Entry,
        origin: &Name<'static>,
        in_start: bool,
        words: document::Words,
        held: impl FnOnce() -> Held,
    ) {
        if let Some(document) = self.document.as_mut().filter(|_| in_start) {
            document.push(document::Entry {
                span: entry.span.clone(),
                owner_written: !entry.indented,
                origin: origin.clone(),
                words,
                held: held(),
            });
        }
    }
}

/// The comment of a record in the comment `comment` of the file text `text`: the text after its
/// mark, or after its `;` where it has none, with the blanks at both ends removed (ADR-334 point 1).
/// `None` where only blanks are left. The cut takes a comment only on the line where an entry ends
/// and outside parentheses, so a comment on a line of its own or inside parentheses never comes
/// here.
fn record_comment(text: &str, comment: &Comment) -> Option<crate::RecordComment> {
    let after = match (&comment.mark, &comment.expiry) {
        (_, Some(expiry)) => expiry.span.end,
        (Some(mark), None) => mark.span.end,
        (None, None) => comment.span.start + 1,
    };
    crate::RecordComment::read(text.get(after..comment.span.end)?)
}

/// The start of the `;refreshed=` mark of a time (ADR-156 point 5).
pub(crate) const REFRESHED: &str = ";refreshed=";

/// The start of the `;expires=` mark of an expiry time, which a zone with `record_expiry` reads
/// (ADR-334 point 1).
pub(crate) const EXPIRES: &str = ";expires=";

/// Whether `byte` is a blank of a comment: a space, a tab or a CR. Blanks delimit the words of a
/// comment, and the word of the time of a mark.
pub(crate) fn comment_blank(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r')
}

/// Whether a word of the comment text `text`, a word that blanks delimit, starts `;refreshed=`.
/// After the time of a mark, such a word is a second mark, which the reader refuses. In a comment
/// with no mark, it is comment, and a mark put in front of it would make it a second mark, so
/// [`crate::document::Document::apply`] puts none there. One rule for both (ADR-156).
pub(crate) fn has_a_mark_word(text: &[u8]) -> bool {
    has_word(text, REFRESHED)
}

/// Whether a word of the comment text `text`, a word that blanks delimit, starts with `mark`.
pub(crate) fn has_word(text: &[u8], mark: &str) -> bool {
    text.split(comment_blank)
        .any(|word| word.starts_with(mark.as_bytes()))
}

/// The byte of the comment text `text` where its `;expires=` mark stands, or `None` where it holds
/// none in its place: at the start, where `from` is 0, or right after the blanks at the byte
/// `from` after the time of a `;refreshed=` mark (ADR-334 point 1).
fn expiry_at(text: &[u8], from: usize) -> Option<usize> {
    let rest = text.get(from..)?;
    let at = match from {
        0 => 0,
        _ => from + rest.iter().take_while(|byte| comment_blank(byte)).count(),
    };
    text.get(at..)?
        .starts_with(EXPIRES.as_bytes())
        .then_some(at)
}

/// The `;expires=` mark of the comment `text` of the line where `entry` ends, which starts at byte
/// `start` of its file, where `on` says that the zone has `record_expiry` (ADR-334 point 1). `from`
/// is the byte of `text` after the `;refreshed=` mark and its time, where it opens with one, and 0
/// where it does not. `None` where the comment holds no mark, and always where the key is off.
///
/// The mark is the exact text `;expires=` at the start of the comment, or right after the blanks
/// after the `;refreshed=` mark, and a time of [`crate::civil::moment_of`] up to a blank or the
/// end of the line. It is refused on a directive, a SOA and an ANAME. A comment that opens with a
/// mark holds no later word, a word that blanks delimit, that starts a mark: a second `;expires=`
/// mark, and a `;refreshed=` word after the `;expires=` mark, because that mark comes first. A
/// comment that opens with no mark holds none, and its words are comment, as for `;refreshed=`.
/// So is a `;expires=` inside a later word, such as a URL that holds it.
fn expiry_mark(
    entry: &Entry,
    text: &[u8],
    start: usize,
    from: usize,
    on: bool,
) -> Result<Option<Mark<crate::Expiry>>, Problem> {
    const MARK: &[u8] = EXPIRES.as_bytes();
    if !on {
        return Ok(None);
    }
    let directive = is_directive(entry);
    let word = type_word(entry).filter(|word| !word.quoted());
    let aname = word.is_some_and(|word| word.text().eq_ignore_ascii_case("ANAME"));
    let Some(at) = expiry_at(text, from) else {
        // A `;refreshed=` mark opened the comment, and the caller refused it on a directive and
        // an ANAME.
        return match from > 0 && has_word(text.get(from..).unwrap_or_default(), EXPIRES) {
            true => Err(Problem::ExpiresPlace),
            false => Ok(None),
        };
    };
    if directive {
        return Err(Problem::ExpiresPlace);
    }
    if aname {
        return Err(Problem::ExpiresAname);
    }
    if word.is_some_and(|word| RecordType::parse(word.text()) == Some(RecordType::SOA)) {
        return Err(Problem::ExpiresSoa);
    }
    let after = text.get(at + MARK.len()..).unwrap_or_default();
    let word = after
        .iter()
        .position(comment_blank)
        .map_or(after, |end| after.get(..end).unwrap_or_default());
    let tail = after.get(word.len()..).unwrap_or_default();
    if word.windows(MARK.len()).any(|window| window == MARK) || has_word(tail, EXPIRES) {
        return Err(Problem::ExpiresTwice);
    }
    if has_word(tail, REFRESHED) {
        return Err(Problem::ExpiresBeforeRefreshed);
    }
    let time = core::str::from_utf8(word)
        .ok()
        .and_then(crate::civil::moment_of)
        .and_then(crate::Expiry::new)
        .ok_or_else(|| Problem::ExpiresForm {
            text: String::from_utf8_lossy(word).into_owned(),
        })?;
    let span = start + at..start + at + MARK.len() + word.len();
    Ok(Some(Mark { span, time }))
}

/// Whether the next word of `entry`, the entry the tokenizer is cutting, stands after the type
/// SVCB or HTTPS: the one place that takes a key and a quoted value as one word (RFC 9460
/// Appendix A).
fn takes_paired(entry: Option<&Entry>) -> bool {
    entry.and_then(type_word).is_some_and(|word| {
        !word.quoted()
            && matches!(
                RecordType::parse(word.text()),
                Some(RecordType::SVCB | RecordType::HTTPS)
            )
    })
}

/// Whether `entry` is a directive: a word that starts with `$`, at the start of its line.
fn is_directive(entry: &Entry) -> bool {
    !entry.indented
        && entry
            .words
            .first()
            .is_some_and(|word| word.text().starts_with('$'))
}

/// The word of `entry` in the place of its type, so far as the tokenizer has cut it.
///
/// The type is the first word after the owner that is no lifetime and no class, as the reader of
/// the entry finds it. A directive has no type, and neither has an entry that has not reached it.
fn type_word(entry: &Entry) -> Option<&Word> {
    if is_directive(entry) {
        return None;
    }
    let owner = usize::from(!entry.indented);
    let before = entry.words.get(owner..).unwrap_or_default();
    // One lifetime and one class at most, as the loop of the entry reads them.
    let (mut lifetime, mut class) = (false, false);
    before.iter().find(|word| {
        if word.quoted() {
            return true;
        }
        if !lifetime && is_lifetime(word.text()) {
            lifetime = true;
            return false;
        }
        if !class && is_class(word.text()) {
            class = true;
            return false;
        }
        true
    })
}

/// True for a word in the place of the lifetime: one that starts with a digit, which is seconds or
/// units such as `1h30m`. No class and no type starts with one, so a broken lifetime is refused as
/// a lifetime. The reader of an entry and the tokenizer of SVCB and HTTPS both ask this, so they
/// find the type at the same word.
fn is_lifetime(text: &str) -> bool {
    text.starts_with(|letter: char| letter.is_ascii_digit())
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

/// Whether a word starts the generic form of RFC 3597: `\#`, unquoted.
fn generic(word: &Word) -> bool {
    !word.quoted() && word.text() == r"\#"
}

/// The text of a word that must not be quoted, nor be a key and a quoted value.
fn plain(word: &Word, line: usize) -> Result<&str, Refused> {
    let problem = match (word.quoted(), word.paired()) {
        (true, _) => Problem::QuotedWord,
        (_, true) => Problem::JoinedWords,
        (false, false) => return Ok(word.text()),
    };
    Err(Refused { line, problem })
}

/// One lifetime, in seconds.
fn ttl_of(word: &Word, line: usize) -> Result<Ttl, Refused> {
    let bad = || Refused {
        line,
        problem: Problem::BadTtl {
            word: word.text().to_owned(),
        },
    };
    // Through the reader of `dns-proto`, so the lifetime column, `$TTL` and the timers of the SOA
    // read one form: seconds, or units such as `1h30m`.
    plain(word, line)?;
    text::seconds_of(word)
        .ok()
        .and_then(Ttl::new)
        .ok_or_else(bad)
}

/// One name, absolute already, `@`, or made absolute with the origin, read by the same rules as a
/// name inside the data of a record.
fn name_of(word: &Word, origin: &Name<'static>, line: usize) -> Result<Name<'static>, Refused> {
    text::name_of(word, origin).map_err(|problem| Refused {
        line,
        problem: problem.into(),
    })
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
    /// The byte that starts the current line.
    line_start: usize,
    /// The start of the line of a `(` that came while no entry was open, which starts the span of
    /// the entry that its first word opens. Review found such a `(` left outside the span.
    opened_at: Option<usize>,
    /// The entry being built, handed over the moment its line ends.
    current: Option<Entry>,
    indented: bool,
    /// Whether a blank came before the `(` of `opened_at` on its line.
    blank_before_paren: bool,
    /// Whether this cuts the record of an `;off` line, where no mark is read again.
    nested: bool,
    /// Whether the zone has `record_expiry`, so a comment holds the mark `;expires=` (ADR-334).
    expiry: bool,
    /// The byte after the last word, `(` or `)` that the cut read, where the blanks before a
    /// comment on its line start.
    after_words: usize,
    /// The line of a backslash at the very end of the text that escapes nothing, which [`bare`]
    /// drops. The mark of the end of a text that the reader takes with a warning, and that a new
    /// text is refused for (ADR-173).
    dangling: Option<usize>,
    /// The first line that ends in a backslash right before a CRLF line end, which escapes the CR
    /// (ADR-174), and how many lines end so. A count and no list, so the cut stays bounded on any
    /// text.
    crlf_first: Option<usize>,
    crlf_count: usize,
}

impl<'a> Cut<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            raw: text.as_bytes(),
            pos: 0,
            open: 0,
            line: 1,
            line_start: 0,
            opened_at: None,
            current: None,
            indented: false,
            blank_before_paren: false,
            nested: false,
            expiry: false,
            after_words: 0,
            dangling: None,
            crlf_first: None,
            crlf_count: 0,
        }
    }

    /// This cut, which reads the mark `;expires=` where `on` says that the zone has
    /// `record_expiry`.
    fn with_expiry(self, on: bool) -> Self {
        Self { expiry: on, ..self }
    }

    /// The cut of the record of an `;off` line: `raw` is the text after the mark, to the end of the
    /// line, which is line `line` of the file.
    fn nested(raw: &'a [u8], line: usize) -> Self {
        Self {
            raw,
            pos: 0,
            open: 0,
            line,
            line_start: 0,
            opened_at: None,
            current: None,
            indented: false,
            blank_before_paren: false,
            nested: true,
            expiry: false,
            after_words: 0,
            dangling: None,
            crlf_first: None,
            crlf_count: 0,
        }
    }

    /// The record of the `;off` line at `self.pos`, where the mark stands at the start of the
    /// comment of a line that holds nothing else before it (ADR-069). `None` where no mark is
    /// there, and the comment is a comment.
    fn off_entry(&mut self) -> Result<Option<(Entry, usize)>, Refused> {
        const MARK: &[u8] = b";off ";
        let raw = self.raw;
        let rest = raw.get(self.pos..).unwrap_or_default();
        let alone =
            !self.nested && self.current.is_none() && self.open == 0 && self.opened_at.is_none();
        if !alone || !rest.starts_with(MARK) {
            return Ok(None);
        }
        let end = rest
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(raw.len(), |at| self.pos + at);
        // The line end goes into the cut as on a served line, so a backslash before it is refused
        // there too. The outer cut reads the line end itself after the entry.
        let from = self.pos + MARK.len();
        let body = raw.get(from..(end + 1).min(raw.len())).unwrap_or_default();
        let line = self.line;
        let mut cut = Cut::nested(body, line).with_expiry(self.expiry);
        // Every refusal of the cut is on this one line, the line end that it reads included.
        let on_this_line = |refused: Refused| Refused { line, ..refused };
        let Some(mut entry) = cut.next_entry().map_err(on_this_line)? else {
            return Err(Refused {
                line,
                problem: Problem::OffEmpty,
            });
        };
        // The body ends where the file ends only on a last line with no line end, so a backslash
        // that ends the body there ends the file.
        if cut.dangling.is_some() {
            self.dangling = Some(line);
        }
        // The body holds the line end, so the nested cut sees a CRLF after a backslash too.
        if cut.crlf_count > 0 {
            self.crlf_first.get_or_insert(line);
            self.crlf_count += cut.crlf_count;
        }
        entry.off = true;
        entry.span = self.line_start..end;
        for place in &mut entry.places {
            *place = place.start + from..place.end + from;
        }
        // The cut refused a `;refreshed=` mark on the line, so a comment there is a comment and
        // an `;expires=` mark at most.
        if let Some(comment) = &mut entry.comment {
            comment.span = comment.span.start + from..comment.span.end + from;
            comment.after_words += from;
            if let Some(expiry) = &mut comment.expiry {
                expiry.span = expiry.span.start + from..expiry.span.end + from;
            }
        }
        entry.words_end += from;
        Ok(Some((entry, end)))
    }

    /// Note the comment of the bytes `range`, from its `;` to the end of its line, on the entry
    /// that ends on that line: the entry is open, and no parenthesis is. Read the `;refreshed=`
    /// mark that opens it (ADR-156), and in a zone with `record_expiry` the `;expires=` mark
    /// ([`expiry_mark`], ADR-334 point 1), which an `;off` line takes too.
    ///
    /// The mark is the exact text `;refreshed=` and a time of [`crate::civil::moment_of`], up to a
    /// blank or the end of the line. It stands only in the comment of the line where a record
    /// ends, outside parentheses, once, and never on an `;off` line, a directive, a SOA or an
    /// ANAME. Each of those is refused at the line of the mark. Any other comment, `; refreshed=`
    /// and `;REFRESHED=` among them, is a comment.
    fn comment(&mut self, range: Range<usize>) -> Result<(), Refused> {
        const MARK: &[u8] = REFRESHED.as_bytes();
        let line = self.line;
        let refuse = |problem: Problem| Refused { line, problem };
        let text = self.raw.get(range.clone()).unwrap_or_default();
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        let span = range.start..range.start + text.len();
        let after_words = self.after_words.max(self.line_start);
        let marked = text.starts_with(MARK);
        let expiry = self.expiry;
        if marked && self.nested {
            return Err(refuse(Problem::RefreshedOff));
        }
        let Some(entry) = self.current.as_mut().filter(|_| self.open == 0) else {
            return match (marked, expiry && text.starts_with(EXPIRES.as_bytes())) {
                (true, _) => Err(refuse(Problem::RefreshedPlace)),
                (false, true) => Err(refuse(Problem::ExpiresPlace)),
                (false, false) => Ok(()),
            };
        };
        if !marked {
            let expiry = expiry_mark(entry, text, span.start, 0, expiry).map_err(refuse)?;
            entry.comment = Some(Comment {
                span,
                after_words,
                mark: None,
                expiry,
            });
            return Ok(());
        }
        if is_directive(entry) {
            return Err(refuse(Problem::RefreshedPlace));
        }
        if let Some(word) = type_word(entry).filter(|word| !word.quoted()) {
            if word.text().eq_ignore_ascii_case("ANAME") {
                return Err(refuse(Problem::RefreshedAname));
            }
            if RecordType::parse(word.text()) == Some(RecordType::SOA) {
                return Err(refuse(Problem::RefreshedSoa));
            }
        }
        let after = text.get(MARK.len()..).unwrap_or_default();
        let word = after
            .iter()
            .position(comment_blank)
            .map_or(after, |end| after.get(..end).unwrap_or_default());
        // A second mark stands right after the time, inside the word of the time, or at the start
        // of a later word that blanks delimit. The text inside a later word, such as a URL that
        // holds it, is comment (ADR-156).
        let rest = after.get(word.len()..).unwrap_or_default();
        if word.windows(MARK.len()).any(|window| window == MARK) || has_a_mark_word(rest) {
            return Err(refuse(Problem::RefreshedTwice));
        }
        let time = core::str::from_utf8(word)
            .ok()
            .and_then(crate::civil::moment_of)
            .and_then(crate::Refreshed::new)
            .ok_or_else(|| {
                refuse(Problem::RefreshedForm {
                    text: String::from_utf8_lossy(word).into_owned(),
                })
            })?;
        let mark = Mark {
            span: span.start..span.start + MARK.len() + word.len(),
            time,
        };
        let from = MARK.len() + word.len();
        let expiry = expiry_mark(entry, text, span.start, from, expiry).map_err(refuse)?;
        entry.comment = Some(Comment {
            span,
            after_words,
            mark: Some(mark),
            expiry,
        });
        Ok(())
    }

    /// The next entry, or `None` at the end of the text.
    fn next_entry(&mut self) -> Result<Option<Entry>, Refused> {
        while self.pos < self.raw.len() {
            let byte = *self.raw.get(self.pos).unwrap_or(&b'\n');
            match byte {
                b'\n' => {
                    let words_end = self.after_words.max(self.line_start);
                    self.pos += 1;
                    self.line += 1;
                    self.line_start = self.pos;
                    if self.open == 0 {
                        self.indented = false;
                        self.opened_at = None;
                        if let Some(mut entry) = self.current.take() {
                            // The record of an `;off` line had its own from its cut.
                            if !entry.off {
                                entry.words_end = words_end;
                            }
                            entry.span.end = self.pos;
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
                    if let Some((entry, end)) = self.off_entry()? {
                        // The record of the line is the entry, which the line end hands over.
                        self.current = Some(entry);
                        self.pos = end;
                        continue;
                    }
                    let start = self.pos;
                    while self.pos < self.raw.len() && self.raw.get(self.pos) != Some(&b'\n') {
                        self.pos += 1;
                    }
                    self.comment(start..self.pos)?;
                }
                b'(' => {
                    if self.current.is_none() && self.opened_at.is_none() {
                        self.opened_at = Some(self.line_start);
                        self.blank_before_paren = self.indented;
                    }
                    self.open += 1;
                    self.pos += 1;
                    self.after_words = self.pos;
                }
                b')' => {
                    self.open = self.open.checked_sub(1).ok_or(Refused {
                        line: self.line,
                        problem: Problem::UnmatchedParenthesis,
                    })?;
                    self.pos += 1;
                    self.after_words = self.pos;
                }
                b'"' => {
                    let (bytes, next) = quoted(self.raw, self.pos, self.line)?;
                    let word = word_of(bytes, self.line, |text| Word::new(text, true))?;
                    let at = self.at();
                    let place = self.pos..next;
                    let indent = self.indent();
                    push_word(&mut self.current, at, indent, (word, place))?;
                    self.pos = next;
                    self.after_words = next;
                    separated(self.raw, self.pos, self.line)?;
                }
                _ => {
                    let BareWord {
                        mut bytes,
                        mut next,
                        dangling,
                        escaped_crlf,
                    } = bare(self.raw, self.pos, self.line)?;
                    if dangling {
                        self.dangling = Some(self.line);
                    }
                    if escaped_crlf {
                        self.crlf_first.get_or_insert(self.line);
                        self.crlf_count += 1;
                    }
                    // A bare `key=` and a quoted value right after it are one word, the way RFC
                    // 9460 Appendix A writes a parameter of SVCB and HTTPS: `alpn="h3,h2"`.
                    // Anywhere else the quote is a second word with no space before it, which
                    // `separated` refuses below.
                    let paired = ends_in_equals(&bytes)
                        && self.raw.get(next) == Some(&b'"')
                        && takes_paired(self.current.as_ref());
                    if paired {
                        let (value, after) = quoted(self.raw, next, self.line)?;
                        bytes.extend_from_slice(&value);
                        next = after;
                    }
                    let word = word_of(bytes, self.line, |text| match paired {
                        true => Word::new_paired(text),
                        false => Word::new(text, false),
                    })?;
                    let at = self.at();
                    let place = self.pos..next;
                    let indent = self.indent();
                    push_word(&mut self.current, at, indent, (word, place))?;
                    self.pos = next;
                    self.after_words = next;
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
        let end = self.raw.len();
        let words_end = self.after_words.max(self.line_start);
        Ok(self.current.take().map(|mut entry| {
            if !entry.off {
                entry.words_end = words_end;
            }
            entry.span.end = end;
            entry
        }))
    }

    /// The line where a word that starts an entry is, and the byte that starts the entry: the start
    /// of its line, or of the line of a `(` before it.
    fn at(&self) -> (usize, usize) {
        (self.line, self.opened_at.unwrap_or(self.line_start))
    }

    /// Whether the entry that a word would start takes the owner above, and whether that comes from
    /// a blank after a `(` at the start of its line alone, which a first word that names an owner
    /// overrides.
    fn indent(&self) -> Indent {
        match (
            self.indented,
            self.opened_at.is_some() && !self.blank_before_paren,
        ) {
            (false, _) => Indent::None,
            (true, true) => Indent::AfterParen,
            (true, false) => Indent::Line,
        }
    }
}

/// Whether an entry takes the owner of the entry above it, as the blanks before its first word
/// say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Indent {
    /// No blank before the first word: the first word is the owner.
    None,
    /// A blank at the start of the line of the entry, or of the line of its `(`.
    Line,
    /// A blank only after a `(` that stands at the start of its line. BIND reads the first word
    /// as the owner there, so a first word that can be no lifetime, class or type is the owner.
    /// Before, such an entry was refused. Every other first word takes the owner above, as it
    /// always did, so no file that read before reads in another way (`04-zone-files.md`).
    AfterParen,
}

/// Whether `word`, the first word of an entry, can be no lifetime, class or type, and so names an
/// owner. A quoted word, a key with a value and a directive name none. A word that starts with a
/// digit and reads as no lifetime, such as `1host`, names an owner, as BIND reads it.
///
/// The type words are [`TYPE_WORDS`], frozen, rather than what `dns-proto` reads today. A type that
/// `dns-proto` learns to name later must not turn an owner of a file that loads into a type.
fn names_an_owner(word: &Word) -> bool {
    let text = word.text();
    let lifetime = text::seconds_of(word).ok().and_then(Ttl::new).is_some();
    !word.quoted()
        && !word.paired()
        && !text.starts_with('$')
        && !lifetime
        && !is_class(text)
        && !is_type_word(text)
}

/// The type words that `RecordType::parse` read when the rule of [`names_an_owner`] came in, at
/// 9d9f03d, in any case, and ANAME, which this server reads as a type. Frozen, so that a name that
/// `dns-proto` adds later stays an owner where this reader read it as one.
/// `the_type_words_are_frozen` fails where `dns-proto` names a type that this list lacks.
const TYPE_WORDS: [&str; 42] = [
    "A",
    "NS",
    "MD",
    "MF",
    "CNAME",
    "MB",
    "MG",
    "MR",
    "HINFO",
    "MINFO",
    "SOA",
    "PTR",
    "MX",
    "TXT",
    "RP",
    "AAAA",
    "SRV",
    "NAPTR",
    "DNAME",
    "OPT",
    "APL",
    "DS",
    "SSHFP",
    "RRSIG",
    "NSEC",
    "DNSKEY",
    "DHCID",
    "NSEC3",
    "NSEC3PARAM",
    "TLSA",
    "SVCB",
    "HTTPS",
    "TKEY",
    "TSIG",
    "IXFR",
    "AXFR",
    "MAILB",
    "MAILA",
    "ANY",
    "URI",
    "CAA",
    "ANAME",
];

/// Whether `text` is a word of [`TYPE_WORDS`] in any case, or `TYPE` and a number of 16 bits, the
/// form of RFC 3597 section 5, as `RecordType::parse` read it at 9d9f03d.
fn is_type_word(text: &str) -> bool {
    if TYPE_WORDS
        .iter()
        .any(|name| text.eq_ignore_ascii_case(name))
    {
        return true;
    }
    let Some((head, digits)) = text.split_at_checked(4) else {
        return false;
    };
    head.eq_ignore_ascii_case("TYPE")
        && !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && digits.parse::<u16>().is_ok()
}

/// The bytes of a word as text, which `make` turns into the word.
fn word_of(
    bytes: Vec<u8>,
    line: usize,
    make: impl FnOnce(String) -> Word,
) -> Result<Word, Refused> {
    String::from_utf8(bytes).map(make).map_err(|_| Refused {
        line,
        problem: Problem::NotText,
    })
}

/// Whether a bare word ends in an `=` that no backslash escapes: an even count of backslashes
/// stands before it, each pair of them one escaped backslash.
fn ends_in_equals(bytes: &[u8]) -> bool {
    let Some((b'=', before)) = bytes.split_last() else {
        return false;
    };
    let escapes = before
        .iter()
        .rev()
        .take_while(|&&byte| byte == b'\\')
        .count();
    escapes % 2 == 0
}

/// Add one word to the entry being built, starting the entry where there is none.
fn push_word(
    current: &mut Option<Entry>,
    (line, start): (usize, usize),
    indent: Indent,
    (word, place): (Word, Range<usize>),
) -> Result<(), Refused> {
    let entry = current.get_or_insert_with(|| Entry {
        line,
        span: start..start,
        indented: match indent {
            Indent::None => false,
            Indent::Line => true,
            Indent::AfterParen => !names_an_owner(&word),
        },
        off: false,
        words: Vec::new(),
        places: Vec::new(),
        comment: None,
        words_end: start,
    });
    if entry.words.len() >= MAX_WORDS {
        return Err(Refused {
            line,
            problem: Problem::TooManyWords { limit: MAX_WORDS },
        });
    }
    entry.words.push(word);
    entry.places.push(place);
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

/// One unquoted word, as [`bare`] cuts it.
struct BareWord {
    /// The bytes of the word, with its escapes left as they are written.
    bytes: Vec<u8>,
    /// The byte after the word.
    next: usize,
    /// Whether the text ends right after a backslash of the word that escapes nothing, which the
    /// word leaves out, as every build did (ADR-173).
    dangling: bool,
    /// Whether the word ends in a backslash right before a CRLF line end, which escapes the CR. The
    /// word keeps the CR, as every build did (ADR-174).
    escaped_crlf: bool,
}

/// One unquoted word, with its escapes left as they are written.
fn bare(raw: &[u8], mut pos: usize, line: usize) -> Result<BareWord, Refused> {
    let mut out = Vec::new();
    let mut escaped_crlf = false;
    while let Some(&byte) = raw.get(pos) {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'(' | b')' | b'"' => break,
            b'\\' => {
                pos += 1;
                let Some(&escaped) = raw.get(pos) else {
                    return Ok(BareWord {
                        bytes: out,
                        next: pos,
                        dangling: true,
                        escaped_crlf: false,
                    });
                };
                // A word does not carry the line end, escaped or not. Review found this arm
                // taking the next byte whatever it was, the same as the quoted arm did, so an
                // unquoted word ran into the next line and the line count stayed behind.
                if escaped == b'\n' {
                    return Err(Refused {
                        line,
                        problem: Problem::EscapedLineEnd,
                    });
                }
                // A CR with an LF right after it is the CR of a CRLF line end, and the LF ends the
                // word. The word keeps the CR, as every build read it, and the cut marks it
                // (ADR-174). A CR before any other byte is a blank that the backslash escapes.
                escaped_crlf = escaped == b'\r' && raw.get(pos + 1) == Some(&b'\n');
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
    Ok(BareWord {
        bytes: out,
        next: pos,
        dangling: false,
        escaped_crlf,
    })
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
    use dns_proto::{Soa, TxtData};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap_or_else(|| panic!("a name this test wrote: {text}"))
    }

    fn records(text: &str) -> Result<Vec<Record<'static>>, Refused> {
        read(text, &name("home.arpa")).map(|file| file.records)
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

    /// The file of `text` after a `$TTL` line, read against `home.arpa`.
    fn file_of(text: &str) -> Result<File, Refused> {
        read(&format!("$TTL 300\n{text}\n"), &name("home.arpa"))
    }

    /// A line whose comment starts with the exact mark `;off ` and holds nothing before it is a
    /// record turned off (ADR-069), also with blanks before the mark. Every other comment is a
    /// comment: after a record, with another case, without the space, or with a space inside.
    #[test]
    fn an_off_line_is_a_record_turned_off() {
        let file = file_of(
            "nas IN A 192.168.1.10\n\
             ;off www IN A 192.0.2.1\n\
             \t ;off old 60 IN TXT \"a ; b\"\n\
             nas IN A 192.168.1.11 ;off x IN A 192.0.2.2\n\
             ; off y IN A 192.0.2.3\n\
             ;OFF z IN A 192.0.2.4\n\
             ;offw IN A 192.0.2.5\n\
             ;off\n",
        )
        .expect("a file with records turned off");
        let off: Vec<(String, RecordType, u32)> = file
            .off
            .iter()
            .map(|record| {
                (
                    record.name.to_string(),
                    record.record_type(),
                    record.ttl.seconds(),
                )
            })
            .collect();
        assert_eq!(
            off,
            [
                (String::from("www.home.arpa."), RecordType::A, 300),
                (String::from("old.home.arpa."), RecordType::TXT, 60),
            ]
        );
        assert_eq!(file.records.len(), 2, "{:?}", file.records);
        let RData::Txt(text) = &file.off[1].rdata else {
            panic!("a TXT record");
        };
        assert_eq!(text, &TxtData::new(b"\x05a ; b").expect("a text"));
    }

    /// A record turned off leaves the last lifetime a record stated as it was, as a reader that
    /// reads the mark as a comment leaves it. The owner in force is the same, and the test of an
    /// included file holds it, because a line that takes it cannot follow an `;off` line.
    #[test]
    fn an_off_record_leaves_the_lifetime_as_it_was() {
        let file = read(
            "@ 60 IN SOA ns admin ( 1 3600 600 604800 300 )\n\
             a IN A 192.0.2.1\n\
             ;off b 999 IN A 192.0.2.2\n\
             c IN A 192.0.2.3\n\
             \x20 IN A 192.0.2.4\n",
            &name("home.arpa"),
        )
        .expect("a file");
        let seen: Vec<(String, u32)> = file
            .records
            .iter()
            .map(|record| (record.name.to_string(), record.ttl.seconds()))
            .collect();
        assert_eq!(
            seen,
            [
                (String::from("home.arpa."), 60),
                (String::from("a.home.arpa."), 60),
                (String::from("c.home.arpa."), 60),
                (String::from("c.home.arpa."), 60),
            ]
        );
    }

    /// The line after a record turned off names its owner: a line that starts with a blank would
    /// take the owner of the line above the mark, and not the one it seems to. A directive or a
    /// comment between them does not end the rule, and a record does.
    #[test]
    fn the_line_after_an_off_record_names_its_owner() {
        for between in ["", "; a note\n", "$ORIGIN home.arpa.\n", "\n"] {
            let refused = file_of(&format!(
                "a IN A 192.0.2.1\n;off b IN A 192.0.2.2\n{between}  IN A 192.0.2.3"
            ))
            .expect_err("a line that takes an owner");
            assert_eq!(refused.problem, Problem::OwnerAfterOff, "{between:?}");
        }
        let file = file_of("a IN A 192.0.2.1\n;off b IN A 192.0.2.2\nc IN A 192.0.2.3\n  IN TXT x")
            .expect("a record between");
        assert_eq!(file.records.len(), 3);
    }

    /// An `;off` line that holds no record is refused, with its line: nothing after the mark, a
    /// record with no owner, a directive, an ANAME, a SOA in either form, a parenthesis with no
    /// partner on the line, a backslash before the line end as on a served line, and a record that
    /// does not read.
    #[test]
    fn an_off_line_that_is_no_record_is_refused() {
        for (line, problem) in [
            (";off ", Problem::OffEmpty),
            (";off ;off www IN A 192.0.2.1", Problem::OffEmpty),
            (";off  IN A 192.0.2.1", Problem::OffWithoutOwner),
            (";off $TTL 60", Problem::OffDirective),
            (";off www IN ANAME lb.example.net.", Problem::OffAname),
            (";off www IN A ( 192.0.2.1", Problem::UnmatchedParenthesis),
            (
                ";off www IN A ( 192.0.2.1 ;)",
                Problem::UnmatchedParenthesis,
            ),
            (";off www IN TXT a\\", Problem::EscapedLineEnd),
            (
                ";off @ IN SOA ns admin 2 3600 600 604800 300",
                Problem::OffSoa,
            ),
            (
                ";off @ IN TYPE6 \\# 31 026E7300 0561646D696E00 00000002 00000E10 00000258 \
                 00093A80 0000012C",
                Problem::OffSoa,
            ),
            (
                ";off www IN WHATEVER 1",
                Problem::UnknownType {
                    word: String::from("WHATEVER"),
                },
            ),
            (
                ";off www IN RRSIG A 8 2 300 1 2 3 example.org. AAAA",
                Problem::SignedType {
                    rtype: RecordType::RRSIG,
                },
            ),
        ] {
            let refused = file_of(&format!("nas IN A 192.168.1.10\n{line}")).expect_err(line);
            assert_eq!((refused.line, &refused.problem), (3, &problem), "{line}");
        }
        let refused = file_of("nas IN A 192.168.1.10\n;off www IN A 300.1.1.1").expect_err("data");
        assert_eq!(refused.line, 3, "{refused}");
    }

    /// A time that the mark tests write, 2026-10-21T12:00:00Z, and its seconds since 1970.
    const MARKED: &str = "2026-10-21T12:00:00Z";
    const MARKED_AT: u64 = 1_792_584_000;

    fn at(seconds: u64) -> crate::Refreshed {
        crate::Refreshed::new(seconds).unwrap()
    }

    /// The records of `text` with no mark, and the place and time of each mark, for a text after
    /// a `$TTL` line.
    fn marks(text: &str) -> (Vec<Record<'static>>, Vec<(usize, crate::Refreshed)>) {
        let file = file_of(text).unwrap_or_else(|refused| panic!("{text:?}: {refused}"));
        (file.records, file.refreshed)
    }

    /// A comment that opens with `;refreshed=` and a time of the one form gives its record that
    /// time, wherever the line where the record ends holds it: after a blank or none, after a
    /// tab, before the rest of the comment, after a `)`, on an indented line, before CRLF and at
    /// the end of a text with no line end. The records are those of the text without the mark
    /// (ADR-156).
    #[test]
    fn a_refreshed_mark_gives_its_record_a_time() {
        let mark = format!(";refreshed={MARKED}");
        for (text, plain) in [
            (
                format!("nas IN A 192.168.1.10 {mark}"),
                "nas IN A 192.168.1.10",
            ),
            (
                format!("nas IN A 192.168.1.10{mark}"),
                "nas IN A 192.168.1.10",
            ),
            (
                format!("nas IN A 192.168.1.10\t{mark}\t"),
                "nas IN A 192.168.1.10",
            ),
            (
                format!("nas IN A 192.168.1.10 {mark} dhcp lease ; refreshed=x"),
                "nas IN A 192.168.1.10",
            ),
            (
                format!("nas IN A 192.168.1.10 {mark}\r"),
                "nas IN A 192.168.1.10",
            ),
            (
                format!("nas IN TXT ( \"a\" ; first\n \"b\" ) {mark}"),
                "nas IN TXT ( \"a\"\n \"b\" )",
            ),
            (
                format!("nas IN A 192.168.1.10\n  IN AAAA 2001:db8::1 {mark}"),
                "nas IN A 192.168.1.10\n  IN AAAA 2001:db8::1",
            ),
        ] {
            let (records, refreshed) = marks(&text);
            let (plain_records, none) = marks(plain);
            assert_eq!(records, plain_records, "{text:?}");
            assert!(none.is_empty(), "{plain:?}");
            assert_eq!(
                refreshed,
                vec![(records.len() - 1, at(MARKED_AT))],
                "{text:?}"
            );
        }
        // No line end after the mark, at the end of the text.
        let file = read(
            &format!("$TTL 300\nnas IN A 192.168.1.10 {mark}"),
            &name("home.arpa"),
        )
        .unwrap();
        assert_eq!(file.refreshed, vec![(0, at(MARKED_AT))]);
        // The first and the last moment that the form writes, and a leap day.
        for (time, seconds) in [
            ("1970-01-01T00:00:01Z", 1),
            ("2024-02-29T23:59:59Z", 1_709_251_199),
            ("9999-12-31T23:59:59Z", 253_402_300_799),
        ] {
            let (_, refreshed) = marks(&format!("nas IN A 192.168.1.10 ;refreshed={time}"));
            assert_eq!(refreshed, vec![(0, at(seconds))], "{time}");
        }
        // Each mark names the record of its own entry, in the order of the text.
        let (_, refreshed) = marks(&format!(
            "a IN A 192.0.2.1 {mark}\nb IN A 192.0.2.2 ; no mark\nc IN A 192.0.2.3 \
             ;refreshed=1970-01-01T00:00:01Z"
        ));
        assert_eq!(refreshed, vec![(0, at(MARKED_AT)), (2, at(1))]);
    }

    /// A mark in an included file names the place of its record among the records of every file.
    #[test]
    fn a_mark_in_an_included_file_names_its_record() {
        let file = with_files(
            "$TTL 300\na IN A 192.0.2.1\n$INCLUDE b.zone\nc IN A 192.0.2.3 \
             ;refreshed=1970-01-01T00:00:01Z\n",
            &[(
                "b.zone",
                "b IN A 192.0.2.2 ;refreshed=2026-10-21T12:00:00Z\n",
            )],
        )
        .unwrap();
        assert_eq!(file.refreshed, vec![(1, at(MARKED_AT)), (2, at(1))]);
    }

    /// Only the exact text `;refreshed=` at the start of a comment is a mark. A comment with a
    /// space, in another case, with no `=`, or with the text later in it is a comment, on a line
    /// of its own as after a record.
    #[test]
    fn a_comment_that_is_no_mark_is_a_comment() {
        for comment in [
            "; refreshed=junk",
            ";REFRESHED=junk",
            ";Refreshed=2026-10-21T12:00:00Z",
            ";refreshed",
            ";refreshedjunk",
            ";;refreshed=junk",
            "; note ;refreshed=junk",
        ] {
            for text in [
                format!("nas IN A 192.168.1.10 {comment}"),
                format!("{comment}\nnas IN A 192.168.1.10"),
            ] {
                let (records, refreshed) = marks(&text);
                assert_eq!(records.len(), 1, "{text:?}");
                assert!(refreshed.is_empty(), "{text:?}");
            }
        }
    }

    /// A comment that opens with a mark and holds a second `;refreshed=` right after the time, or
    /// at the start of a later word after a blank, a tab or other words, is refused at its line,
    /// also before CRLF and at the end of a text with no line end. A record has one time. The text
    /// inside a later word is comment: after other letters, after a backslash, or in a URL.
    #[test]
    fn a_second_mark_is_refused() {
        let mark = format!(";refreshed={MARKED}");
        for comment in [
            format!("{mark}{mark}"),
            format!("{mark} {mark}"),
            format!("{mark}\t{mark}"),
            format!("{mark} dhcp lease {mark}"),
            format!("{mark} dhcp lease ;refreshed=x"),
            format!("{mark} {mark}\r"),
            String::from(";refreshed=;refreshed=x"),
        ] {
            let text = format!("nas IN A 192.168.1.10\nwww IN A 192.0.2.1 {comment}");
            let refused = file_of(&text).expect_err(&comment);
            assert_eq!(
                (refused.line, refused.problem),
                (3, Problem::RefreshedTwice),
                "{comment:?}"
            );
            let refused =
                read(&format!("$TTL 300\n{text}"), &name("home.arpa")).expect_err("no line end");
            assert_eq!(refused.problem, Problem::RefreshedTwice, "{comment:?}");
        }
        for comment in [
            format!("{mark} note;refreshed=x"),
            format!("{mark} \\;refreshed=x"),
            format!("{mark} see https://example.net/a;refreshed=b"),
            format!("{mark} see a;refreshed=b;refreshed=c"),
        ] {
            let (_, refreshed) = marks(&format!("www IN A 192.0.2.1 {comment}"));
            assert_eq!(refreshed, vec![(0, at(MARKED_AT))], "{comment:?}");
        }
    }

    /// A mark whose time is not of the one form is refused at its line, with the word after the
    /// `=`: no time, a time with no `Z`, an offset, a fraction, a lowercase letter, a blank inside,
    /// a word after the time with no blank, a time of 0 or before it, a day that the month lacks,
    /// and an hour, a minute or a second out of range.
    #[test]
    fn a_mark_that_does_not_read_is_refused() {
        for (time, word) in [
            ("", ""),
            ("2026-10-21T12:00:00", "2026-10-21T12:00:00"),
            ("2026-10-21T12:00:00+00:00", "2026-10-21T12:00:00+00:00"),
            ("2026-10-21T12:00:00.5Z", "2026-10-21T12:00:00.5Z"),
            ("2026-10-21t12:00:00z", "2026-10-21t12:00:00z"),
            ("2026-10-21 12:00:00Z", "2026-10-21"),
            ("2026-10-21T12:00:00Zjunk", "2026-10-21T12:00:00Zjunk"),
            ("1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z"),
            ("1969-12-31T23:59:59Z", "1969-12-31T23:59:59Z"),
            ("2025-02-29T00:00:00Z", "2025-02-29T00:00:00Z"),
            ("2026-04-31T00:00:00Z", "2026-04-31T00:00:00Z"),
            ("2026-06-31T00:00:00Z", "2026-06-31T00:00:00Z"),
            ("2026-09-31T00:00:00Z", "2026-09-31T00:00:00Z"),
            ("2026-11-31T00:00:00Z", "2026-11-31T00:00:00Z"),
            ("2026-13-01T00:00:00Z", "2026-13-01T00:00:00Z"),
            ("2026-10-21T24:00:00Z", "2026-10-21T24:00:00Z"),
            ("2026-10-21T23:60:00Z", "2026-10-21T23:60:00Z"),
            ("2026-10-21T23:59:60Z", "2026-10-21T23:59:60Z"),
            ("+026-10-21T12:00:00Z", "+026-10-21T12:00:00Z"),
            ("２026-10-21T12:00:00Z", "２026-10-21T12:00:00Z"),
        ] {
            let text = format!("nas IN A 192.168.1.10\nwww IN A 192.0.2.1 ;refreshed={time}");
            let refused = file_of(&text).expect_err(time);
            assert_eq!(
                (refused.line, refused.problem),
                (
                    3,
                    Problem::RefreshedForm {
                        text: word.to_owned()
                    }
                ),
                "{time:?}"
            );
        }
    }

    /// A mark stands only in the comment of the line where a record ends. A mark on a line of its
    /// own, on a line inside parentheses or on a directive is refused at the line of the mark, and
    /// so is a mark on an `;off` line, on a SOA in either form and on an ANAME. An ANAME has no
    /// record on the wire, and an ANAME line with a mark that read before as a comment is refused
    /// now (ADR-156).
    #[test]
    fn a_mark_where_no_record_ends_is_refused() {
        let mark = format!(";refreshed={MARKED}");
        for (text, line, problem) in [
            (
                format!("{mark}\nnas IN A 192.168.1.10"),
                2,
                Problem::RefreshedPlace,
            ),
            (format!("  {mark}"), 2, Problem::RefreshedPlace),
            (
                format!("nas IN A 192.168.1.10\n\n{mark}"),
                4,
                Problem::RefreshedPlace,
            ),
            (
                format!("nas IN TXT ( \"a\" {mark}\n \"b\" )"),
                2,
                Problem::RefreshedPlace,
            ),
            (
                format!("nas IN TXT (\n {mark}\n \"a\" )"),
                3,
                Problem::RefreshedPlace,
            ),
            (format!("( ) {mark}"), 2, Problem::RefreshedPlace),
            (format!("$TTL 60 {mark}"), 2, Problem::RefreshedPlace),
            (
                format!("$ORIGIN home.arpa. {mark}"),
                2,
                Problem::RefreshedPlace,
            ),
            (
                format!("nas IN A 192.168.1.10\n;off www IN A 192.0.2.1 {mark}"),
                3,
                Problem::RefreshedOff,
            ),
            (
                format!("nas IN A 192.168.1.10\n;off {mark}"),
                3,
                Problem::RefreshedOff,
            ),
            (
                format!("@ IN SOA ns admin 1 3600 600 604800 300 {mark}"),
                2,
                Problem::RefreshedSoa,
            ),
            (
                format!("@ IN SOA ns admin (\n 1 3600 600 604800 300\n ) {mark}"),
                4,
                Problem::RefreshedSoa,
            ),
            (
                format!(
                    "@ 300 IN TYPE6 \\# 31 026E7300 0561646D696E00 00000002 00000E10 00000258 \
                     00093A80 0000012C {mark}"
                ),
                2,
                Problem::RefreshedSoa,
            ),
            (
                format!("www IN aname lb.example.net. {mark}"),
                2,
                Problem::RefreshedAname,
            ),
        ] {
            let refused = file_of(&text).expect_err(&text);
            assert_eq!((refused.line, refused.problem), (line, problem), "{text:?}");
        }
        // A mark that is no time on a line where no mark goes is refused for its place.
        let refused = file_of(";refreshed=junk").expect_err("a mark alone");
        assert_eq!(refused.problem, Problem::RefreshedPlace);
        // The same ANAME with a comment that is no mark reads, as it did before.
        let file =
            file_of("www IN ANAME lb.example.net. ; refreshed=2026-10-21T12:00:00Z").unwrap();
        assert_eq!(file.anames.len(), 1);
    }

    /// A record turned off counts toward [`crate::MAX_RECORDS`] with the records of the file.
    #[test]
    fn an_off_record_counts_toward_the_limit() {
        let mut text = String::new();
        for step in 0..crate::MAX_RECORDS - 1 {
            text.push_str(&format!("h{step} IN A 192.0.2.1\n"));
        }
        text.push_str(";off last IN A 192.0.2.2\n");
        let file = file_of(&text).expect("the limit itself");
        assert_eq!(file.records.len() + file.off.len(), crate::MAX_RECORDS);
        text.push_str(";off past IN A 192.0.2.3\n");
        let refused = file_of(&text).expect_err("one past the limit");
        assert_eq!(
            refused.problem,
            Problem::TooManyRecords {
                limit: crate::MAX_RECORDS
            }
        );
    }

    /// An `;off` line reads in a file that an `$INCLUDE` names, as in the start. The rule of the
    /// line after an `;off` line reaches into the included file, whose first line comes next, so
    /// a first line there that takes the owner above is refused. Review found it read.
    #[test]
    fn an_off_line_reads_in_an_included_file() {
        let start = "$TTL 300\nnas IN A 192.168.1.10\n;off b IN A 192.0.2.2\n$INCLUDE hosts.zone\n";
        let mut files = Files::one(start);
        files.insert(
            "hosts.zone",
            "; the printers\n  IN TXT inherited\n;off printer IN A 192.168.1.20\n",
        );
        let refused = read_files(&files, &name("home.arpa")).expect_err("an inherited owner");
        assert_eq!(refused.file, "hosts.zone");
        assert_eq!(
            (refused.refused.line, refused.refused.problem),
            (2, Problem::OwnerAfterOff)
        );

        files.insert(
            "hosts.zone",
            "printer IN TXT named\n  IN TXT inherited\n;off printer IN A 192.168.1.20\n",
        );
        let file = read_files(&files, &name("home.arpa")).expect("two files");
        let off: Vec<Name<'static>> = file.off.iter().map(|record| record.name.clone()).collect();
        assert_eq!(off, [name("b.home.arpa"), name("printer.home.arpa")]);
    }

    /// An ANAME reads apart from the records, with its owner, its lifetime and a target read
    /// against the origin. The type word reads in any case, as every type word does.
    #[test]
    fn an_aname_reads_apart_from_the_records() {
        let file = read(
            "$TTL 300\n@ IN ANAME lb.example.net.\nwww 60 aname web\nnas IN A 192.168.1.10\n",
            &name("home.arpa"),
        )
        .expect("a file with ANAME records");
        assert_eq!(file.records.len(), 1);
        assert_eq!(
            file.anames,
            vec![
                crate::Aname {
                    owner: name("home.arpa"),
                    ttl: Ttl::new(300).expect("a lifetime"),
                    target: name("lb.example.net"),
                },
                crate::Aname {
                    owner: name("www.home.arpa"),
                    ttl: Ttl::new(60).expect("a lifetime"),
                    target: name("web.home.arpa"),
                },
            ]
        );
    }

    /// ANAME has no type number, so the generic form cannot hold it. An ANAME with no target or
    /// with two is refused, and so is a target that is not a name.
    #[test]
    fn an_aname_that_is_not_one_name_is_refused() {
        assert_eq!(
            refusal(r"@ IN ANAME \# 4 C0A8010A").problem,
            Problem::AnameGeneric
        );
        for text in ["@ IN ANAME", "@ IN ANAME lb.example.net. lb2.example.net."] {
            assert_eq!(refusal(text).problem, Problem::AnameWords, "{text}");
        }
        assert_eq!(refusal(r#"@ IN ANAME "a b""#).line, 2);
    }

    /// A type this build holds reads from the generic form of RFC 3597 as well, and is that type
    /// (ADR-066). A type it does not hold is refused by its name in either form.
    #[test]
    fn a_held_type_reads_from_the_generic_form() {
        assert_eq!(
            one(r"nas IN A \# 4 C0A8010A").rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 10))
        );
        assert_eq!(
            one(r"files IN TYPE5 \# 15 036E617304686F6D65046172706100").rdata,
            RData::Cname(name("nas.home.arpa"))
        );
        assert_eq!(
            refusal(r"nas IN NSEC \# 1 00").problem,
            Problem::SignedType {
                rtype: RecordType::NSEC
            }
        );
        assert_eq!(
            refusal(r"nas IN A \# 4 C0A801").problem,
            Problem::GenericLength {
                declared: 4,
                found: 3
            }
        );
        let refused = refusal(r"old IN DNAME \# 4 01610000");
        assert!(
            matches!(refused.problem, Problem::NotItsType { .. }),
            "{refused}"
        );
    }

    /// A NAPTR that breaks a rule of RFC 3403 is refused, and the message names the rule.
    #[test]
    fn a_naptr_that_breaks_a_rule_is_refused() {
        let refused = refusal(r#"sip IN NAPTR 100 10 "u" "E2U+sip" "!^.*$!x!" sip.example."#);
        assert_eq!(
            refused.problem,
            Problem::BreaksRule {
                rtype: RecordType::NAPTR,
                rule: "a regular expression and a replacement exclude each other"
            }
        );
        assert!(
            refused.to_string().contains("exclude each other"),
            "{refused}"
        );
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

    /// The cases of `differential/layouts/cases.py`, by name and in its order: one AAAA record in
    /// an entry that opens with `(`, after the head and the record `above`.
    fn paren_cases() -> Vec<(String, String)> {
        let after = [
            ("none", ""),
            ("blank", " "),
            ("tab", "\t"),
            ("comment", " ; c"),
            ("tight-comment", "; c"),
        ];
        let next = [
            ("indent", " IN AAAA 2001:db8::2 )"),
            ("owner", "www IN AAAA 2001:db8::2 )"),
            ("class", "IN AAAA 2001:db8::2 )"),
            ("lifetime", "60 IN AAAA 2001:db8::2 )"),
            ("type", "AAAA 2001:db8::2 )"),
            ("indented-owner", " www IN AAAA 2001:db8::2 )"),
            ("digit-owner", "1host IN AAAA 2001:db8::2 )"),
        ];
        let inline = [
            ("inline-owner", "( www IN AAAA 2001:db8::2 )"),
            ("inline-tight-owner", "(www IN AAAA 2001:db8::2 )"),
            ("inline-class", "( IN AAAA 2001:db8::2 )"),
            ("inline-lifetime", "( 60 IN AAAA 2001:db8::2 )"),
            ("indented-inline-owner", " ( www IN AAAA 2001:db8::2 )"),
            ("inline-digit-owner", "( 1host IN AAAA 2001:db8::2 )"),
        ];
        let extra = [
            ("extra-spf", "spf IN AAAA 2001:db8::2 )"),
            ("extra-afsdb", "afsdb IN AAAA 2001:db8::2 )"),
            ("extra-big-number", "4294967296 IN AAAA 2001:db8::2 )"),
        ];
        let head = [
            "$TTL 300",
            "@ IN SOA ns admin 1 3600 600 604800 300",
            "@ IN NS ns.example.org.",
            "above IN A 192.0.2.1",
        ];
        let file = |lines: &[&str], eol: &str| {
            let all: Vec<&str> = head.iter().copied().chain(lines.iter().copied()).collect();
            all.join(eol) + eol
        };
        let mut cases = Vec::new();
        for (place, paren) in [("alone", "("), ("indented", " (")] {
            for (name, rest) in after {
                for (start, line) in next {
                    let opening = format!("{paren}{rest}");
                    let text = file(&[&opening, line], "\n");
                    cases.push((format!("{place}-{name}-{start}"), text));
                }
            }
        }
        for (name, line) in inline {
            cases.push((String::from(name), file(&[line], "\n")));
        }
        for (name, line) in extra {
            cases.push((String::from(name), file(&["( ", line], "\n")));
        }
        for (place, paren) in [("alone", "("), ("indented", " (")] {
            for (start, line) in next {
                cases.push((
                    format!("crlf-{place}-{start}"),
                    file(&[paren, line], "\r\n"),
                ));
            }
        }
        cases
    }

    /// What a case of the probe reads into: the owner of its AAAA record, or the refusal.
    #[derive(Debug, Clone, Copy)]
    enum Decided {
        Owner(&'static str),
        Refusal(&'static str),
    }
    use Decided::{Owner, Refusal};

    /// Every case of the probe of a `(` that opens an entry reads as the table says. The table is
    /// written from two runs of `differential/layouts.sh` against BIND 9.20, on the reader of
    /// 9d9f03d and on this one.
    ///
    /// A read row is the owner that the reader of 9d9f03d gave the AAAA record, where it read the
    /// case. It is BIND's owner where that reader refused the case and BIND read it: a written
    /// owner after a `(` at the start of its line with a blank after it or an indent before the
    /// owner, a first word that starts with a digit and is no lifetime, and a type name of other
    /// servers. And `above` keeps its A record. A refused row is a case that both refuse, with the
    /// message that the reader of 9d9f03d gave.
    #[test]
    fn a_paren_that_opens_an_entry_reads_as_the_probe_decided() {
        let decided: [(&str, Decided); 93] = [
            ("alone-none-indent", Owner("above")),
            ("alone-none-owner", Owner("www")),
            ("alone-none-class", Owner("in")),
            ("alone-none-lifetime", Owner("60")),
            (
                "alone-none-type",
                Refusal(
                    "line 6: 2001:db8::2 is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
                ),
            ),
            ("alone-none-indented-owner", Owner("www")),
            ("alone-none-digit-owner", Owner("1host")),
            ("alone-blank-indent", Owner("above")),
            ("alone-blank-owner", Owner("www")),
            ("alone-blank-class", Owner("above")),
            ("alone-blank-lifetime", Owner("above")),
            ("alone-blank-type", Owner("above")),
            ("alone-blank-indented-owner", Owner("www")),
            ("alone-blank-digit-owner", Owner("1host")),
            ("alone-tab-indent", Owner("above")),
            ("alone-tab-owner", Owner("www")),
            ("alone-tab-class", Owner("above")),
            ("alone-tab-lifetime", Owner("above")),
            ("alone-tab-type", Owner("above")),
            ("alone-tab-indented-owner", Owner("www")),
            ("alone-tab-digit-owner", Owner("1host")),
            ("alone-comment-indent", Owner("above")),
            ("alone-comment-owner", Owner("www")),
            ("alone-comment-class", Owner("above")),
            ("alone-comment-lifetime", Owner("above")),
            ("alone-comment-type", Owner("above")),
            ("alone-comment-indented-owner", Owner("www")),
            ("alone-comment-digit-owner", Owner("1host")),
            ("alone-tight-comment-indent", Owner("above")),
            ("alone-tight-comment-owner", Owner("www")),
            ("alone-tight-comment-class", Owner("in")),
            ("alone-tight-comment-lifetime", Owner("60")),
            (
                "alone-tight-comment-type",
                Refusal(
                    "line 6: 2001:db8::2 is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
                ),
            ),
            ("alone-tight-comment-indented-owner", Owner("www")),
            ("alone-tight-comment-digit-owner", Owner("1host")),
            ("indented-none-indent", Owner("above")),
            (
                "indented-none-owner",
                Refusal("line 6: www is not a record type"),
            ),
            ("indented-none-class", Owner("above")),
            ("indented-none-lifetime", Owner("above")),
            ("indented-none-type", Owner("above")),
            (
                "indented-none-indented-owner",
                Refusal("line 6: www is not a record type"),
            ),
            (
                "indented-none-digit-owner",
                Refusal(
                    "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
                ),
            ),
            ("indented-blank-indent", Owner("above")),
            (
                "indented-blank-owner",
                Refusal("line 6: www is not a record type"),
            ),
            ("indented-blank-class", Owner("above")),
            ("indented-blank-lifetime", Owner("above")),
            ("indented-blank-type", Owner("above")),
            (
                "indented-blank-indented-owner",
                Refusal("line 6: www is not a record type"),
            ),
            (
                "indented-blank-digit-owner",
                Refusal(
                    "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
                ),
            ),
            ("indented-tab-indent", Owner("above")),
            (
                "indented-tab-owner",
                Refusal("line 6: www is not a record type"),
            ),
            ("indented-tab-class", Owner("above")),
            ("indented-tab-lifetime", Owner("above")),
            ("indented-tab-type", Owner("above")),
            (
                "indented-tab-indented-owner",
                Refusal("line 6: www is not a record type"),
            ),
            (
                "indented-tab-digit-owner",
                Refusal(
                    "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
                ),
            ),
            ("indented-comment-indent", Owner("above")),
            (
                "indented-comment-owner",
                Refusal("line 6: www is not a record type"),
            ),
            ("indented-comment-class", Owner("above")),
            ("indented-comment-lifetime", Owner("above")),
            ("indented-comment-type", Owner("above")),
            (
                "indented-comment-indented-owner",
                Refusal("line 6: www is not a record type"),
            ),
            (
                "indented-comment-digit-owner",
                Refusal(
                    "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
                ),
            ),
            ("indented-tight-comment-indent", Owner("above")),
            (
                "indented-tight-comment-owner",
                Refusal("line 6: www is not a record type"),
            ),
            ("indented-tight-comment-class", Owner("above")),
            ("indented-tight-comment-lifetime", Owner("above")),
            ("indented-tight-comment-type", Owner("above")),
            (
                "indented-tight-comment-indented-owner",
                Refusal("line 6: www is not a record type"),
            ),
            (
                "indented-tight-comment-digit-owner",
                Refusal(
                    "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
                ),
            ),
            ("inline-owner", Owner("www")),
            ("inline-tight-owner", Owner("www")),
            ("inline-class", Owner("above")),
            ("inline-lifetime", Owner("above")),
            (
                "indented-inline-owner",
                Refusal("line 5: www is not a record type"),
            ),
            ("inline-digit-owner", Owner("1host")),
            ("extra-spf", Owner("spf")),
            ("extra-afsdb", Owner("afsdb")),
            ("extra-big-number", Owner("4294967296")),
            ("crlf-alone-indent", Owner("above")),
            ("crlf-alone-owner", Owner("www")),
            ("crlf-alone-class", Owner("above")),
            ("crlf-alone-lifetime", Owner("above")),
            ("crlf-alone-type", Owner("above")),
            ("crlf-alone-indented-owner", Owner("www")),
            ("crlf-alone-digit-owner", Owner("1host")),
            ("crlf-indented-indent", Owner("above")),
            (
                "crlf-indented-owner",
                Refusal("line 6: www is not a record type"),
            ),
            ("crlf-indented-class", Owner("above")),
            ("crlf-indented-lifetime", Owner("above")),
            ("crlf-indented-type", Owner("above")),
            (
                "crlf-indented-indented-owner",
                Refusal("line 6: www is not a record type"),
            ),
            (
                "crlf-indented-digit-owner",
                Refusal(
                    "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
                ),
            ),
        ];
        let cases = paren_cases();
        assert_eq!(cases.len(), decided.len());
        let above = format!("{:?}", one("above IN A 192.0.2.1"));
        for ((name, text), (named, want)) in cases.iter().zip(decided) {
            assert_eq!(name, named, "the table follows the cases");
            match (records(text), want) {
                (Ok(read), Owner(owner)) => {
                    let aaaa = read
                        .iter()
                        .find(|record| record.record_type() == RecordType::AAAA)
                        .map(|record| record.name.to_string().to_ascii_lowercase());
                    assert_eq!(
                        aaaa,
                        Some(format!("{owner}.home.arpa.")),
                        "{name}: {text:?}"
                    );
                    let kept = read.iter().any(|record| format!("{record:?}") == above);
                    assert!(kept, "{name}: above lost its A record: {read:?}");
                }
                (Err(refused), Refusal(message)) => {
                    assert_eq!(refused.to_string(), message, "{name}: {text:?}");
                }
                (got, want) => panic!("{name}: {got:?}, and the table says {want:?}"),
            }
        }
    }

    /// A first word names an owner after a `(` at the start of its line only where it can be no
    /// lifetime, class or type. A word that starts with a digit and reads as no lifetime names one,
    /// and so does a type name of other servers that the frozen list lacks. A quoted word, a
    /// directive and ANAME name none.
    #[test]
    fn a_first_word_names_an_owner_where_it_can_be_nothing_else() {
        for (text, owner) in [
            ("www", true),
            ("\\#", true),
            ("1host", true),
            ("4294967296", true),
            ("spf", true),
            ("afsdb", true),
            ("TYPE65536", true),
            ("in", false),
            ("CLASS1", false),
            ("60", false),
            ("1h", false),
            ("2147483647", false),
            ("aaaa", false),
            ("TYPE65280", false),
            ("MB", false),
            ("aname", false),
            ("$TTL", false),
        ] {
            let word = Word::new(String::from(text), false);
            assert_eq!(names_an_owner(&word), owner, "{text}");
        }
        assert!(!names_an_owner(&Word::new(String::from("www"), true)));
    }

    /// The type words of the rule are the names that `RecordType::parse` read at 9d9f03d, and
    /// ANAME. Every name that `dns-proto` prints for a type is one of them, so a name that it learns
    /// later fails here until the list takes it on purpose: a new type word turns an owner of a file
    /// that loads into a type. Each word but ANAME still reads as a type.
    #[test]
    fn the_type_words_are_frozen() {
        for value in 0..=u16::MAX {
            let printed = RecordType::new(value).to_string();
            if printed != format!("TYPE{value}") {
                assert!(
                    TYPE_WORDS.contains(&printed.as_str()),
                    "{printed} is not frozen"
                );
            }
        }
        for word in TYPE_WORDS.iter().filter(|word| **word != "ANAME") {
            assert!(RecordType::parse(word).is_some(), "{word}");
            assert!(is_type_word(&word.to_ascii_lowercase()), "{word}");
        }
        assert!(is_type_word("type65535") && !is_type_word("TYPE+1") && !is_type_word("TYPE"));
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

    /// `\DDD` and `\X` read in every word of a line, the owner included (RFC 1035 section 5.1): a
    /// dot inside a label of the owner, a letter as three digits in the owner and in a name of the
    /// data, and both in an unquoted string.
    #[test]
    fn escapes_read_in_every_word_the_owner_included() {
        let dotted = one(r"a\.b IN A 192.0.2.1");
        assert_eq!(
            dotted.name.label_count(),
            name("home.arpa").label_count() + 1
        );
        assert_eq!(dotted.name.to_string(), r"a\.b.home.arpa.");
        assert_eq!(one(r"\097x IN A 192.0.2.1").name, name("ax.home.arpa"));
        assert_eq!(
            one(r"x IN CNAME t\097rget").rdata,
            RData::Cname(name("target.home.arpa"))
        );
        let RData::Txt(txt) = one(r"note IN TXT \065b\c").rdata else {
            panic!("a TXT record");
        };
        assert_eq!(txt.strings().collect::<Vec<_>>(), vec![b"Abc"]);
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
        let long = "a".repeat(RData::MAX_STRING + 1);
        assert!(matches!(
            refusal(&format!("note IN TXT \"{long}\"")).problem,
            Problem::StringTooLong { .. }
        ));
        let edge = "a".repeat(RData::MAX_STRING);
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

    /// A type with no text form here reads from the generic form alone, and its text form is
    /// refused with a message that names the generic form (ADR-066). An unknown type keeps its
    /// bytes as they came.
    #[test]
    fn a_type_with_no_text_form_reads_from_the_generic_form_alone() {
        for (text, rtype) in [
            ("nas IN TYPE18 1 host", RecordType::new(18)),
            ("nas IN TYPE9999 1", RecordType::new(9999)),
        ] {
            let refused = refusal(text);
            assert_eq!(refused.problem, Problem::TypeNotHeld { rtype }, "{text}");
            assert!(refused.to_string().contains("generic form"), "{refused}");
        }
        let unknown = one(r"nas IN TYPE65000 \# 4 0A000001");
        assert_eq!(unknown.record_type(), RecordType::new(65000));
        assert_eq!(unknown.rdata.to_string(), r"\# 4 0A000001");
        // AFSDB holds a number and a host (RFC 3597 section 4), so its bytes are read as that.
        let afsdb = one(r"nas IN TYPE18 \# 7 0001 03616673 00");
        assert_eq!(afsdb.record_type(), RecordType::new(18));
        assert!(
            afsdb.rdata.to_string().starts_with(r"\# 7 "),
            "{}",
            afsdb.rdata
        );
        let refused = refusal(r"nas IN TYPE18 \# 0");
        assert!(
            refused.to_string().contains("generic form holds no TYPE18"),
            "{refused}"
        );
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

    /// The lifetime column and `$TTL` read units, as BIND writes them, and a record holds the
    /// seconds. A lifetime past 2147483647 seconds is refused, as it was in seconds.
    #[test]
    fn a_lifetime_reads_with_units_in_the_column_and_in_ttl() {
        let read = records("$TTL 1h\nnas IN A 192.0.2.1\nprinter 1H30M IN A 192.0.2.2\n")
            .expect("lifetimes with units");
        let seconds: Vec<u32> = read.iter().map(|record| record.ttl.seconds()).collect();
        assert_eq!(seconds, [3_600, 5_400]);
        assert_eq!(one("nas 2d IN A 192.0.2.1").ttl.seconds(), 172_800);
        for text in ["nas 1h30 IN A 192.0.2.1", "nas 1x IN A 192.0.2.1"] {
            let refused = records(&format!("$TTL 300\n{text}\n")).expect_err(text);
            assert!(
                refused.to_string().contains("units such as 1h30m"),
                "{text}: {refused}"
            );
        }
        let refused =
            records("$TTL 300\nnas 2147483648 IN A 192.0.2.1\n").expect_err("past the cap");
        assert!(matches!(refused.problem, Problem::BadTtl { .. }));
        assert_eq!(
            one("nas 2147483647 IN A 192.0.2.1").ttl.seconds(),
            2_147_483_647
        );
        // The tokenizer of SVCB and HTTPS finds the type past a lifetime with units as well.
        let https = one(r#"@ 1h IN HTTPS 1 . alpn="h3,h2""#);
        assert_eq!(https.ttl.seconds(), 3_600);
        assert_eq!(https.record_type(), RecordType::HTTPS);
    }

    /// A directive this build does not read is refused by its name, `$GENERATE` included: a file
    /// that uses it is expanded first, by the server that wrote it.
    #[test]
    fn a_directive_this_build_does_not_read_is_refused() {
        // One text holds no other file, so an include from it names a file that is not there.
        assert_eq!(
            records("$INCLUDE other.zone\n")
                .expect_err("no other file here")
                .problem,
            Problem::IncludeMissing {
                file: "other.zone".to_owned()
            }
        );
        let refused = records("$GENERATE 1-10 host$ A 192.0.2.$\n").expect_err("no generate here");
        assert!(matches!(refused.problem, Problem::UnknownDirective { .. }));
        assert!(refused.to_string().contains("$GENERATE"), "{refused}");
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
        let refused =
            records("$INCLUDE iot.zone iot garbage\n").expect_err("two values, not three");
        assert!(
            matches!(refused.problem, Problem::ExtraAfterDirective { .. }),
            "{refused:?}"
        );
        assert!(
            refused.to_string().contains("a file and an origin"),
            "{refused}"
        );
    }

    /// The SOA and NS of `home.arpa`, which every zone of the include tests starts with.
    const TOP: &str = "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\n";

    /// Read `start` as `records.zone`, with `others` beside it in the zone's directory.
    fn with_files(start: &str, others: &[(&str, &str)]) -> Result<File, InFile> {
        let mut files = Files::one(start);
        for (file, text) in others {
            files.insert(file, text);
        }
        read_files(&files, &name("home.arpa"))
    }

    /// The owner and the data of every A record, in the order the files gave them.
    fn addresses(file: &File) -> Vec<(String, String)> {
        file.records
            .iter()
            .filter(|record| record.record_type() == RecordType::A)
            .map(|record| (record.name.to_string(), record.rdata.to_string()))
            .collect()
    }

    fn pair(owner: &str, address: &str) -> (String, String) {
        (owner.to_owned(), address.to_owned())
    }

    /// An include reads against the origin its line names, and the origin of the file that
    /// includes it comes back after it (RFC 1035 section 5.1). A `$ORIGIN` inside the included file
    /// stays inside it.
    #[test]
    fn an_include_reads_with_its_own_origin() {
        let start = format!("{TOP}$INCLUDE iot.zone iot\nnas A 192.168.1.10\n");
        let iot = "plug A 192.168.2.1\n$ORIGIN cams.iot.home.arpa.\ndoor A 192.168.2.2\n";
        let file = with_files(&start, &[("iot.zone", iot)]).expect("a zone of two files");
        assert_eq!(
            addresses(&file),
            [
                pair("plug.iot.home.arpa.", "192.168.2.1"),
                pair("door.cams.iot.home.arpa.", "192.168.2.2"),
                pair("nas.home.arpa.", "192.168.1.10"),
            ]
        );

        // With no origin on its line, the included file reads against the origin in force.
        let start = format!("{TOP}$ORIGIN lab\n$INCLUDE hosts.zone\n");
        let file = with_files(&start, &[("hosts.zone", "box A 192.168.3.1\n")])
            .expect("a zone of two files");
        assert_eq!(
            addresses(&file),
            [pair("box.lab.home.arpa.", "192.168.3.1")]
        );
    }

    /// An included file starts with the owner in force, and the file that includes it keeps its
    /// own owner after it, as BIND reads them. So the first line of the included file can start
    /// with a space, and an indented line after the include takes the owner from above the
    /// include.
    #[test]
    fn an_include_starts_with_the_owner_in_force() {
        let start = format!("{TOP}nas A 192.168.1.10\n$INCLUDE more.zone\n  A 192.168.1.11\n");
        let more = "  A 192.168.1.12\nprinter A 192.168.1.20\n";
        let file = with_files(&start, &[("more.zone", more)]).expect("a zone of two files");
        assert_eq!(
            addresses(&file),
            [
                pair("nas.home.arpa.", "192.168.1.10"),
                pair("nas.home.arpa.", "192.168.1.12"),
                pair("printer.home.arpa.", "192.168.1.20"),
                pair("nas.home.arpa.", "192.168.1.11"),
            ]
        );
    }

    /// `$TTL` and the last lifetime a record stated carry on across files, as BIND reads them, so
    /// a `$TTL` in an included file holds below its `$INCLUDE` line too.
    #[test]
    fn a_lifetime_carries_across_files() {
        let start = format!("{TOP}$INCLUDE ttl.zone\nnas A 192.168.1.10\n");
        let file = with_files(&start, &[("ttl.zone", "$TTL 60\n")]).expect("a zone of two files");
        let nas = file
            .records
            .iter()
            .find(|record| record.record_type() == RecordType::A)
            .expect("the record of nas");
        assert_eq!(Some(nas.ttl), Ttl::new(60));
    }

    /// One file included twice, side by side, is no loop: a template read at two origins.
    #[test]
    fn a_file_included_twice_side_by_side_reads_twice() {
        let start = format!("{TOP}$INCLUDE host.zone one\n$INCLUDE host.zone two\n");
        let file = with_files(&start, &[("host.zone", "@ A 192.168.4.1\n")])
            .expect("a template read twice");
        assert_eq!(
            addresses(&file),
            [
                pair("one.home.arpa.", "192.168.4.1"),
                pair("two.home.arpa.", "192.168.4.1"),
            ]
        );
    }

    /// A file that is already open above an include would read forever, so the include is refused,
    /// and the refusal names the file whose line it is.
    #[test]
    fn an_include_loop_is_refused() {
        let start = format!("{TOP}$INCLUDE a.zone\n");
        let refused = with_files(
            &start,
            &[
                ("a.zone", "$INCLUDE b.zone\n"),
                ("b.zone", "\n$INCLUDE a.zone\n"),
            ],
        )
        .expect_err("a loop");
        assert_eq!(refused.file, "b.zone");
        assert_eq!(refused.refused.line, 2);
        assert_eq!(
            refused.refused.problem,
            Problem::IncludeLoop {
                file: "a.zone".to_owned()
            }
        );
        // The start is in every chain.
        let start = format!("{TOP}$INCLUDE records.zone\n");
        let refused = with_files(&start, &[]).expect_err("a loop through the start");
        assert_eq!(refused.file, Files::START);
        assert!(matches!(
            refused.refused.problem,
            Problem::IncludeLoop { .. }
        ));
    }

    /// Includes nest four deep. The start is level 0, so the file at level 4 reads, and an include
    /// in it is refused.
    #[test]
    fn a_fifth_level_of_include_is_refused() {
        let levels: Vec<(String, String)> = (1..=5)
            .map(|level| {
                let next = format!("$INCLUDE level{}.zone\n", level + 1);
                (
                    format!("level{level}.zone"),
                    format!("host{level} A 192.168.5.{level}\n"),
                    next,
                )
            })
            .map(|(file, record, next)| (file, format!("{record}{next}")))
            .collect();
        let others: Vec<(&str, &str)> = levels
            .iter()
            .map(|(file, text)| (file.as_str(), text.as_str()))
            .collect();
        let start = format!("{TOP}$INCLUDE level1.zone\n");

        let refused = with_files(&start, &others).expect_err("a fifth level");
        assert_eq!(refused.file, "level4.zone");
        assert_eq!(
            refused.refused.problem,
            Problem::IncludeDepth {
                limit: crate::MAX_INCLUDE_DEPTH
            }
        );

        // Level 4 with no include of its own reads, so four levels is the edge.
        let mut four = others.clone();
        four[3] = ("level4.zone", "host4 A 192.168.5.4\n");
        let file = with_files(&start, &four).expect("four levels");
        assert_eq!(addresses(&file).len(), crate::MAX_INCLUDE_DEPTH);
    }

    /// An include names a `*.zone` file of the zone's own directory, by its name alone.
    #[test]
    fn an_include_of_a_path_is_refused() {
        for name in [
            "sub/hosts.zone",
            "../other/records.zone",
            "/etc/hosts.zone",
            "sub\\\\hosts.zone",
            ".hidden.zone",
            ".zone",
            "zone.toml",
            "hosts",
            "h\\032osts.zone",
            "caf\u{e9}.zone",
            "$hosts.zone",
        ] {
            let start = format!("{TOP}$INCLUDE {name}\n");
            let refused = with_files(&start, &[(name, "")]).expect_err("not a file of the zone");
            assert!(
                matches!(refused.refused.problem, Problem::IncludeName { .. }),
                "{name}: {:?}",
                refused.refused
            );
        }
    }

    /// One zone reads 64 files, the start and each include counted, so one file included again and
    /// again reaches the limit.
    #[test]
    fn an_include_past_the_count_of_files_is_refused() {
        let includes = |count: usize| format!("{TOP}{}", "$INCLUDE host.zone\n".repeat(count));
        let others = [("host.zone", ";\n")];
        with_files(&includes(crate::MAX_FILES - 1), &others).expect("64 files, the start counted");
        let refused = with_files(&includes(crate::MAX_FILES), &others).expect_err("65 files");
        assert_eq!(refused.refused.line, 4 + crate::MAX_FILES - 1);
        assert_eq!(
            refused.refused.problem,
            Problem::TooManyFiles {
                limit: crate::MAX_FILES
            }
        );
    }

    /// The text of one zone is 32 MiB at most, the start and each include counted, so an include
    /// cannot multiply the bound of one file. Two files of half the bound each are the shape that
    /// `config` passes, which bounds one file at 16 MiB.
    #[test]
    fn an_include_past_the_bytes_of_text_is_refused() {
        let start = format!("{TOP}$INCLUDE a.zone\n$INCLUDE b.zone\n");
        // A comment line of `bytes` bytes.
        let comment = |bytes: usize| format!(";{}\n", "x".repeat(bytes - 2));
        let half = crate::MAX_TEXT_BYTES / 2;
        let a = comment(half);
        let edge = comment(crate::MAX_TEXT_BYTES - half - start.len());
        with_files(&start, &[("a.zone", &a), ("b.zone", &edge)]).expect("32 MiB of text in all");

        let over = comment(crate::MAX_TEXT_BYTES - half - start.len() + 1);
        let refused =
            with_files(&start, &[("a.zone", &a), ("b.zone", &over)]).expect_err("one byte past");
        assert_eq!(refused.file, Files::START);
        assert_eq!(refused.refused.line, 5, "the line of the second include");
        assert_eq!(
            refused.refused.problem,
            Problem::TooMuchText {
                limit: crate::MAX_TEXT_BYTES
            }
        );
    }

    /// The start counts against the text of the zone too, for a caller that reads one text.
    #[test]
    fn a_start_past_the_bytes_of_text_is_refused() {
        let text = format!("{TOP};{}\n", "x".repeat(crate::MAX_TEXT_BYTES));
        let refused = read(&text, &name("home.arpa")).expect_err("one file past the bound");
        assert_eq!(refused.line, 1);
        assert_eq!(
            refused.problem,
            Problem::TooMuchText {
                limit: crate::MAX_TEXT_BYTES
            }
        );
    }

    #[test]
    fn a_txt_record_over_the_rdata_limit_is_refused() {
        // RDLENGTH is 16 bits, so a record over 65,535 bytes cannot go on the wire. The reader
        // refuses it while it reads the strings, rather than holding the whole thing first.
        let string = format!("\"{}\"", "a".repeat(RData::MAX_STRING));
        let strings = vec![string; 300].join(" ");
        let refused = refusal(&format!("note IN TXT {strings}"));
        assert!(
            matches!(
                refused.problem,
                Problem::RdataTooLong {
                    limit: RData::MAX_LEN,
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

    /// OPT and the types 128 to 255 are no data of a record, and a signer makes the five DNSSEC
    /// types (ADR-066). Each refusal names its reason, by the name of the type and in the generic
    /// form. A type that a build can hold one day keeps its own message.
    #[test]
    fn a_signer_type_and_a_meta_type_are_refused_for_their_reason() {
        let signed = |rtype| Problem::SignedType { rtype };
        let meta = |rtype| Problem::NotRecordData { rtype };
        for (line, problem) in [
            ("@ IN RRSIG x", signed(RecordType::RRSIG)),
            ("@ IN NSEC x", signed(RecordType::NSEC)),
            ("@ IN DNSKEY x", signed(RecordType::DNSKEY)),
            ("@ IN NSEC3 x", signed(RecordType::NSEC3)),
            ("@ IN NSEC3PARAM x", signed(RecordType::NSEC3PARAM)),
            ("@ IN TYPE46 \\# 0", signed(RecordType::RRSIG)),
            ("@ IN TYPE48 \\# 0", signed(RecordType::DNSKEY)),
            ("@ IN OPT x", meta(RecordType::OPT)),
            ("@ IN TYPE41 \\# 0", meta(RecordType::OPT)),
            ("@ IN TYPE255 \\# 0", meta(RecordType::ANY)),
            ("@ IN AXFR x", meta(RecordType::AXFR)),
            ("@ IN TSIG x", meta(RecordType::new(250))),
            ("@ IN TYPE128 \\# 0", meta(RecordType::new(128))),
            ("@ IN ANY x", meta(RecordType::ANY)),
            ("@ 300 IN ANY x", meta(RecordType::ANY)),
            ("@ IN TKEY x", meta(RecordType::TKEY)),
            ("@ IN MAILA x", meta(RecordType::MAILA)),
            ("@ IN MAILB x", meta(RecordType::MAILB)),
            ("@ IN TYPE0 \\# 0", meta(RecordType::new(0))),
            ("@ IN TYPE65535 \\# 0", meta(RecordType::new(65535))),
        ] {
            assert_eq!(refusal(line).problem, problem, "{line}");
        }
        // A type that is neither a signer type nor a meta type reads from the generic form.
        let afsdb = one(r"@ IN TYPE18 \# 7 0001 03616673 00");
        assert_eq!(afsdb.record_type(), RecordType::new(18));
        assert!(HELD.iter().all(|rtype| !SIGNED.contains(rtype)));
        // ANY first is the class, which the reader refuses as a class.
        assert_eq!(
            refusal("@ ANY A 192.168.1.10").problem,
            Problem::Class {
                word: String::from("ANY")
            }
        );
    }

    /// A bare `key=` and a quoted value right after it are one word, the form of a parameter of
    /// SVCB and HTTPS (RFC 9460 Appendix A). Its escapes stay as written, as in any word.
    #[test]
    fn a_key_and_a_quoted_value_are_one_paired_word() {
        let mut cut = Cut::new("@ IN SVCB 1 . alpn=\"h3,h2\" key65000=\"a\\\"b c\" port=53\n");
        let entry = cut.next_entry().unwrap().unwrap();
        let words: Vec<(&str, bool, bool)> = entry
            .words
            .iter()
            .map(|word| (word.text(), word.quoted(), word.paired()))
            .collect();
        assert_eq!(
            words[5..],
            [
                ("alpn=h3,h2", false, true),
                ("key65000=a\\\"b c", false, true),
                ("port=53", false, false),
            ]
        );
    }

    /// No record this build holds takes a paired word, and neither does the owner, the class or
    /// the type. Each refuses it as two words with no space between them, as before it was one.
    #[test]
    fn a_paired_word_outside_a_service_binding_is_refused_as_joined() {
        for line in [
            "note IN TXT a=\"b\"",
            "note IN TXT \"x\" a=\"b c\"",
            "a=\"b\" IN A 192.168.1.10",
            "host IN A=\"x\" 192.168.1.10",
            "host 300=\"x\" IN A 192.168.1.10",
            "host IN CAA 0 issue=\"ca.example.net\"",
            "svcb IN A=\"x\" 192.168.1.10",
            "host 300 NSEC a=\"b\"",
            "host BOGUS SVCB a=\"b\"",
            "host \"SVCB\" a=\"b\"",
            "host 300 400 SVCB a=\"b\"",
        ] {
            assert_eq!(refusal(line).problem, Problem::JoinedWords, "{line}");
        }
        // The same before any other problem of the entry: no lifetime, no owner, a directive, and a
        // broken quote after it, on the line of the word.
        assert_eq!(
            refusal("note IN TXT a=\"b\" \"unterminated").problem,
            Problem::JoinedWords
        );
        assert_eq!(
            refusal("note IN TXT a=\"unterminated").problem,
            Problem::JoinedWords
        );
        let refused = records("$TTL 300\nnote IN TXT (\n a=\"b\"\n)\n").expect_err("joined");
        assert_eq!((refused.line, refused.problem), (3, Problem::JoinedWords));
        for file in [
            "host 300=\"x\" IN A 192.168.1.10\n",
            "host IN=\"x\" A 192.168.1.10\n",
            "  a=\"b\" IN A 192.168.1.10\n",
            "$TTL=\"300\"\n",
            "$ORIGIN SVCB a=\"b\"\n",
        ] {
            let refused = records(file).expect_err(file);
            assert_eq!(refused.problem, Problem::JoinedWords, "{file}");
        }
        // An `=` that a backslash escapes ends no key, so the quote after it still joins two words,
        // in the data of SVCB too. An escaped backslash before the `=` leaves the `=` bare.
        let mut cut = Cut::new("@ SVCB 1 . a\\=\"b\"\n");
        assert_eq!(cut.next_entry().unwrap_err().problem, Problem::JoinedWords);
        let mut cut = Cut::new("@ SVCB 1 . a\\\\=\"b\"\n");
        let entry = cut.next_entry().unwrap().unwrap();
        assert!(
            entry.words[4].paired(),
            "an escaped backslash leaves the = bare"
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

    /// The TXT strings of the one record at `owner` of `file`, as bytes.
    fn strings_at(file: &File, owner: &str) -> Vec<Vec<u8>> {
        let record = file
            .records
            .iter()
            .chain(&file.off)
            .find(|record| record.name == name(owner))
            .unwrap_or_else(|| panic!("a record at {owner}: {file:?}"));
        let RData::Txt(text) = &record.rdata else {
            panic!("a TXT record: {record:?}");
        };
        text.strings().map(<[u8]>::to_vec).collect()
    }

    /// A backslash at the very end of a file, with no line end after it, escapes nothing. The
    /// reader drops it, as every build did, and notes the file and the line of it (ADR-173). Two
    /// backslashes are one escaped backslash, and a backslash in a comment or in a quoted string is
    /// none, so none of them gives a mark. A backslash before a line end is refused as before.
    #[test]
    fn a_backslash_at_the_end_of_a_file_reads_with_a_mark() {
        let apex = name("home.arpa");
        let start = || String::from(Files::START);
        let file = read("$TTL 300\nnote IN TXT a\\", &apex).expect("a file that loads today");
        assert_eq!(file.dangling, [(start(), 2)]);
        assert_eq!(strings_at(&file, "note.home.arpa"), [b"a".to_vec()]);
        // The same in a file with CRLF line ends, and on the last line of an entry that
        // parentheses join over two lines.
        let file = read("$TTL 300\r\nnote IN TXT a\\", &apex).expect("a CRLF file");
        assert_eq!(file.dangling, [(start(), 2)]);
        let file = read("$TTL 300\nnote IN TXT ( a\n b ) c\\", &apex).expect("an entry");
        assert_eq!(file.dangling, [(start(), 3)]);
        assert_eq!(
            strings_at(&file, "note.home.arpa"),
            [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
        );
        // A lone backslash after a word is an empty word, which a TXT record reads as an empty
        // string. That is why the words of the warning name `""`.
        let file = read("$TTL 300\nnote IN TXT ( a )\\", &apex).expect("an empty word");
        assert_eq!(file.dangling, [(start(), 2)]);
        assert_eq!(
            strings_at(&file, "note.home.arpa"),
            [b"a".to_vec(), Vec::new()]
        );

        // The controls, each with no mark.
        let file = read("$TTL 300\nnote IN TXT a\\\\", &apex).expect("an escaped backslash");
        assert!(file.dangling.is_empty(), "{:?}", file.dangling);
        assert_eq!(strings_at(&file, "note.home.arpa"), [b"a\\".to_vec()]);
        let file = read("$TTL 300\nnote IN TXT a ; a comment \\", &apex).expect("a comment");
        assert!(file.dangling.is_empty(), "{:?}", file.dangling);
        let file = read("$TTL 300\nnote IN TXT a\n", &apex).expect("a line end");
        assert!(file.dangling.is_empty(), "{:?}", file.dangling);
        let quoted = read("$TTL 300\nnote IN TXT \"a\\", &apex).expect_err("an open quote");
        assert_eq!(quoted.problem, Problem::UnterminatedString);
        let escaped = read("$TTL 300\nnote IN TXT a\\\n", &apex).expect_err("an escaped end");
        assert_eq!(escaped.problem, Problem::EscapedLineEnd);
    }

    /// The record of an `;off` line on the last line of a file is cut apart, and its mark is the
    /// mark of the file. An included file has its own mark, with its own line, and a file that two
    /// `$INCLUDE` lines read has one.
    #[test]
    fn a_backslash_at_the_end_of_an_off_line_or_an_include_is_marked() {
        let apex = name("home.arpa");
        let file = read("$TTL 300\nnas IN A 192.0.2.1\n;off note IN TXT a\\", &apex)
            .expect("a record turned off");
        assert_eq!(file.dangling, [(String::from(Files::START), 3)]);
        assert_eq!(strings_at(&file, "note.home.arpa"), [b"a".to_vec()]);
        assert_eq!(file.off.len(), 1, "{:?}", file.off);

        let start = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                     $INCLUDE a.zone one\n$INCLUDE a.zone two\n";
        let mut files = Files::one(start);
        files.insert("a.zone", "ns IN A 192.0.2.1\nnote IN TXT a\\");
        let file = read_files(&files, &apex).expect("a template read twice");
        assert_eq!(file.dangling, [(String::from("a.zone"), 2)]);
        let notes = file
            .records
            .iter()
            .filter(|record| record.record_type() == RecordType::TXT)
            .count();
        assert_eq!(notes, 2, "both includes read the record");
    }

    /// The marks of a backslash right before a CRLF line end of `file`: each file, its first line
    /// and its count.
    fn crlf(file: &File) -> Vec<(String, usize, usize)> {
        file.crlf_escapes
            .iter()
            .map(|escapes| (escapes.file.clone(), escapes.line, escapes.lines))
            .collect()
    }

    /// A backslash right before a CRLF line end escapes the CR, and the word keeps it, as every
    /// build read it (ADR-174). The cut marks the first such line of a file and counts them, on any
    /// line, inside parentheses and in the record of an `;off` line. A backslash before a CR with no
    /// LF right after it escapes a blank and gives no mark: mid-word, before a second CR and at the
    /// very end. An escaped backslash, a comment and a quoted string give none either.
    #[test]
    fn a_backslash_before_a_crlf_line_end_keeps_the_cr_and_is_marked() {
        let apex = name("home.arpa");
        let start = || String::from(Files::START);
        let cr = |text: &str| text.replace('\n', "\r\n");
        for (text, strings, mark) in [
            ("note IN TXT a\\\n", vec![&b"a\r"[..]], Some((2, 1))),
            ("note IN TXT a\\\\\\\n", vec![&b"a\\\r"[..]], Some((2, 1))),
            (
                "note IN TXT ( a ) \\\n",
                vec![&b"a"[..], &b"\r"[..]],
                Some((2, 1)),
            ),
            (
                "note IN TXT ( a\\\n b\\\n )\n",
                vec![&b"a\r"[..], &b"b\r"[..]],
                Some((2, 2)),
            ),
            ("note IN TXT a\\\\\n", vec![&b"a\\"[..]], None),
            ("note IN TXT a ; c\\\n", vec![&b"a"[..]], None),
        ] {
            let text = cr(&format!("$TTL 300\n{text}"));
            let file = read(&text, &apex).unwrap_or_else(|refused| panic!("{text:?}: {refused}"));
            let mark = mark.map(|(line, lines)| (start(), line, lines));
            assert_eq!(crlf(&file), Vec::from_iter(mark), "{text:?}");
            let strings: Vec<Vec<u8>> = strings.into_iter().map(<[u8]>::to_vec).collect();
            assert_eq!(strings_at(&file, "note.home.arpa"), strings, "{text:?}");
        }
        // A CR with no LF right after it: before a second CR, mid-word, at the very end, and in a
        // quoted string. Each word keeps the CR, and no line is marked.
        for text in [
            "note IN TXT a\\\r\r\n",
            "note IN TXT a\\\rb\n",
            "note IN TXT a\\\r",
            "note IN TXT \"a\\\r\"\n",
        ] {
            let text = format!("$TTL 300\n{text}");
            let file = read(&text, &apex).unwrap_or_else(|refused| panic!("{text:?}: {refused}"));
            assert_eq!(crlf(&file), [], "{text:?}");
            assert!(file.dangling.is_empty(), "{text:?}");
            assert!(
                strings_at(&file, "note.home.arpa")[0].contains(&b'\r'),
                "{text:?}"
            );
        }
        // Lines of other records count, and the first stays first.
        let text = "$TTL 300\nnas IN TXT a\\\r\nwww IN A 192.0.2.1\nnote IN TXT b\\\r\n";
        let file = read(text, &apex).expect("a mixed file");
        assert_eq!(crlf(&file), [(start(), 2, 2)]);
        // The record of an `;off` line is marked at its line. Inside parentheses the line is a
        // comment, and gives no mark.
        let text = cr("$TTL 300\nnas IN A 192.0.2.1\n;off note IN TXT a\\\n");
        let file = read(&text, &apex).expect("a record turned off");
        assert_eq!(crlf(&file), [(start(), 3, 1)]);
        assert_eq!(strings_at(&file, "note.home.arpa"), [b"a\r".to_vec()]);
        let text = cr("$TTL 300\nnote IN TXT ( a\n;off x IN TXT b\\\n)\n");
        let file = read(&text, &apex).expect("a comment in parentheses");
        assert_eq!(crlf(&file), []);
        // Before an LF alone, the backslash is refused as before, and so is a quoted string that
        // the escaped CR leaves open.
        let escaped = read("$TTL 300\nnote IN TXT a\\\n", &apex).expect_err("an LF");
        assert_eq!(escaped.problem, Problem::EscapedLineEnd);
        let quoted = read("$TTL 300\r\nnote IN TXT \"a\\\r\n", &apex).expect_err("a quote");
        assert_eq!(quoted.problem, Problem::UnterminatedString);
    }

    /// An included file has its own mark, with its own line, and a file that two `$INCLUDE` lines
    /// read has one (ADR-174).
    #[test]
    fn a_backslash_before_a_crlf_line_end_of_an_include_is_marked_once() {
        let apex = name("home.arpa");
        let start = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                     $INCLUDE a.zone one\n$INCLUDE a.zone two\n";
        let mut files = Files::one(start);
        files.insert("a.zone", "ns IN A 192.0.2.1\r\nnote IN TXT a\\\r\n");
        let file = read_files(&files, &apex).expect("a template read twice");
        assert_eq!(crlf(&file), [(String::from("a.zone"), 2, 1)]);
    }

    /// The check of a new text reads the last line by the rules of `bare`: a comment, a quoted
    /// string and an escaped backslash at the end are no such backslash, and a last `;off` line
    /// holds a record. Where the cut reads a text to its end, the check agrees with its mark. An
    /// error before the end hides nothing: the cut refuses each text of the second list, on the
    /// last line or on a line above it, and the check finds the backslash all the same (review
    /// RBS-001).
    #[test]
    fn the_check_of_a_new_text_finds_the_end_whatever_comes_before_it() {
        for (text, line) in [
            ("note IN TXT a\\", Some(1)),
            ("$TTL 300\n\nnote IN TXT a b\\", Some(3)),
            (";off note IN TXT a\\", Some(1)),
            (" \t;off note IN TXT a\\", Some(1)),
            ("note IN TXT ( a )\\", Some(1)),
            ("note IN TXT \"a;b\" c\\", Some(1)),
            ("note IN TXT a", None),
            ("note IN TXT a\\\\", None),
            ("note IN TXT a ; \\", None),
            ("note IN TXT \"a\\\\\"", None),
            ("note IN TXT a ;off b\\", None),
            // A form feed is a word to the cut, so the `;` after it opens a comment.
            ("\x0c;off note IN TXT a\\", None),
            // Parentheses that close above the last line, or that a quoted string, a comment or an
            // escape holds, leave none open for the mark (review RBSC-001).
            ("bad IN TXT ( a )\n;off note IN TXT a\\", Some(2)),
            ("note IN TXT ( a\n b ) c\\", Some(2)),
            ("bad IN TXT \"(\"\n;off note IN TXT a\\", Some(2)),
            ("bad IN TXT a ; (\n;off note IN TXT a\\", Some(2)),
            ("bad IN TXT a\\(\n;off note IN TXT a\\", Some(2)),
            (
                "off IN TXT a\n;off x IN TXT ( a )\n;off note IN TXT a\\",
                Some(3),
            ),
            ("", None),
            ("\\\\", None),
        ] {
            assert_eq!(dangling_line(text), line, "{text:?}");
            let mut cut = Cut::new(text);
            let read = loop {
                match cut.next_entry() {
                    Ok(Some(_)) => {}
                    Ok(None) => break true,
                    Err(_) => break false,
                }
            };
            assert!(read, "the cut reads {text:?}");
            assert_eq!(cut.dangling, line, "the mark of the cut in {text:?}");
        }
        for (text, line) in [
            ("note IN TXT ( a\\", 1),
            ("note IN TXT \"a\"b c\\", 1),
            ("bad IN TXT \"open\nspare IN A 192.0.2.8\\", 2),
            ("bad IN TXT ( a\nspare IN A 192.0.2.8\\", 2),
            ("first\\\nsecond IN A 192.0.2.8\\", 2),
        ] {
            let mut cut = Cut::new(text);
            let refused = loop {
                match cut.next_entry() {
                    Ok(Some(_)) => {}
                    Ok(None) => break false,
                    Err(_) => break true,
                }
            };
            assert!(refused, "the cut refuses {text:?}");
            assert_eq!(dangling_line(text), Some(line), "{text:?}");
        }
        // A backslash inside a quoted string that does not end escapes no end of a word.
        assert_eq!(dangling_line("note IN TXT \"a\\"), None);
        // A last line that opens with the mark inside parentheses is a comment to the cut, which
        // refuses the parenthesis, and no backslash ends a word there (review RBSC-001).
        for text in [
            "bad IN TXT (\n;off note IN TXT a\\",
            "bad IN TXT ( a\n\n  ;off note IN TXT a\\",
        ] {
            assert!(Cut::new(text).next_entry().is_err(), "{text:?}");
            assert_eq!(dangling_line(text), None, "{text:?}");
        }
    }

    /// The scan of a text for a backslash right before a CRLF line end reads every line by the
    /// rules of `bare` (ADR-174): an escaped backslash, a comment, a quoted string, a CR before
    /// another CR or a byte, the last line, and a mark `;off ` inside parentheses or after a word
    /// give none. Where the cut reads a text to its end, the first line and the count of the scan
    /// are those of its mark. An error before such a line hides nothing: the cut refuses each text
    /// of the second list, on that line or above it, and the scan finds the backslash all the same.
    #[test]
    fn the_scan_of_crlf_escapes_finds_each_whatever_comes_before_it() {
        let scan = |text: &str| -> Vec<usize> {
            crlf_escapes(text)
                .map(|escape| {
                    assert_eq!(
                        text.as_bytes().get(escape.at..escape.at + 3),
                        Some(&b"\\\r\n"[..]),
                        "{text:?}"
                    );
                    escape.line
                })
                .collect()
        };
        // Two places, written by hand: the backslash is the byte before the CR.
        let at: Vec<usize> = crlf_escapes("note IN TXT a\\\r\nb IN TXT c\\\r\n")
            .map(|escape| escape.at)
            .collect();
        assert_eq!(at, [13, 26]);
        for (text, lines) in [
            (
                "note IN TXT a\\\r\nmore IN TXT b\r\nlast IN TXT c\\\r\n",
                vec![1, 3],
            ),
            ("$TTL 300\r\n\r\nnote IN TXT a b\\\r\n", vec![3]),
            ("a IN TXT b\\\r\nc IN TXT d\n", vec![1]),
            (";off note IN TXT a\\\r\n", vec![1]),
            (" \t;off note IN TXT a\\\r\n", vec![1]),
            ("note IN TXT ( a\\\r\n b\\\r\n )\r\n", vec![1, 2]),
            ("note IN TXT \"a;b\" c\\\r\n", vec![1]),
            ("note IN TXT ( a ) \\\r\n", vec![1]),
            ("bad IN TXT ( a )\r\n;off note IN TXT a\\\r\n", vec![2]),
            ("bad IN TXT \"(\"\r\n;off note IN TXT a\\\r\n", vec![2]),
            ("bad IN TXT a\\(\r\n;off note IN TXT a\\\r\n", vec![2]),
            (
                "off IN TXT a\r\n;off x IN TXT ( a )\r\n;off note IN TXT a\\\r\n",
                vec![3],
            ),
            ("note IN TXT a\\\\\r\n", vec![]),
            ("note IN TXT a ; \\\r\n", vec![]),
            ("note IN TXT \"a\\\r\"\r\n", vec![]),
            ("note IN TXT a\\\r\r\n", vec![]),
            ("note IN TXT a\\\rb\r\n", vec![]),
            ("note IN TXT a\\\r", vec![]),
            ("note IN TXT a ;off b\\\r\n", vec![]),
            ("note IN TXT ( a\r\n;off x IN TXT b\\\r\n)\r\n", vec![]),
            ("\x0c;off note IN TXT a\\\r\n", vec![]),
            ("", vec![]),
            ("\\\\\r\n", vec![]),
        ] {
            assert_eq!(scan(text), lines, "{text:?}");
            let mut cut = Cut::new(text);
            let read = loop {
                match cut.next_entry() {
                    Ok(Some(_)) => {}
                    Ok(None) => break true,
                    Err(_) => break false,
                }
            };
            assert!(read, "the cut reads {text:?}");
            assert_eq!(
                (cut.crlf_first, cut.crlf_count),
                (lines.first().copied(), lines.len()),
                "the mark of the cut in {text:?}"
            );
        }
        for (text, lines) in [
            ("note IN TXT ( a\\\r\n", vec![1]),
            ("note IN TXT \"a\"b c\\\r\n", vec![1]),
            ("bad IN TXT \"open\r\nspare IN TXT a\\\r\n", vec![2]),
            ("first\\\nsecond IN TXT a\\\r\n", vec![2]),
            // The parentheses of a record turned off do not leak into the lines below it.
            (";off x IN TXT ( a\r\n;off note IN TXT b\\\r\n", vec![2]),
        ] {
            let mut cut = Cut::new(text);
            let refused = loop {
                match cut.next_entry() {
                    Ok(Some(_)) => {}
                    Ok(None) => break false,
                    Err(_) => break true,
                }
            };
            assert!(refused, "the cut refuses {text:?}");
            assert_eq!(scan(text), lines, "{text:?}");
        }
    }

    /// The scan of every line end takes a backslash right before an LF alone too, by the same rules,
    /// in the order of the lines whatever their line ends (ADR-174 point 3, review REC-001): an
    /// odd run counts and an even run does not, a quoted string and a comment give none, and the
    /// record of an `;off` line counts.
    #[test]
    fn the_scan_of_every_line_end_takes_a_backslash_before_an_lf_too() {
        for (text, lines) in [
            ("a IN TXT b\\\nc IN TXT d\\\r\n", vec![1, 2]),
            ("a IN TXT b\\\r\nc IN TXT d\\\n", vec![1, 2]),
            ("a IN TXT b\\\\\\\n", vec![1]),
            ("a IN TXT b\\\\\n", vec![]),
            ("a IN TXT \"b\\\n", vec![]),
            ("a IN TXT b ; c\\\n", vec![]),
            (";off a IN TXT b\\\n", vec![1]),
            ("a IN TXT ( b\n;off c IN TXT d\\\n)\n", vec![]),
            ("a IN TXT b\\", vec![]),
        ] {
            let found: Vec<usize> = line_end_escapes(text).map(|escape| escape.line).collect();
            assert_eq!(found, lines, "{text:?}");
            for escape in line_end_escapes(text) {
                let after = text.as_bytes().get(escape.at..).unwrap_or_default();
                assert!(
                    after.starts_with(b"\\\n") || after.starts_with(b"\\\r\n"),
                    "{text:?}"
                );
            }
        }
        // The CRLF scan alone leaves a backslash before an LF out.
        let crlf: Vec<usize> = crlf_escapes("a IN TXT b\\\nc IN TXT d\\\r\n")
            .map(|escape| escape.line)
            .collect();
        assert_eq!(crlf, [2]);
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

    /// A wildcard owner compiles into a label named `*`, the same as any other label.
    ///
    /// RFC 1034 section 4.3.3 gives that label a meaning the query path reads at lookup time
    /// (`Zone::wildcard_look_up`), so the parser's job stops at reading the name correctly,
    /// including the escaped and the origin-built spellings of it.
    #[test]
    fn a_wildcard_owner_compiles() {
        for text in [
            "*.home.arpa. IN A 192.168.1.10",
            "* IN A 192.168.1.10",
            // The same label written as an escape, which a text test walks past. The escape is
            // decimal (RFC 1035 section 5.1), so the star is `\042` rather than the `\052` of
            // its octal value. Review named the octal one, and the octal one is the digit 4.
            "\\042 IN A 192.168.1.10",
            "\\042.sub IN A 192.168.1.10",
        ] {
            let name = one(text).name;
            assert_eq!(
                name.labels().next(),
                Some(b"*".as_slice()),
                "{text} did not keep its wildcard label"
            );
        }

        // And the star arriving through the origin rather than through the owner.
        let star_origin = records("$TTL 300\n$ORIGIN *.example.\n@ IN A 192.168.1.10\n")
            .expect("the origin can name a wildcard");
        assert_eq!(star_origin[0].name.to_string(), "*.example.");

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
            ";refreshed=",
            "@ IN A 1.2.3.4 ;refreshed=",
            "@ IN A 1.2.3.4 ;refreshed=\r",
            "@ IN A 1.2.3.4 ;refreshed=\u{1F600}",
            "@ IN A 1.2.3.4 ;refreshed=;refreshed=",
            ";off ;refreshed=",
            "( ;refreshed=",
        ] {
            let _ = records(text);
        }
    }

    /// The heading the type table sits under. The scan reads that table and no other.
    const TYPES: &str = "## The types you can write";

    /// The count words, by how many. The page opens its types section with one of them.
    const COUNTS: [&str; 23] = [
        "None",
        "One",
        "Two",
        "Three",
        "Four",
        "Five",
        "Six",
        "Seven",
        "Eight",
        "Nine",
        "Ten",
        "Eleven",
        "Twelve",
        "Thirteen",
        "Fourteen",
        "Fifteen",
        "Sixteen",
        "Seventeen",
        "Eighteen",
        "Nineteen",
        "Twenty",
        "Twenty-one",
        "Twenty-two",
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

    /// The types section names the two refusals by their reason, and the paragraph of the signer
    /// names every type of `SIGNED`, so a type added there is a type the page tells an operator
    /// not to write. It names the generic form, which every held type reads from as well.
    #[test]
    fn the_manual_names_every_signed_type_and_the_generic_form() {
        let page = crate::manual::section(TYPES);
        let paragraphs: Vec<&str> = page.split("\n\n").collect();
        let generic = paragraphs
            .iter()
            .find(|paragraph| paragraph.contains("generic form of RFC 3597"))
            .expect("the types section says that a held type reads from the generic form");
        assert!(generic.contains(r"`\#`"), "{generic}");

        let refused = paragraphs
            .iter()
            .find(|paragraph| paragraph.contains("come from signing a zone"))
            .expect("the types section says which types a signer makes");
        // The sentence of the signer, whose names before `records` are exactly `SIGNED`.
        let flat = refused.replace('\n', " ");
        let sentence = flat
            .split(". ")
            .find(|sentence| sentence.contains("come from signing a zone"))
            .expect("a sentence");
        assert!(
            sentence.contains("a zone file does not hold them"),
            "{sentence}"
        );
        let (names, _) = sentence
            .split_once(" records come from")
            .expect("the names, then what makes them");
        let mut named: Vec<String> = names
            .split(',')
            .flat_map(|part| part.split(" and "))
            .map(|name| name.trim().to_owned())
            .collect();
        named.sort();
        let mut want: Vec<String> = SIGNED.iter().map(RecordType::to_string).collect();
        want.sort();
        assert_eq!(named, want, "the signer sentence of manual/zones.md");

        // The types that are no record data, each named with its range.
        for said in ["OPT", "128 to 255", "TYPE0", "TYPE65535", "reserved"] {
            assert!(flat.contains(said), "the paragraph names {said}");
        }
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

    /// The manual page names every unit of a lifetime that the reader takes, in the order of the
    /// list, and the example it gives reads as the number it says.
    #[test]
    fn the_manual_names_every_unit() {
        let page = crate::manual::flowed();
        let sentence = page
            .split(". ")
            .find(|part| part.starts_with("The letters"))
            .expect("manual/zones.md has a sentence starting `The letters`");
        let said: Vec<&str> = sentence.split('`').skip(1).step_by(2).collect();
        let want: Vec<String> = text::LIFETIME_UNITS
            .iter()
            .map(|(letter, _)| char::from(*letter).to_string())
            .collect();
        assert_eq!(said, want, "the units of manual/zones.md");

        // One place says what the example reads as, so a second, right one cannot hide a wrong one.
        let example = Word::new("1h30m", false);
        let seconds = text::seconds_of(&example).expect("the example of the page");
        let claims: Vec<&str> = page.split("`1h30m` reads as ").skip(1).collect();
        assert_eq!(
            claims.len(),
            1,
            "manual/zones.md says what 1h30m reads as once"
        );
        let said: String = claims[0].chars().take_while(char::is_ascii_digit).collect();
        assert_eq!(said, seconds.to_string(), "what 1h30m reads as");
    }

    /// The manual page states the rule of a name an `$INCLUDE` gives: a name that ends in `.zone`
    /// and does not start with a dot, of letters, digits and the punctuation the sentence lists.
    /// Each printable character is tried against [`Files::is_file_name`], so the page and the reader
    /// cannot part.
    #[test]
    fn the_manual_names_the_rule_of_an_included_file() {
        let page = crate::manual::flowed();
        let sentence = page
            .split(". ")
            .find(|part| part.starts_with("The name ends in `.zone`"))
            .expect("manual/zones.md has a sentence starting `The name ends in `.zone``");
        let listed = sentence
            .split("holds letters, digits,")
            .nth(1)
            .expect("the sentence lists what a name holds");
        // Each span is one character, or a span such as `--` would read as a claim about `-`.
        let said: Vec<char> = listed
            .split('`')
            .skip(1)
            .step_by(2)
            .map(|span| {
                let mut characters = span.chars();
                match (characters.next(), characters.next()) {
                    (Some(character), None) => character,
                    _ => panic!("manual/zones.md lists {span:?}, which is not one character"),
                }
            })
            .collect();
        for byte in 0x21_u8..0x7f {
            let character = char::from(byte);
            let named = character.is_ascii_alphanumeric() || said.contains(&character);
            // In the middle of a name, and first, where the page refuses a dot alone.
            for (name, held) in [
                (format!("a{character}b.zone"), named),
                (format!("{character}a.zone"), named && character != '.'),
            ] {
                assert_eq!(
                    Files::is_file_name(&name),
                    held,
                    "manual/zones.md and the reader part on {name:?}"
                );
            }
        }
        assert!(sentence.contains("does not start with a dot"));
        // The name ends in `.zone`, and in nothing after it.
        for name in [".a.zone", "a.toml", "a.zone.bak", "a.zonex", "a.ZONE"] {
            assert!(!Files::is_file_name(name), "{name}");
        }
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
                crate::manual::number(RData::MAX_STRING)
            ),
            format!(
                "record's data holds {} bytes",
                crate::manual::number(RData::MAX_LEN)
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
            RData::Dname(odd.clone()),
            RData::Ds(dns_proto::Ds::new(
                20326,
                dns_proto::Algorithm::RSASHA256,
                dns_proto::DigestType::SHA256,
                (0..32).collect::<Vec<u8>>(),
            )),
            RData::Dhcid(dns_proto::Dhcid::new((0..35).collect::<Vec<u8>>())),
            RData::Mx {
                preference: 10,
                exchange: odd.clone(),
            },
            RData::Srv {
                priority: 0,
                weight: 5,
                port: 5060,
                target: odd.clone(),
            },
            RData::Hinfo(dns_proto::Hinfo::new(second.to_vec(), Vec::new()).unwrap()),
            RData::Rp(dns_proto::Rp {
                mailbox: odd.clone(),
                text: Name::root(),
            }),
            RData::Apl(dns_proto::Apl::new(vec![
                dns_proto::AplItem::new(1, 21, true, vec![192, 168, 32]).unwrap(),
                dns_proto::AplItem::new(2, 32, false, vec![0x20, 0x01, 0x0d, 0xb8]).unwrap(),
            ])),
            RData::Caa(dns_proto::Caa::new(128, b"tbs".to_vec(), second.to_vec()).unwrap()),
            RData::Tlsa(dns_proto::Tlsa::new(3, 1, 1, vec![0xAB; 32])),
            RData::Sshfp(dns_proto::Sshfp::new(4, 2, vec![0x0F; 32])),
            RData::Uri(dns_proto::Uri::new(
                10,
                1,
                b"https://www.example.com/".to_vec(),
            )),
            RData::Svcb(
                dns_proto::ServiceBinding::new(
                    16,
                    Name::from_text("foo.example.org").unwrap(),
                    vec![
                        dns_proto::SvcParam::Unknown {
                            key: 0,
                            value: vec![0, 1, 0, 4].into(),
                        },
                        dns_proto::SvcParam::Alpn(vec![b"h2".as_slice().into()]),
                        dns_proto::SvcParam::Ipv4Hint(vec!["192.0.2.1".parse().unwrap()]),
                        dns_proto::SvcParam::DohPath("/dns-query{?dns}".into()),
                    ],
                )
                .unwrap(),
            ),
            RData::Https(
                dns_proto::ServiceBinding::new(
                    1,
                    Name::root(),
                    vec![dns_proto::SvcParam::Alpn(vec![
                        b"h3".as_slice().into(),
                        b"h2".as_slice().into(),
                    ])],
                )
                .unwrap(),
            ),
            RData::Naptr(
                dns_proto::Naptr::new(
                    100,
                    10,
                    b"S".to_vec(),
                    second.to_vec(),
                    Vec::new(),
                    odd.clone(),
                )
                .unwrap(),
            ),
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
