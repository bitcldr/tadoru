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
//! wire codec of each type. This file keeps the syntax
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
/// the NS set of a cut, and DNAME. The record catalog
/// adds the types of a real domain, such as MX, SRV and DHCID, and ZONEMD, which a zone that came
/// from another server can hold at its apex.
/// Any other type that is not a signer type or a
/// meta type reads from the generic form of RFC 3597 alone, as its bytes or as the variant that
/// `dns-proto` decodes, and its text form is refused with a message that names the
/// generic form. TXT is in the list rather than beside it, so the reader and `manual/server/zones.md`
/// read one list.
pub(crate) const HELD: [RecordType; 23] = [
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
    RecordType::ZONEMD,
];

/// Whether records of `rtype` come from signing a zone, which a zone file never holds and an update
/// never adds.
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
/// file never holds them: a signed zone keeps them in a file it generates beside the source.
/// DS stays in `HELD`, because it is the data of the parent at a cut.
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
/// `manual/server/zones.md` publishes it.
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
/// A detail enum, not the crate error, which is [`ZoneError`](crate::ZoneError).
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
    /// A DNSSEC type that a signer makes, which a zone file never holds.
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
    /// Text that is not a time of an RRSIG. A zone file and a record line refuse an RRSIG by its
    /// type before they read its data, so neither meets this today.
    BadTime { word: String },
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
    /// [`crate::Zone::check_new_text`] refuses a new text with it.
    EscapedLineEnd,
    /// A backslash at the very end of a file, with no line end after it, which escapes nothing.
    /// The reader of a zone never refuses with it: it reads such a file as every build did, with
    /// [`crate::ZoneWarning::DanglingEscape`]. [`crate::Zone::check_new_text`] refuses a new text
    /// with it.
    DanglingEscape,
    /// An `;off` line that holds no record.
    OffEmpty,
    /// An `;off` line whose record starts with a blank and so names no owner. A record turned off
    /// names its own owner.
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
    /// as a line of the record turned off.
    OwnerAfterOff,
    /// A comment that opens with `;refreshed=` and holds no time after it of the one form
    /// `YYYY-MM-DDTHH:MM:SSZ`, from 1970-01-01T00:00:01Z to 9999-12-31T23:59:59Z. `text` is the
    /// word after the `=`.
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
    /// `text` is the word after the `=`.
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
            Self::BadTime { word } => write!(
                out,
                "{word} is not a time: write YYYYMMDDHHmmSS in UTC, or seconds since 1970"
            ),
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

/// The refusal of the data of a record, which `dns-proto` reads. The data reader knows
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
            // A word of the data that names a type is refused as the type word of a line is.
            TextError::BadType { word } => Self::UnknownType { word },
            TextError::BadTime { word } => Self::BadTime { word },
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
    /// Whether the entry is the record of an `;off` line.
    off: bool,
    words: Vec<Word>,
    /// The bytes of each word in its text, a quoted word with its quotes.
    places: Vec<Range<usize>>,
    /// The comment on the line where the entry ends, with its `;refreshed=` mark.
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
    /// The records turned off, each written after the mark `;off `.
    pub off: Vec<Record<'static>>,
    /// The time of each record of `records` that a `;refreshed=` mark gives one, by its place in
    /// `records`, in the order of the text. A `Refreshed`, so a time that no mark holds never
    /// leaves the reader.
    pub refreshed: Vec<(usize, crate::Refreshed)>,
    /// The comment of each record of `records` that has one, by its place in `records`, in the
    /// order of the text: the text after the marks of the comment on the line where the record
    /// ends. A comment on a line of its own, inside parentheses, or on the line of
    /// a directive or an ANAME is no comment of a record.
    pub comments: Vec<(usize, crate::RecordComment)>,
    /// The comment of each record of `off`, by its place in `off`: the comment of its `;off` line,
    /// after the record.
    pub off_comments: Vec<(usize, crate::RecordComment)>,
    /// The expiry time of each record of `records` that a `;expires=` mark gives one, by its place
    /// in `records`, in the order of the text. Only a read of a zone with `record_expiry` gives one
    /// ([`Files::with_record_expiry`]).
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
    /// backslash, once for each file, in the order that the reader met them. The reader
    /// drops the backslash, as every build did.
    pub dangling: Vec<(String, usize)>,
    /// Each file with a backslash right before a CRLF line end, which escapes the CR, once for each
    /// file, in the order that the reader met them. The word keeps the CR, as in every
    /// build.
    pub crlf_escapes: Vec<CrlfEscapes>,
    /// The line where each record of `records` starts, by its place, where the read asked for the
    /// lines ([`Files::for_import`]). Empty otherwise, so the read of a zone keeps none.
    pub lines: Vec<usize>,
    /// The line of the first ANAME, where the read asked for the lines.
    pub first_aname: Option<usize>,
}

/// The lines of one master file that end in a backslash right before a CRLF line end.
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
/// `$INCLUDE` line names another file of the map.
/// `zone` opens no file: `config` reads the files of a zone directory, and hands them over here.
#[derive(Debug, Clone)]
pub struct Files<'a> {
    files: BTreeMap<&'a str, &'a str>,
    /// Whether the zone has `record_expiry`, so the reader reads the mark `;expires=`. In any other
    /// zone the text is a comment.
    record_expiry: bool,
    /// The most records that the read takes, the records turned off and the ANAME lines counted:
    /// [`crate::MAX_RECORDS`] for a zone, and less for the merge of a file ([`Files::for_import`]).
    record_limit: usize,
    /// Whether the read keeps the line of each record ([`File::lines`]).
    lines: bool,
    /// The most octets of text that the read takes, in all files: [`crate::MAX_TEXT_BYTES`] for a
    /// zone, and the bound of the text of a copy for the read of a copy ([`Files::for_copy`]).
    text_limit: usize,
    /// Whether the text is the copy of a secondary ([`Files::for_copy`]), whose generic form of
    /// RFC 3597 reads as the wire reader reads the octets.
    copy: bool,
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
            text_limit: crate::MAX_TEXT_BYTES,
            copy: false,
        }
    }

    /// The text of the copy of a secondary, `secondary.zone`: one file, at most `text_limit`
    /// octets, the bound of the text of a copy. Its generic form of RFC 3597 reads as the wire
    /// reader reads the octets: opaque where a type with a variant does not read, and with no rule
    /// of the type, so a record that the primary sent reads back as itself, byte for byte. It
    /// also takes RRSIG, NSEC and DNSKEY in the generic form, which the copy of the root holds.
    /// NSEC3, NSEC3PARAM and the text form of a signer type stay refused here. A zone file keeps
    /// the rules of its types, and refuses every type that a signer makes.
    pub(crate) fn for_copy(text: &'a str, text_limit: usize) -> Self {
        Self {
            text_limit,
            copy: true,
            ..Self::one(text)
        }
    }

    /// The file `text` to merge into a zone: one file, the mark `;expires=` read whatever the zone
    /// says, so the zone judges it, at most `limit` records, and the line of each record kept.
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
    /// before.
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
/// entry, whether it wrote its owner, and what it holds.
pub(crate) fn read_document(
    files: &Files<'_>,
    apex: &Name<'_>,
) -> Result<(File, Document), InFile> {
    let mut document = Document::new(start_of(files), files.record_expiry);
    let file = read_into(files, apex, Some(&mut document))?;
    Ok((file, document))
}

/// The line and the problem of the first backslash that a new text holds right before a line end,
/// or at its very end where it escapes nothing, or `None`. A line end comes
/// first, because each one comes before the last line. [`crate::Zone::check_new_text`] names the
/// zone and the file of it, and the merge of a file names the line alone.
pub(crate) fn new_text_refusal(text: &str) -> Option<(usize, Problem)> {
    match line_end_escapes(text).next() {
        Some(escape) => Some((escape.line, Problem::EscapedLineEnd)),
        None => dangling_line(text).map(|line| (line, Problem::DanglingEscape)),
    }
}

/// The line of a backslash at the very end of `text` that escapes nothing, or `None` where the text
/// does not end so. A lexical pass of its own, by the rules of [`bare`], so an error of
/// the text before its end hides nothing: the check of a new text refuses the backslash though
/// the records do not read, and the read refuses the rest where it reads the file.
///
/// No escape, quoted string or comment runs past a line end, so each line starts outside all three,
/// and the last line decides. Only the parentheses that the lines above it leave open come in: a
/// line that opens with the mark `;off ` after blanks holds a record after the mark
/// (`Cut::off_entry`) where no parenthesis is open, and is a comment inside one. In a line, a `;`
/// opens a comment to its end, a `"` a quoted string to the next `"`, and a backslash escapes the
/// byte after it, inside a quoted string too. A backslash with no byte after it outside a quoted
/// string or a comment escapes nothing. Where the cut reads the whole text, it marks that same
/// backslash.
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

/// One backslash right before a line end, which escapes the CR of a CRLF line end or the
/// LF of a line end alone: the line of it, and the byte of the backslash in the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LineEndEscape {
    pub(crate) line: usize,
    pub(crate) at: usize,
}

/// Each backslash of `text` right before a CRLF line end that escapes the CR, in the order of the
/// text. A lexical pass of its own over every line, by the rules of [`bare`] and of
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
/// their line ends. The check of a new text refuses the first of them.
pub(crate) fn line_end_escapes(text: &str) -> LineEndScan<'_> {
    LineEndScan {
        lf: true,
        ..crlf_escapes(text)
    }
}

/// The line and the byte of each backslash of `text` right before a CRLF line end, by the scan of
/// [`crlf_escapes`], for the fuzz targets alone: they hold the scan to the cut and to the text that
/// `Document::apply` writes.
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
    if start.len() > files.text_limit {
        return Err(InFile {
            file: Files::START.to_owned(),
            refused: Refused {
                line: 1,
                problem: Problem::TooMuchText {
                    limit: files.text_limit,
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

    /// The file that an `$INCLUDE` line names, and its text, under the rules of zone files: a
    /// `*.zone` file of the same directory, no deeper than [`crate::MAX_INCLUDE_DEPTH`], no file
    /// twice in one chain, and [`crate::MAX_FILES`] files and [`crate::MAX_TEXT_BYTES`] bytes in
    /// all.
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
        if self.bytes > self.files.text_limit {
            return Err(refuse(Problem::TooMuchText {
                limit: self.files.text_limit,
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
        // ANAME has no type number, so its word names it here rather than a type. Its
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
        // of `SIGNED`. Neither is a type that this build lacks, so each refusal names its
        // own reason. The type word decides, so in a zone file `TYPE46 \# ...` is refused as
        // RRSIG is. A copy takes RRSIG, NSEC and DNSKEY in the generic form, below.
        if not_record_data(rtype) {
            return Err(refuse(Problem::NotRecordData { rtype }));
        }
        // The copy of the root keeps the RRSIG, NSEC and DNSKEY records of its source, and its
        // writer puts each in the generic form, so the reader of a copy takes those three there.
        let copied_signer = self.files.copy
            && matches!(
                rtype,
                RecordType::RRSIG | RecordType::NSEC | RecordType::DNSKEY
            )
            && rest.first().is_some_and(generic);
        if SIGNED.contains(&rtype) && !copied_signer {
            return Err(refuse(Problem::SignedType { rtype }));
        }
        if entry.off && rtype == RecordType::SOA {
            return Err(refuse(Problem::OffSoa));
        }
        // A type with no text form here reads from the generic form alone, as its bytes, or as
        // its variant where `dns-proto` decodes the type. Its text form is refused, and
        // the message names the generic form.
        if !HELD.contains(&rtype) && !rest.first().is_some_and(generic) {
            return Err(refuse(Problem::TypeNotHeld { rtype }));
        }

        let rdata = match rest.split_first() {
            Some((first, octets)) if self.files.copy && generic(first) => {
                copied(rtype, octets).map_err(|problem| refuse(problem.into()))?
            }
            _ => RData::from_text(rtype, rest, origin).map_err(|problem| refuse(problem.into()))?,
        };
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
        // The cut refused an `;expires=` mark on a directive, a SOA and an ANAME.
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
/// mark, or after its `;` where it has none, with the blanks at both ends removed.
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

/// The start of the `;refreshed=` mark of a time.
pub(crate) const REFRESHED: &str = ";refreshed=";

/// The start of the `;expires=` mark of an expiry time, which a zone with `record_expiry` reads.
pub(crate) const EXPIRES: &str = ";expires=";

/// Whether `byte` is a blank of a comment: a space, a tab or a CR. Blanks delimit the words of a
/// comment, and the word of the time of a mark.
pub(crate) fn comment_blank(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r')
}

/// Whether a word of the comment text `text`, a word that blanks delimit, starts `;refreshed=`.
/// After the time of a mark, such a word is a second mark, which the reader refuses. In a comment
/// with no mark, it is comment, and a mark put in front of it would make it a second mark, so
/// [`crate::document::Document::apply`] puts none there. One rule for both.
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
/// `from` after the time of a `;refreshed=` mark.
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
/// `start` of its file, where `on` says that the zone has `record_expiry`. `from`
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

/// The data of a record of a copy in the generic form of RFC 3597 section 5, from the words after
/// `\#`: the length in decimal, then the octets in hex across any number of words. The octets read
/// as the wire reader reads a record of `rtype` ([`RData::parse`]), opaque where a type with a
/// variant does not read and with no rule of the type, so the record that the primary sent reads
/// back as itself. They must be what the data writes back: no compressed name.
fn copied(rtype: RecordType, words: &[Word]) -> Result<RData<'static>, TextError> {
    let (length, hex) = words
        .split_first()
        .ok_or(TextError::MissingWords { rtype })?;
    let plain = |word: &Word| match (word.quoted(), word.paired()) {
        (true, _) => Err(TextError::QuotedWord),
        (_, true) => Err(TextError::PairedWord),
        (false, false) => Ok(word.text().to_owned()),
    };
    let length = plain(length)?;
    let declared = Some(length.as_str())
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|digits| digits.parse::<usize>().ok())
        .ok_or_else(|| TextError::BadNumber {
            word: length.chars().take(64).collect(),
        })?;
    if declared > RData::MAX_LEN {
        return Err(TextError::RdataTooLong {
            bytes: declared,
            limit: RData::MAX_LEN,
        });
    }
    let mut digits = String::new();
    for word in hex {
        let word = plain(word)?;
        if !word.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(TextError::BadHex {
                word: word.chars().take(64).collect(),
            });
        }
        // Past the length that the form declares, the rest is refused unread.
        if digits.len() + word.len() > 2 * declared {
            return Err(TextError::GenericLength {
                declared,
                found: (digits.len() + word.len()) / 2,
            });
        }
        digits.push_str(&word);
    }
    if digits.len() != 2 * declared {
        return Err(TextError::GenericLength {
            declared,
            found: digits.len() / 2,
        });
    }
    // Each pair is two hex digits, held to them above.
    let octets: Vec<u8> = digits
        .as_bytes()
        .chunks(2)
        .filter_map(|pair| {
            let pair = core::str::from_utf8(pair).ok()?;
            u8::from_str_radix(pair, 16).ok()
        })
        .collect();
    let not_its_type = |problem: String| TextError::NotItsType { rtype, problem };
    let rdata = RData::parse(&octets, rtype, 0..octets.len())
        .map_err(|error| not_its_type(error.to_string()))?
        .into_owned();
    let mut written = Vec::with_capacity(octets.len());
    rdata.write(&mut written);
    if written != octets {
        return Err(not_its_type(String::from(
            "a name in it is compressed, and the generic form holds every name in full",
        )));
    }
    Ok(rdata)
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
    /// Whether the zone has `record_expiry`, so a comment holds the mark `;expires=`.
    expiry: bool,
    /// The byte after the last word, `(` or `)` that the cut read, where the blanks before a
    /// comment on its line start.
    after_words: usize,
    /// The line of a backslash at the very end of the text that escapes nothing, which [`bare`]
    /// drops. The mark of the end of a text that the reader takes with a warning, and that a new
    /// text is refused for.
    dangling: Option<usize>,
    /// The first line that ends in a backslash right before a CRLF line end, which escapes the CR,
    /// and how many lines end so. A count and no list, so the cut stays bounded on any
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
    /// comment of a line that holds nothing else before it. `None` where no mark is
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
    /// mark that opens it, and in a zone with `record_expiry` the `;expires=` mark
    /// ([`expiry_mark`]), which an `;off` line takes too.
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
        // holds it, is comment.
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
    /// always did, so no file that read before reads in another way.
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
    /// word leaves out, as every build did.
    dangling: bool,
    /// Whether the word ends in a backslash right before a CRLF line end, which escapes the CR. The
    /// word keeps the CR, as every build did.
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
                // word. The word keeps the CR, as every build read it, and the cut marks it.
                // A CR before any other byte is a blank that the backslash escapes.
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
mod tests;
