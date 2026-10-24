//! The reader of one line of a change of records through the API (ADR-095 Decision 2,
//! `09-authoritative-zones/07-zone-types.md`).
//!
//! A line is one record, read by the reader of a master file with no origin: the owner, a
//! lifetime and a class where the line states them, the type and the data. The tokenizer and the
//! rules of the record are those of a zone file, so a line that `GET /api/zones/{id}/records`
//! gives in `record` reads back into its record. A line holds nothing else: no line end, no
//! comment, no parenthesis outside a word, no directive, and no name that an origin completes.
//!
//! A master file has an origin, and this reader has none. So it reads the line twice, against two
//! origins of one length that no zone of this server has, and refuses the line where the two reads
//! differ: a relative name or `@` takes the origin, wherever it stands, and an absolute name does
//! not. The two origins have one length, so the bound of a name holds for both reads alike.

use std::ops::Range;

use super::{
    ACCEPTED_CLASSES, Cut, Entry, HELD, Problem, Refused, SIGNED, generic, is_class, is_directive,
    is_lifetime, name_of, not_record_data, plain, ttl_of,
};
use dns_proto::text::Word;
use dns_proto::{Name, RData, RecordType, Ttl};

/// The two origins of a read, in the reserved top-level name `invalid` (RFC 6761 section 6.4), so
/// no zone of this server has either.
const ORIGINS: [&str; 2] = ["a.invalid.", "b.invalid."];

/// What one line of a change of records reads as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// One record: its owner, the lifetime where the line states one, and its data.
    Record {
        owner: Name<'static>,
        lifetime: Option<Ttl>,
        rdata: RData<'static>,
    },
    /// An ANAME, which a change of records does not take (ADR-095 Decision 3, `aname`).
    Aname,
    /// A record of a type that a signer makes, in any form, which a change of records does not
    /// take (`signer-type`).
    Signed(RecordType),
}

/// Why one line of a change of records does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LineError {
    #[error("the line holds no record")]
    Empty,
    #[error("the line holds a line end, and a line holds one record on one line")]
    LineEnd,
    #[error("the line starts with a blank, so it names no owner")]
    NoOwner,
    #[error("the line holds a comment, and a line holds one record alone")]
    Comment,
    #[error(
        "the line holds a parenthesis outside a word. Write the record on one line, with no \
         parenthesis"
    )]
    Parenthesis,
    #[error("the line holds a directive, and a line holds one record")]
    Directive,
    #[error("the line holds a relative name or @. Write every name absolute, with its final dot")]
    Relative,
    #[error("the line ends in a backslash that escapes nothing")]
    DanglingEscape,
    #[error("the owner is one name, and this holds more than one word")]
    NotOneName,
    /// A refusal of the reader of a master file for the record.
    #[error("{0}")]
    Record(Problem),
}

/// One record of a read, with the names that an origin can complete.
#[derive(Debug, PartialEq, Eq)]
struct Read {
    owner: Name<'static>,
    lifetime: Option<Ttl>,
    kind: Kind,
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Record(RData<'static>),
    Aname(Name<'static>),
    /// A type that a signer makes, with the one name of its data that an origin can complete,
    /// where its data has one and it reads.
    Signed(RecordType, Option<Name<'static>>),
}

/// The two origins of a read.
fn origins() -> Result<[Name<'static>; 2], LineError> {
    match ORIGINS.map(Name::from_text) {
        [Some(first), Some(second)] => Ok([first, second]),
        _ => Err(LineError::Relative),
    }
}

fn refused(refusal: Refused) -> LineError {
    LineError::Record(refusal.problem)
}

/// Read `text`, one line of a change of records, as its record (ADR-095 Decision 2).
pub fn read_line(text: &str) -> Result<Line, LineError> {
    let entry = one_entry(text)?;
    let [first, second] = origins()?;
    let read = record_of(&entry, &first)?;
    if record_of(&entry, &second)? != read {
        return Err(LineError::Relative);
    }
    Ok(match read.kind {
        Kind::Record(rdata) => Line::Record {
            owner: read.owner,
            lifetime: read.lifetime,
            rdata,
        },
        Kind::Aname(_) => Line::Aname,
        Kind::Signed(rtype, _) => Line::Signed(rtype),
    })
}

/// Read `text` as one absolute name alone, by the rules of a line: the owner of a `set_ttl` item.
pub fn read_owner(text: &str) -> Result<Name<'static>, LineError> {
    let entry = one_entry(text)?;
    let [word] = entry.words.as_slice() else {
        return Err(LineError::NotOneName);
    };
    let [first, second] = origins()?;
    let owner = name_of(word, &first, entry.line).map_err(refused)?;
    if name_of(word, &second, entry.line).map_err(refused)? != owner {
        return Err(LineError::Relative);
    }
    Ok(owner)
}

/// The one entry of `text`, which holds no line end, no comment, no parenthesis outside a word and
/// no directive, and starts with its owner. A byte that a backslash escapes, or that a quote holds,
/// is part of its word, so `\;`, `\(`, `\)`, `\@` and `\$` stay where they are.
fn one_entry(text: &str) -> Result<Entry, LineError> {
    if text.bytes().any(|byte| matches!(byte, b'\n' | b'\r')) {
        return Err(LineError::LineEnd);
    }
    // A backslash at the very end escapes nothing, and the cut drops it with no word, so the line
    // would read as another record than its text (review of task 10, R10AA-003).
    if text.bytes().rev().take_while(|byte| *byte == b'\\').count() % 2 == 1 {
        return Err(LineError::DanglingEscape);
    }
    let entry = Cut::new(text)
        .next_entry()
        .map_err(refused)?
        .ok_or(LineError::Empty)?;
    let (comment, grouping) = bare_syntax(text, &entry.places);
    if entry.off || entry.comment.is_some() || comment {
        return Err(LineError::Comment);
    }
    if grouping {
        return Err(LineError::Parenthesis);
    }
    if entry.indented {
        return Err(LineError::NoOwner);
    }
    if is_directive(&entry) {
        return Err(LineError::Directive);
    }
    Ok(entry)
}

/// Whether `text` holds a `;`, and whether it holds a `(` or a `)`, outside every word of
/// `places`. One pass over the text with a cursor over the places, which the cut pushes in order
/// and which do not overlap, so the check is linear in the text and the words. A scan of every place
/// for each such byte was quadratic, and one long line of quoted `;` held a worker of the runtime
/// for seconds (review of task 10, R10A-1).
fn bare_syntax(text: &str, places: &[Range<usize>]) -> (bool, bool) {
    let (mut comment, mut grouping) = (false, false);
    let mut next = 0;
    for (at, byte) in text.bytes().enumerate() {
        step();
        while places.get(next).is_some_and(|place| place.end <= at) {
            next += 1;
            step();
        }
        let inside = places.get(next).is_some_and(|place| place.start <= at);
        match byte {
            b';' if !inside => comment = true,
            b'(' | b')' if !inside => grouping = true,
            _ => {}
        }
    }
    (comment, grouping)
}

#[cfg(test)]
thread_local! {
    /// The steps of [`bare_syntax`] on this thread, so a test holds the check to a linear count.
    static STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One step of [`bare_syntax`], which a test counts.
#[cfg(test)]
fn step() {
    STEPS.with(|steps| steps.set(steps.get() + 1));
}

#[cfg(not(test))]
fn step() {}

/// The word of the data of the signer type `rtype` that holds a name an origin can complete: the
/// next name of NSEC, and the signer of RRSIG (RFC 4034 sections 4.2 and 3.2). The other types that
/// a signer makes hold no name, and the generic form holds octets alone.
fn signer_name(rtype: RecordType, data: &[Word]) -> Option<&Word> {
    if data.first().is_some_and(generic) {
        return None;
    }
    match rtype {
        RecordType::NSEC => data.first(),
        RecordType::RRSIG => data.get(7),
        _ => None,
    }
}

/// The record of `entry` against `origin`, by the rules of a record line of a master file: the
/// owner, one lifetime and one class at most in either order, the type and the data. A line that
/// states no lifetime has none: no `$TTL` gives one.
fn record_of(entry: &Entry, origin: &Name<'static>) -> Result<Read, LineError> {
    let line = entry.line;
    let problem = |problem: Problem| LineError::Record(problem);
    let (first, mut rest) = entry.words.split_first().ok_or(LineError::Empty)?;
    let owner = name_of(first, origin, line).map_err(refused)?;
    let (mut lifetime, mut class) = (None, false);
    loop {
        let Some(word) = rest.first() else {
            return Err(problem(Problem::NothingAfterTheOwner));
        };
        if word.quoted() {
            break;
        }
        if lifetime.is_none() && is_lifetime(word.text()) {
            lifetime = Some(ttl_of(word, line).map_err(refused)?);
        } else if !class && is_class(word.text()) {
            class = true;
            if !ACCEPTED_CLASSES
                .iter()
                .any(|name| word.text().eq_ignore_ascii_case(name))
            {
                return Err(problem(Problem::Class {
                    word: word.text().to_owned(),
                }));
            }
        } else {
            break;
        }
        rest = rest.get(1..).unwrap_or_default();
    }
    let (word, data) = rest
        .split_first()
        .ok_or(problem(Problem::NothingAfterTheOwner))?;
    plain(word, line).map_err(refused)?;
    let kind = if word.text().eq_ignore_ascii_case("ANAME") {
        match data {
            [first, ..] if generic(first) => return Err(problem(Problem::AnameGeneric)),
            [target] => Kind::Aname(name_of(target, origin, line).map_err(refused)?),
            _ => return Err(problem(Problem::AnameWords)),
        }
    } else {
        let rtype = RecordType::parse(word.text()).ok_or_else(|| {
            problem(Problem::UnknownType {
                word: word.text().to_owned(),
            })
        })?;
        if not_record_data(rtype) {
            return Err(problem(Problem::NotRecordData { rtype }));
        }
        if SIGNED.contains(&rtype) {
            // Its name is read under each origin, so a relative name of a signer type is a
            // relative name, and only an absolute line is `signer-type` (review of task 10,
            // R10A-2). Data that does not read keeps `signer-type`.
            let named = signer_name(rtype, data).and_then(|word| name_of(word, origin, line).ok());
            Kind::Signed(rtype, named)
        } else if !HELD.contains(&rtype) && !data.first().is_some_and(generic) {
            return Err(problem(Problem::TypeNotHeld { rtype }));
        } else {
            Kind::Record(
                RData::from_text(rtype, data, origin).map_err(|refusal| problem(refusal.into()))?,
            )
        }
    };
    Ok(Read {
        owner,
        lifetime,
        kind,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
