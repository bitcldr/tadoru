//! The text of `secondary.zone`, the copy of a secondary on the disk: five header lines, then one
//! line for each record of the copy.
//!
//! ```text
//! ;tadoru secondary copy, form 1
//! ;serial=2026112901
//! ;from=10.0.0.53:53
//! ;transferred=2026-11-29T10:00:00Z
//! ;expires=2026-12-06T10:00:00Z
//! ```
//!
//! Each header line is a comment to the reader of a master file, so the whole text reads as one.
//! `expires` is the deadline that the load of the copy set. Each record is a record as the primary
//! sent it ([`Copy::received`]), on one line: the owner in full, its own lifetime, the class, the
//! type and the data. So the text needs no `$ORIGIN` and no `$TTL`, and a set keeps the lifetimes
//! that its primary sent.
//!
//! The data is the text form of [`Zone::master_line`] where that line reads back into the same
//! record and is no longer than the generic form of RFC 3597 section 5, `\# <length> <hex>`. Else
//! it is the generic form: a copy holds what its primary sent, such as an HINFO of one string or a
//! TLSA with an empty hash, which no text form holds. A record of a type that a signer makes,
//! which the copy of the root holds ([`RootRecords`]), is always in the generic form, because a
//! zone file never holds those types. The reader of a copy ([`Copy::read`],
//! [`RootRecords::read`]) reads the generic form as the wire reader reads the octets, so each
//! record reads back as itself, byte for byte, and as the variant of its type, such as
//! `RData::Rrsig`. It builds the copy again by the rules of a copy, not by those of a zone file.
//! Each line is then at most [`Copy::MAX_LINE`] octets, and the text at most [`Copy::MAX_TEXT`],
//! the bound that the writer and the reader of the file share. Pure: `zone-store` writes the file
//! and reads it.

use std::net::SocketAddr;
use std::time::SystemTime;

use dns_proto::{Name, Record, Serial};

use super::timers::{moment, whole_seconds};
use super::{Copy, CopyError, RootRecords};
use crate::civil::{moment_of, moment_text};
use crate::export::write_generic;
use crate::master::{self, Files};
use crate::record_line::is_record;
use crate::{Zone, ZoneError, ZoneId, canonical_order, made_by_a_signer, read_line};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The name of the file, which a refusal of one of its lines names.
pub const COPY_FILE: &str = "secondary.zone";

/// The first line of the text, with the form of the text.
const FORM: &str = ";tadoru secondary copy, form 1";

/// The most octets of the header lines: five lines, of which the longest holds an IPv6 address
/// with its zone and its port.
const HEADER: usize = 512;

/// The most octets of the owner of a record in text: each octet of its 255 on the wire written as
/// `\DDD` at most.
const OWNER: usize = 4 * 255;

/// The most octets of the words of a line around its owner and its data: a lifetime of ten
/// digits, a class, a type, the spaces between them, `\#`, the length and the line end.
const AROUND: usize = 10 + 10 + 16 + 4 + 2 + 1 + 5 + 1 + 1;

impl Copy {
    /// The most octets of one line of the text of a copy, its line end included: the line of a
    /// record in the generic form with the longest owner and data of
    /// [`RData::MAX_LEN`](dns_proto::RData::MAX_LEN) octets. A line in the text form is never
    /// longer than that record in the generic form.
    pub const MAX_LINE: usize = OWNER + AROUND + 2 * dns_proto::RData::MAX_LEN;

    /// The most octets of the text of a copy: its header lines and
    /// [`MAX_RECORDS`](crate::MAX_RECORDS) lines at their longest. [`Copy::whole`] holds no more
    /// records, so the text of every copy fits, and its reader takes all of it. Some gigabytes,
    /// in a `u64`, so a build where a `usize` is smaller holds it too.
    pub const MAX_TEXT: u64 = HEADER as u64 + crate::MAX_RECORDS as u64 * Self::MAX_LINE as u64;
}

/// The header lines of `secondary.zone`: the serial of the copy, the primary that gave it, the time
/// of its transfer, and the deadline that its load set. Each time is in whole seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyHeader {
    serial: Serial,
    from: SocketAddr,
    transferred: SystemTime,
    expires: SystemTime,
}

/// A field of the header of `secondary.zone`, in the order of its lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyField {
    Serial,
    From,
    Transferred,
    Expires,
}

impl CopyField {
    /// The fields, in the order of the lines after the first.
    const ALL: [Self; 4] = [Self::Serial, Self::From, Self::Transferred, Self::Expires];

    /// The key of the field in its line.
    pub fn key(self) -> &'static str {
        match self {
            Self::Serial => "serial",
            Self::From => "from",
            Self::Transferred => "transferred",
            Self::Expires => "expires",
        }
    }
}

/// Why the header lines of a `secondary.zone` did not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CopyHeaderError {
    /// The first line is not the first line of a copy of this form.
    #[error("line 1 is not `;tadoru secondary copy, form 1`")]
    Form,
    /// The line of a field is missing, names another key, or holds a value that does not read.
    #[error("line {line} does not hold `;{}=` with a value that reads", field.key())]
    Field { line: usize, field: CopyField },
}

/// Why the text of a `secondary.zone` did not read as a copy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CopyReadError {
    /// The header lines.
    #[error("secondary.zone: {0}")]
    Header(#[from] CopyHeaderError),
    /// A line that the reader of a master file refuses, which names its line in `secondary.zone`.
    #[error(transparent)]
    Line(ZoneError),
    /// An ANAME line or a record turned off, which no transfer gives.
    #[error("secondary.zone holds an ANAME line or a record turned off, which no transfer gives")]
    NotTransferred,
    /// The records break a rule of a copy.
    #[error(transparent)]
    Refused(#[from] CopyError),
    /// The serial of the header is not the serial of the SOA record of the copy.
    #[error("secondary.zone names the serial {header}, and its SOA record holds {soa}")]
    Serial { header: Serial, soa: Serial },
}

impl CopyHeader {
    /// The header lines at the start of `text`, the five lines of the module documentation, each
    /// ended by a line feed, with no space and no other key. A serial is decimal digits alone, and
    /// a time is `YYYY-MM-DDTHH:MM:SSZ`.
    pub fn read(text: &str) -> Result<Self, CopyHeaderError> {
        let mut lines = text.split_inclusive('\n');
        if lines.next() != Some(&format!("{FORM}\n")[..]) {
            return Err(CopyHeaderError::Form);
        }
        let mut values = [""; 4];
        for (at, field) in CopyField::ALL.into_iter().enumerate() {
            let refused = CopyHeaderError::Field {
                line: at + 2,
                field,
            };
            values[at] = lines
                .next()
                .and_then(|line| line.strip_suffix('\n'))
                .and_then(|line| line.strip_prefix(';'))
                .and_then(|line| line.strip_prefix(field.key()))
                .and_then(|line| line.strip_prefix('='))
                .ok_or(refused)?;
        }
        let refused = |at: usize| CopyHeaderError::Field {
            line: at + 2,
            field: CopyField::ALL[at],
        };
        let [serial, from, transferred, expires] = values;
        let serial = Some(serial)
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u32>().ok())
            .ok_or_else(|| refused(0))?;
        let from = from.parse::<SocketAddr>().map_err(|_| refused(1))?;
        let transferred = moment_of(transferred).ok_or_else(|| refused(2))?;
        let expires = moment_of(expires).ok_or_else(|| refused(3))?;
        Ok(Self {
            serial: Serial::new(serial),
            from,
            transferred: moment(transferred),
            expires: moment(expires),
        })
    }

    /// The serial of the copy.
    pub fn serial(&self) -> Serial {
        self.serial
    }

    /// The primary that gave the copy.
    pub fn from(&self) -> SocketAddr {
        self.from
    }

    /// When the transfer of the copy ended.
    pub fn transferred(&self) -> SystemTime {
        self.transferred
    }

    /// The deadline that the load of the copy set.
    pub fn expires(&self) -> SystemTime {
        self.expires
    }

    /// The five header lines, each ended by a line feed.
    fn to_text(&self) -> String {
        let time = |at: SystemTime| moment_text(whole_seconds(at));
        format!(
            "{FORM}\n;serial={}\n;from={}\n;transferred={}\n;expires={}\n",
            self.serial.value(),
            self.from,
            time(self.transferred),
            time(self.expires),
        )
    }
}

impl Copy {
    /// The text of `secondary.zone` for this copy, which the primary `from` gave in a transfer that
    /// ended at `transferred`, and whose load sets the deadline `expires`: the header lines with
    /// the serial of the copy, then the line of each record as the primary sent it, in canonical
    /// order (RFC 4034 section 6.1), in the text form or the generic form of the module
    /// documentation. At most [`Copy::MAX_TEXT`] octets.
    pub fn to_text(
        &self,
        from: SocketAddr,
        transferred: SystemTime,
        expires: SystemTime,
    ) -> String {
        let header = header_of(self.zone.soa.serial, from, transferred, expires);
        text_of(&header, self.received())
    }

    /// The copy of the zone `id` at `apex` that `text`, the text of a `secondary.zone`, holds, with
    /// its header. The header reads first, then the text as one master file, whose records are
    /// the records as the primary sent them, and build the copy by the rules of [`Copy::whole`].
    /// So a copy that loaded with warnings loads again with the same warnings. The serial of the
    /// header must be that of the SOA record.
    pub fn read(
        id: ZoneId,
        apex: Name<'static>,
        text: &str,
    ) -> Result<(CopyHeader, Self), CopyReadError> {
        let (header, records) = records_of(&id, &apex, text)?;
        let copy = Self::whole(id, apex, records)?;
        same_serial(&header, copy.zone.soa.serial)?;
        Ok((header, copy))
    }
}

impl RootRecords {
    /// The text of `secondary.zone` for this copy of the root, as [`Copy::to_text`] writes the
    /// text of a copy: the header lines, then the line of each record in canonical order, each
    /// record that a signer makes in the generic form. At most [`Copy::MAX_TEXT`] octets, because
    /// the copy holds at most [`MAX_RECORDS`](crate::MAX_RECORDS) records.
    pub fn to_text(
        &self,
        from: SocketAddr,
        transferred: SystemTime,
        expires: SystemTime,
    ) -> String {
        let header = header_of(self.serial(), from, transferred, expires);
        text_of(&header, self.received())
    }

    /// The copy of the root of the zone `id` that `text`, the text of a `secondary.zone`, holds,
    /// with its header, as [`Copy::read`] reads a copy, by the rules of [`RootRecords::whole`].
    /// The records that a signer makes read back from the generic form as the variants of their
    /// types. The serial of the header must be that of the SOA record.
    pub fn read(id: ZoneId, text: &str) -> Result<(CopyHeader, Self), CopyReadError> {
        let (header, records) = records_of(&id, &Name::root(), text)?;
        let copy = Self::whole(id, records)?;
        same_serial(&header, copy.serial())?;
        Ok((header, copy))
    }
}

/// The header of a copy at `serial`, each time in whole seconds.
fn header_of(
    serial: Serial,
    from: SocketAddr,
    transferred: SystemTime,
    expires: SystemTime,
) -> CopyHeader {
    CopyHeader {
        serial,
        from,
        transferred: moment(whole_seconds(transferred)),
        expires: moment(whole_seconds(expires)),
    }
}

/// The text of a copy: the lines of `header`, then the line of each of `records` in canonical
/// order, each ended by a line feed.
fn text_of<'r>(header: &CopyHeader, records: impl Iterator<Item = &'r Record<'static>>) -> String {
    let mut records: Vec<_> = records.collect();
    records.sort_by(|one, other| canonical_order(one, other));
    records
        .into_iter()
        .fold(header.to_text(), |mut text, record| {
            text.push_str(&line_of(record));
            text.push('\n');
            text
        })
}

/// The header of `text`, the text of a `secondary.zone` of the zone `id` at `apex`, and its
/// records as the reader of a copy reads them, before any rule of a copy.
fn records_of(
    id: &ZoneId,
    apex: &Name<'static>,
    text: &str,
) -> Result<(CopyHeader, Vec<Record<'static>>), CopyReadError> {
    let header = CopyHeader::read(text)?;
    let limit = usize::try_from(Copy::MAX_TEXT).unwrap_or(usize::MAX);
    let file = master::read_files(&Files::for_copy(text, limit), apex).map_err(|in_file| {
        CopyReadError::Line(ZoneError::Line {
            id: id.clone(),
            file: COPY_FILE.to_owned(),
            line: in_file.refused.line,
            problem: in_file.refused.problem,
        })
    })?;
    if !file.anames.is_empty() || !file.off.is_empty() {
        return Err(CopyReadError::NotTransferred);
    }
    Ok((header, file.records))
}

/// Refuses a copy whose SOA record holds another serial, `soa`, than its header.
fn same_serial(header: &CopyHeader, soa: Serial) -> Result<(), CopyReadError> {
    match soa == header.serial {
        true => Ok(()),
        false => Err(CopyReadError::Serial {
            header: header.serial,
            soa,
        }),
    }
}

/// The line of `record` in the text of a copy, with no line end: for a type that a signer makes,
/// the owner, the lifetime, the class and the type with the data in the generic form, which the
/// reader of a copy reads back as the same octets. For any other type, the line of
/// [`Zone::master_line`] where it reads back into the same record, case and lifetime included,
/// and is no longer than the generic form; else the generic form.
fn line_of(record: &Record<'_>) -> String {
    let generic = generic_line(record);
    // A guard: no text form of a signer type reads back, so the test below would fall back to
    // the generic form anyway. This says the rule, and skips the work of the text form.
    if made_by_a_signer(record.record_type()) {
        return generic;
    }
    let text = Zone::master_line(record);
    let reads_back = || read_line(&text).is_ok_and(|read| is_record(&read, record));
    match text.len() <= generic.len() && reads_back() {
        true => text,
        false => generic,
    }
}

/// The line of `record` with its data in the generic form of RFC 3597 section 5.
fn generic_line(record: &Record<'_>) -> String {
    let mut line = format!(
        "{} {} {} {} ",
        record.name,
        record.ttl.seconds(),
        record.class,
        record.record_type()
    );
    // Writing to a `String` does not fail.
    let _ = write_generic(&mut line, &record.rdata);
    line
}
