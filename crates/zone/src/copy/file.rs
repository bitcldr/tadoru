//! The text of `secondary.zone`, the copy of a secondary on the disk: six to eight header lines,
//! then one line for each record of the copy.
//!
//! ```text
//! ;tadoru secondary copy, form 2
//! ;serial=2026112901
//! ;from=10.0.0.53:53
//! ;transferred=2026-11-29T10:00:00Z
//! ;expires=2026-12-06T10:00:00Z
//! ;zonemd=verified 1 1
//! ```
//!
//! Each header line is a comment to the reader of a master file, so the whole text reads as one.
//! `expires` is the deadline that the load of the copy set. `zonemd` is the mark of the copy
//! ([`CopyMark`]): what the ZONEMD verification of its load found. The mark is written with the
//! copy, in the same file, so a copy and its mark never part. The writer writes this form, form 2,
//! for a copy whose transfer no TSIG key signed. The reader also reads form 1, which an older build
//! wrote: the same lines with no `zonemd`, so a copy of form 1 has no mark. A copy of form 1 whose
//! sixth line is a line of the mark is refused, because no build wrote one.
//!
//! The writer writes form 3 for a copy whose transfer a TSIG key signed: the lines of form 2 under
//! the first line `;tadoru secondary copy, form 3`, then a seventh line with the name of the key,
//! such as `;tsig=xfr.example.`. So a start reads which key proved the copy on the disk. A copy of
//! form 2 whose seventh line is a line of the key is refused, because no build wrote one. Any other
//! first line is refused.
//!
//! A copy that came over TLS or QUIC holds one more line after the last line of its form 2 or form
//! 3, the line of its transport ([`CopyOver`]): `;over=tls` or `;over=quic`. A copy over plain TCP
//! holds no such line, so its text is the text of a build before the line, byte for byte, and a
//! header with no line reads as `tcp`. The value is a word of at most 16 octets: lower-case ASCII
//! letters, digits and `-`, the first a letter. A word that this build does not know, `tcp` among
//! them, reads as [`StoredOver::Unknown`], and the copy reads and serves. A value that is not a
//! word refuses the text. Form 1 holds no such line. The rule for a later field of the header: a
//! new form where an older reader must not serve the copy, and an optional line where it can,
//! after the line of the transport. An older build reads the line of the transport as a comment,
//! as every header line is, and serves the copy.
//!
//! Each record is a record as the primary sent it ([`Copy::received`]), on one line: the owner in
//! full, its own lifetime, the class, the type and the data. So the text needs no `$ORIGIN` and no
//! `$TTL`, and a set keeps the lifetimes that its primary sent.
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

use std::fmt;
use std::net::SocketAddr;
use std::time::SystemTime;

use dns_proto::{Name, Record, Serial};

use super::over::{self, CopyOver, StoredOver};
use super::timers::{moment, whole_seconds};
use super::{Copy, CopyError, RootRecords, Signer};
use crate::civil::{moment_of, moment_text};
use crate::export::write_generic;
use crate::master::{self, Files};
use crate::record_line::is_record;
use crate::zonemd::{HashAlgorithm, Scheme, ZonemdOutcome};
use crate::{Zone, ZoneError, ZoneId, canonical_order, made_by_a_signer, read_line};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod mark_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod key_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod over_tests;

/// The name of the file, which a refusal of one of its lines names.
pub const COPY_FILE: &str = "secondary.zone";

/// The first line of a text of form 1, which an older build wrote: five header lines, with no mark.
const FORM_1: &str = ";tadoru secondary copy, form 1";

/// The first line of a text of form 2, which this build writes for a copy of no TSIG key: six
/// header lines, of which the last holds the mark.
const FORM_2: &str = ";tadoru secondary copy, form 2";

/// The first line of a text of form 3, which this build writes for a copy that a TSIG key signed:
/// the six lines of form 2 and a seventh with the name of the key.
const FORM_3: &str = ";tadoru secondary copy, form 3";

/// The most octets of the header lines: up to eight lines, of which the longest holds an IPv6
/// address with its zone and its port, and the line of a key whose name of 255 octets writes each
/// octet as `\DDD`. The lines other than the line of the key fit in 512 octets, the line of the
/// transport with its longest word among them.
const HEADER: usize = 512 + KEY_LINE;

/// The most octets of the line of the key: `;tsig=`, the name in text and the line feed.
const KEY_LINE: usize = 6 + 4 * 255 + 1;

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

    /// The most octets of the header lines of the text of a copy, so a reader of the header alone
    /// reads this and one line more.
    pub const MAX_HEADER: usize = HEADER;

    /// The most octets of the text of a copy: its header lines and
    /// [`MAX_RECORDS`](crate::MAX_RECORDS) lines at their longest. [`Copy::whole`] holds no more
    /// records, so the text of every copy fits, and its reader takes all of it. Some gigabytes,
    /// in a `u64`, so a build where a `usize` is smaller holds it too.
    pub const MAX_TEXT: u64 = HEADER as u64 + crate::MAX_RECORDS as u64 * Self::MAX_LINE as u64;
}

/// The mark of a copy: what the ZONEMD verification of the load of the copy found, which the line
/// `;zonemd=` of its `secondary.zone` holds. A start reads it to tell a copy that this server
/// verified, which the disk then changed, from a copy that no build verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyMark {
    /// `verified <scheme> <algorithm>`: a record of this pair verified the copy. The line holds
    /// the numbers of the two registries of RFC 8976, such as `verified 1 1` for SHA-384.
    Verified {
        scheme: Scheme,
        algorithm: HashAlgorithm,
    },
    /// `absent`: the apex held no ZONEMD record.
    Absent,
    /// `unsupported`: every apex ZONEMD record had a pair that this build does not support.
    Unsupported,
    /// `off`: no verification ran, because the value of the zone was `off`.
    Off,
}

impl CopyMark {
    /// The mark of a copy that loads after a verification that found `outcome`. `None` for
    /// [`ZonemdOutcome::Failed`]: a copy that fails its verification never loads, so no file holds
    /// its mark.
    pub fn of(outcome: &ZonemdOutcome) -> Option<Self> {
        match outcome {
            ZonemdOutcome::Verified { scheme, algorithm } => Some(Self::Verified {
                scheme: *scheme,
                algorithm: *algorithm,
            }),
            ZonemdOutcome::Absent => Some(Self::Absent),
            ZonemdOutcome::Unsupported { .. } => Some(Self::Unsupported),
            ZonemdOutcome::Failed(_) => None,
        }
    }

    /// The mark that `text` holds, or `None` where `text` is not the very text that the mark
    /// writes: `verified`, one space, the number of a scheme that this build supports, one space
    /// and the number of a supported algorithm, each in decimal with no leading zero, or
    /// `absent`, `unsupported` or `off`. The case counts, and no space comes before or after.
    pub fn parse(text: &str) -> Option<Self> {
        let mark = match text {
            "absent" => Self::Absent,
            "unsupported" => Self::Unsupported,
            "off" => Self::Off,
            _ => {
                let (scheme, algorithm) = text.strip_prefix("verified ")?.split_once(' ')?;
                Self::Verified {
                    scheme: Scheme::from_value(scheme.parse().ok()?)?,
                    algorithm: HashAlgorithm::from_value(algorithm.parse().ok()?)?,
                }
            }
        };
        // A number with a leading zero or a `+` reads as the number, and writes back without
        // them. So the text must be the very one that the mark writes.
        (mark.to_string() == text).then_some(mark)
    }
}

/// The text of the mark in its line: `verified 1 1`, `absent`, `unsupported` or `off`.
impl fmt::Display for CopyMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified { scheme, algorithm } => {
                write!(f, "verified {} {}", scheme.value(), algorithm.value())
            }
            Self::Absent => f.write_str("absent"),
            Self::Unsupported => f.write_str("unsupported"),
            Self::Off => f.write_str("off"),
        }
    }
}

/// The header lines of `secondary.zone`: the serial of the copy, the primary that gave it, the time
/// of its transfer, the deadline that its load set, and its mark. Each time is in whole seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyHeader {
    serial: Serial,
    from: SocketAddr,
    transferred: SystemTime,
    expires: SystemTime,
    /// `None` for a text of form 1.
    mark: Option<CopyMark>,
    /// The TSIG key that signed the transfer of the copy, from a text of form 3, or `None`.
    key: Option<Name<'static>>,
    /// The transport of the transfer of the copy: `tcp` where the header holds no line of it.
    over: StoredOver,
}

/// A field of the header of `secondary.zone`, in the order of its lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyField {
    Serial,
    From,
    Transferred,
    Expires,
    /// The mark, on line 6 of a text of form 2 or form 3.
    Zonemd,
    /// The TSIG key, on line 7 of a text of form 3 alone.
    Tsig,
    /// The transport, on the line after the last line of a text of form 2 or form 3, where it
    /// stands.
    Over,
}

impl CopyField {
    /// The fields of every form, in the order of the lines after the first.
    const DATED: [Self; 4] = [Self::Serial, Self::From, Self::Transferred, Self::Expires];

    /// The key of the field in its line.
    pub fn key(self) -> &'static str {
        match self {
            Self::Serial => "serial",
            Self::From => "from",
            Self::Transferred => "transferred",
            Self::Expires => "expires",
            Self::Zonemd => "zonemd",
            Self::Tsig => "tsig",
            Self::Over => "over",
        }
    }
}

/// Why the header lines of a `secondary.zone` did not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CopyHeaderError {
    /// The first line is not the first line of a copy of form 1, form 2 or form 3, such as a copy
    /// of a later form that a newer build wrote.
    #[error(
        "line 1 is not `;tadoru secondary copy, form 1`, `;tadoru secondary copy, form 2` or \
         `;tadoru secondary copy, form 3`"
    )]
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
    /// The header lines at the start of `text`, the lines of the module documentation, each
    /// ended by a line feed, with no space and no other key: seven lines for form 3, six for form
    /// 2, whose seventh line must not be a line of the key, and five with no mark for form 1, whose
    /// sixth line must not be a line of the mark or of the transport. Form 2 and form 3 can hold
    /// one line of the transport more. A serial is decimal digits alone, a time is
    /// `YYYY-MM-DDTHH:MM:SSZ`, a mark is a text that [`CopyMark::parse`] reads, a key is a name in
    /// lower case as [`Name`] writes it, with its last dot, and a transport is a word of the module
    /// documentation.
    pub fn read(text: &str) -> Result<Self, CopyHeaderError> {
        let mut lines = text.split_inclusive('\n');
        let (marked, keyed) = match lines.next().and_then(|line| line.strip_suffix('\n')) {
            Some(FORM_1) => (false, false),
            Some(FORM_2) => (true, false),
            Some(FORM_3) => (true, true),
            _ => return Err(CopyHeaderError::Form),
        };
        let mut value = |line: usize, field: CopyField| {
            lines
                .next()
                .and_then(|text| text.strip_suffix('\n'))
                .and_then(|text| text.strip_prefix(';'))
                .and_then(|text| text.strip_prefix(field.key()))
                .and_then(|text| text.strip_prefix('='))
                .ok_or(CopyHeaderError::Field { line, field })
        };
        let mut values = [""; 4];
        for (at, field) in CopyField::DATED.into_iter().enumerate() {
            values[at] = value(at + 2, field)?;
        }
        // The mark is the line after the dated fields.
        let mark_line = CopyField::DATED.len() + 2;
        let mark = match marked {
            true => Some(value(mark_line, CopyField::Zonemd)?),
            false => None,
        };
        let key_line = mark_line + 1;
        let key = match keyed {
            true => Some(value(key_line, CopyField::Tsig)?),
            false => None,
        };
        // The line after the last line of the form.
        let next = lines.next();
        // No build wrote a line of the mark into form 1. Such a line says that the first line was
        // changed from form 2, so the copy is damaged, and it must not read as a copy with no mark.
        // No build wrote a line of the transport into form 1 either.
        if !marked {
            let field = match next {
                Some(line) if line.starts_with(";zonemd=") => Some(CopyField::Zonemd),
                Some(line) if line.starts_with(";over=") => Some(CopyField::Over),
                _ => None,
            };
            if let Some(field) = field {
                return Err(CopyHeaderError::Field {
                    line: mark_line,
                    field,
                });
            }
        }
        // No build wrote a line of the key into form 2 either.
        if marked && !keyed && next.is_some_and(|line| line.starts_with(";tsig=")) {
            return Err(CopyHeaderError::Field {
                line: key_line,
                field: CopyField::Tsig,
            });
        }
        // The line of the transport, where form 2 or form 3 holds it. A header with none is a copy
        // over plain TCP, as every copy that a build before the line wrote is.
        let over_line = if keyed { key_line + 1 } else { key_line };
        let over = match next.and_then(|line| line.strip_prefix(";over=")) {
            Some(value) if marked => over::read_word(value).ok_or(CopyHeaderError::Field {
                line: over_line,
                field: CopyField::Over,
            })?,
            _ => StoredOver::Known(CopyOver::Tcp),
        };
        let refused = |at: usize| CopyHeaderError::Field {
            line: at + 2,
            field: CopyField::DATED[at],
        };
        let [serial, from, transferred, expires] = values;
        let serial = Some(serial)
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u32>().ok())
            .ok_or_else(|| refused(0))?;
        let from = from.parse::<SocketAddr>().map_err(|_| refused(1))?;
        let transferred = moment_of(transferred).ok_or_else(|| refused(2))?;
        let expires = moment_of(expires).ok_or_else(|| refused(3))?;
        let mark = match mark {
            Some(text) => Some(CopyMark::parse(text).ok_or(CopyHeaderError::Field {
                line: mark_line,
                field: CopyField::Zonemd,
            })?),
            None => None,
        };
        // The name must be the very text that the writer writes, so the key reads back as itself.
        let key = match key {
            Some(text) => Some(
                Name::from_text(text)
                    .filter(|name| name.to_string() == text && !name.is_root())
                    .filter(|_| !text.bytes().any(|byte| byte.is_ascii_uppercase()))
                    .ok_or(CopyHeaderError::Field {
                        line: key_line,
                        field: CopyField::Tsig,
                    })?,
            ),
            None => None,
        };
        Ok(Self {
            serial: Serial::new(serial),
            from,
            transferred: moment(transferred),
            expires: moment(expires),
            mark,
            key,
            over,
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

    /// The mark of the copy, or `None` for a text of form 1, which an older build wrote and no
    /// build marked.
    pub fn mark(&self) -> Option<CopyMark> {
        self.mark
    }

    /// The TSIG key that signed the transfer of the copy, or `None` for a text of form 1 or form
    /// 2, which no key signed.
    pub fn key(&self) -> Option<&Name<'static>> {
        self.key.as_ref()
    }

    /// The transport of the transfer of the copy: `tcp` where the header holds no line of it, and
    /// [`StoredOver::Unknown`] for a word that this build does not know.
    pub fn over(&self) -> StoredOver {
        self.over
    }
}

impl Copy {
    /// The text of `secondary.zone` for this copy, which the primary `from` gave in a transfer that
    /// ended at `transferred`, whose load sets the deadline `expires`, and whose verification gave
    /// the mark `mark`: the header lines of form 2 with the serial of the copy, then the line of
    /// each record as the primary sent it, in canonical order (RFC 4034 section 6.1), in the text
    /// form or the generic form of the module documentation. At most [`Copy::MAX_TEXT`] octets.
    pub fn to_text(
        &self,
        from: SocketAddr,
        transferred: SystemTime,
        expires: SystemTime,
        mark: CopyMark,
    ) -> String {
        self.to_text_keyed(from, transferred, expires, mark, None, CopyOver::Tcp)
    }

    /// [`Copy::to_text`] for a copy whose transfer the TSIG key `key` signed, over the transport
    /// `over`: the header lines of form 3, with the line of the key, where `key` is some, then the
    /// line of the transport where `over` is not [`CopyOver::Tcp`]. With no key and over TCP, the
    /// text of [`Copy::to_text`].
    pub fn to_text_keyed(
        &self,
        from: SocketAddr,
        transferred: SystemTime,
        expires: SystemTime,
        mark: CopyMark,
        key: Option<&Name<'static>>,
        over: CopyOver,
    ) -> String {
        let dated = Dated {
            serial: self.zone.soa.serial,
            from,
            transferred,
            expires,
        };
        text_of(header_text(dated, mark, key, over), self.received())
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
        Self::read_by(id, apex, text, Signer::Refused)
    }

    /// [`Copy::read`] by the rules of [`Copy::whole_signed`]. The records that a signer makes read back
    /// from the generic form octet for octet.
    pub fn read_signed(
        id: ZoneId,
        apex: Name<'static>,
        text: &str,
    ) -> Result<(CopyHeader, Self), CopyReadError> {
        Self::read_by(id, apex, text, Signer::Taken)
    }

    fn read_by(
        id: ZoneId,
        apex: Name<'static>,
        text: &str,
        signer: Signer,
    ) -> Result<(CopyHeader, Self), CopyReadError> {
        let (header, records) = records_of(&id, &apex, text)?;
        let copy = Self::whole_by(id, apex, records, signer)?;
        same_serial(&header, copy.zone.soa.serial)?;
        Ok((header, copy))
    }
}

impl RootRecords {
    /// The text of `secondary.zone` for this copy of the root, as [`Copy::to_text`] writes the
    /// text of a copy: the header lines of form 2 with the mark `mark`, then the line of each
    /// record in canonical order, each record that a signer makes in the generic form. At most
    /// [`Copy::MAX_TEXT`] octets, because the copy holds at most
    /// [`MAX_RECORDS`](crate::MAX_RECORDS) records.
    pub fn to_text(
        &self,
        from: SocketAddr,
        transferred: SystemTime,
        expires: SystemTime,
        mark: CopyMark,
    ) -> String {
        let dated = Dated {
            serial: self.serial(),
            from,
            transferred,
            expires,
        };
        // The walk of the local root asks the root servers over plain TCP alone.
        text_of(
            header_text(dated, mark, None, CopyOver::Tcp),
            self.received(),
        )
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

/// The dated fields of a header: the serial of the copy, the primary that gave it, the end of its
/// transfer and the deadline that its load sets.
struct Dated {
    serial: Serial,
    from: SocketAddr,
    transferred: SystemTime,
    expires: SystemTime,
}

/// The header lines of a copy, each ended by a line feed, each time in whole seconds: the six lines
/// of form 2 where `key` is `None`, and else the seven lines of form 3, whose last names the key.
/// Then the line of the transport `over`, where it is not [`CopyOver::Tcp`], so the text of a copy
/// over TCP is the text of a build before the line. The writer writes no other form, so every copy
/// that it writes holds its mark.
fn header_text(
    dated: Dated,
    mark: CopyMark,
    key: Option<&Name<'static>>,
    over: CopyOver,
) -> String {
    let time = |at: SystemTime| moment_text(whole_seconds(at));
    let Dated {
        serial,
        from,
        transferred,
        expires,
    } = dated;
    let form = match key {
        Some(_) => FORM_3,
        None => FORM_2,
    };
    let mut text = format!(
        "{form}\n;serial={}\n;from={from}\n;transferred={}\n;expires={}\n;zonemd={mark}\n",
        serial.value(),
        time(transferred),
        time(expires),
    );
    if let Some(key) = key {
        text.push_str(&format!(";tsig={key}\n"));
    }
    if over != CopyOver::Tcp {
        text.push_str(&format!(";over={}\n", over.word()));
    }
    text
}

/// The text of a copy: the lines of `header`, then the line of each of `records` in canonical
/// order, each ended by a line feed.
fn text_of<'r>(header: String, records: impl Iterator<Item = &'r Record<'static>>) -> String {
    let mut records: Vec<_> = records.collect();
    records.sort_by(|one, other| canonical_order(one, other));
    records.into_iter().fold(header, |mut text, record| {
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
