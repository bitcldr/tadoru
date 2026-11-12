//! The line of a record for a zone, and the types that the change of records takes
//! (`11-console-parity/03-dns-client.md`, "The line for a zone", review DC-P-011).
//!
//! A record that came from somewhere else, such as a reply of the DNS client, goes into a zone as
//! one line of `add` of the change of records. The line is the line of the export
//! ([`Zone::master_line`]), and it counts only where [`read_line`] reads it back into the same
//! record. A record that a zone cannot hold has no line, and [`NotAddable`] says why.

use dns_proto::{Class, RData, Record, RecordType};

use crate::Zone;
use crate::master::{Line, made_by_a_signer, not_record_data, read_line};

/// Why a record does not go into a zone as a line of the change of records.
///
/// A detail enum, not the crate error (`06-rust-style.md`). [`addable`] judges the type alone, so
/// it gives `Soa`, `SignerType`, `Opt` and `NotData`, and never `Class` or `Data`. [`record_line`]
/// gives every reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotAddable {
    #[error("a zone holds records of class IN alone")]
    Class,
    #[error("the serial moves by the scheme of the zone, and a SOA changes through a freeze")]
    Soa,
    #[error("a signer makes records of this type")]
    SignerType,
    #[error("OPT is the metadata of a message, not the data of a record")]
    Opt,
    #[error(
        "the type is reserved, a question or the metadata of a message, not the data of a record"
    )]
    NotData,
    /// Data that does not read back as its type in a zone: data that stays opaque for a type with a
    /// variant, such as a HINFO that holds one string, or data that breaks a rule of its type, such
    /// as a TLSA with a hash of the wrong length (ADR-066).
    #[error("the data does not read as its type in a zone, or breaks a rule of its type")]
    Data,
}

impl NotAddable {
    /// The token of the reason, which `not_addable` of an answer of the DNS client gives.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Class => "class",
            Self::Soa => "soa",
            Self::SignerType => "signer-type",
            Self::Opt => "opt",
            Self::NotData => "not-data",
            Self::Data => "data",
        }
    }
}

/// Whether the change of records takes records of `rtype`, by their type alone.
///
/// It refuses OPT (`Opt`), the reserved types 0 and 65535 and the types 128 to 255 of questions and
/// of the metadata of a message (`NotData`), the SOA (`Soa`), and the five types that a signer
/// makes (`SignerType`). The checks of [`crate::Edit`] read this list, so the two cannot part.
/// CDS and CDNSKEY are taken: a child publishes them for its parent (RFC 7344), and the reader of a
/// zone takes them in the generic form. NULL (type 10) is taken too, in the generic form, as the
/// reader of a zone of this server takes it. RFC 1035 section 3.3.10 keeps NULL out of a master
/// file, so that is a policy of this server, not of an RFC.
pub fn addable(rtype: RecordType) -> Result<(), NotAddable> {
    if rtype == RecordType::OPT {
        return Err(NotAddable::Opt);
    }
    if not_record_data(rtype) {
        return Err(NotAddable::NotData);
    }
    if rtype == RecordType::SOA {
        return Err(NotAddable::Soa);
    }
    if made_by_a_signer(rtype) {
        return Err(NotAddable::SignerType);
    }
    Ok(())
}

/// The line of `record` for `add` of the change of records, or why it has none.
///
/// The line is [`Zone::master_line`]: the owner in full, the lifetime, `IN`, the type, and the data
/// in the form that the reader of a zone reads. That is the text form of the types that a zone
/// reads as text, and the generic form of RFC 3597 section 5 for every other type and for data
/// that the text form cannot hold. So the line is the `record` of `GET /api/zones/{id}/records`
/// for the same record, octet for octet.
///
/// A line is given only where [`read_line`] reads it back into the same owner, case included, the
/// same lifetime, the same type, and the same octets of the data with every name in full. Octets
/// rather than equality of the data, because a name compares without case. The read runs twice,
/// once for each origin of the reader. Each read is linear in the line, but for the sort of the
/// parameters of an SVCB. The line of a record of 65,535 octets of data is at most about 290 KB:
/// 132 KB in the generic form, 262 KB for a TXT of escapes, and 284 KB for an SVCB in AliasMode
/// whose `mandatory` lists the keys 1 to 32,764 (review RL-001).
pub fn record_line(record: &Record<'_>) -> Result<String, NotAddable> {
    if record.class != Class::IN {
        return Err(NotAddable::Class);
    }
    addable(record.record_type())?;
    let line = Zone::master_line(record);
    match read_line(&line) {
        Ok(read) if is_record(&read, record) => Ok(line),
        _ => Err(NotAddable::Data),
    }
}

/// Whether `read`, a line as the reader read it, is `record`: a record of the same owner, case
/// included, the lifetime of `record`, the same type, and the same octets of the data with every
/// name in full. Octets rather than equality of the data, because a name compares without case.
fn is_record(read: &Line, record: &Record<'_>) -> bool {
    let Line::Record {
        owner,
        lifetime,
        rdata,
    } = read
    else {
        return false;
    };
    let wire = |rdata: &RData<'_>| {
        let mut out = Vec::new();
        rdata.write(&mut out);
        out
    };
    owner.eq_exact(&record.name)
        && *lifetime == Some(record.ttl)
        && rdata.record_type() == record.record_type()
        && wire(rdata) == wire(&record.rdata)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
