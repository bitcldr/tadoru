//! What a zone that compiles holds that an operator wants to know about.

use dns_proto::{Name, RData, Record, RecordType};

use crate::zonemd::ZonemdFailure;
use crate::{ZoneError, ZoneId};

/// Something in a zone that compiles but that an operator wants to know about.
///
/// The zone is served. The caller that reads the zone for an operator logs each warning, because
/// this crate does no IO.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZoneWarning {
    /// A server of a cut that sits inside the cut and has no address in the zone. A resolver
    /// reaches the cut through its other servers, and never through this one.
    #[error(
        "zone {id} delegates {cut} to {server}, which is inside it and has no address. A resolver \
         cannot reach that server"
    )]
    Unreachable {
        id: ZoneId,
        cut: Name<'static>,
        server: Name<'static>,
    },
    /// An SVCB or HTTPS record in AliasMode, priority 0, that holds keys. A client ignores them
    /// (RFC 9460 section 2.4.2), and the section lets a reader of a zone file warn about them.
    #[error(
        "zone {id} holds a {rtype} record at {owner} in AliasMode with keys. A client ignores the \
         keys of a record with priority 0"
    )]
    AliasKeys {
        id: ZoneId,
        owner: Name<'static>,
        rtype: RecordType,
    },
    /// A master file of the zone's directory that no `$INCLUDE` reads. Its records are not served,
    /// and a file that looks like part of the zone and is not misleads whoever reads the directory.
    #[error("zone {id} holds the file {file}, and no $INCLUDE line reads it")]
    Unread { id: ZoneId, file: String },
    /// A master file of the zone that ends in a backslash that escapes nothing, on line `line`.
    /// The reader drops it, as every build did, so the file keeps loading. A new text of
    /// the file that keeps it is refused ([`Zone::check_new_text`](crate::Zone::check_new_text)).
    #[error(
        "zone {id}: the file {file} ends on line {line} in a backslash that escapes nothing, so \
         the server drops it. Remove it if it was not meant, or write \"\" for an empty word or \
         \\\\ for a backslash. A new text of the file that keeps it is refused"
    )]
    DanglingEscape {
        id: ZoneId,
        file: String,
        line: usize,
    },
    /// A master file of the zone with a backslash right before a CRLF line end on `lines` lines, the
    /// first of them `line`. The backslash escapes the CR, and the word keeps it, as in
    /// every build, so the file keeps loading. A new text of the file that keeps it is refused
    /// ([`Zone::check_new_text`](crate::Zone::check_new_text)).
    #[error(
        "zone {id}: the file {file} has a backslash right before a CRLF line end on line {line}{}, \
         so the server keeps the CR in the word. Remove the backslash if it was not meant, or write \
         \\013 for a CR. A new text of the file that keeps it is refused",
        more_lines(.lines)
    )]
    EscapedCrlf {
        id: ZoneId,
        file: String,
        line: usize,
        lines: usize,
    },
    /// A cut of a copy of a transfer that no resolver can follow, which a zone file refuses
    /// ([`ZoneError::NoGlue`]). The answers of the zone hold the cut as its primary serves it, so
    /// the copy loads, and the operator of the primary can mend it.
    #[error(
        "zone {id} delegates {cut} to servers below its cuts, and none has an address. A \
         resolver cannot reach them, and the copy loads because its primary serves it so"
    )]
    NoGlue { id: ZoneId, cut: Name<'static> },
    /// An NS, MX, SRV or PTR record of a copy of a transfer whose target is an alias of the copy,
    /// which a zone file refuses ([`ZoneError::TargetIsAlias`]). The record is served as it is.
    #[error(
        "zone {id} holds a {rtype} record at {name} whose target {target} is an alias, and the \
         copy loads because its primary serves it so"
    )]
    TargetIsAlias {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
        target: Name<'static>,
    },
    /// An NS, MX, SRV or PTR record of a copy of a transfer whose target is below a DNAME owner of
    /// the copy, which a zone file refuses ([`ZoneError::TargetBelowDname`]).
    #[error(
        "zone {id} holds a {rtype} record at {name} whose target {target} is below the DNAME at \
         {dname}, and the copy loads because its primary serves it so"
    )]
    TargetBelowDname {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
        target: Name<'static>,
        dname: Name<'static>,
    },
    /// A null MX beside another MX at one name in a copy of a transfer, which a zone file refuses
    /// ([`ZoneError::NullMxBeside`]).
    #[error(
        "zone {id} holds a null MX at {name} beside another MX, and the copy loads because its \
         primary serves it so"
    )]
    NullMxBeside { id: ZoneId, name: Name<'static> },
    /// An SVCB or HTTPS record in AliasMode beside another of its type in a copy of a transfer,
    /// which a zone file refuses ([`ZoneError::AliasModeBeside`]).
    #[error(
        "zone {id} holds a {rtype} record in AliasMode at {name} beside another {rtype} record, \
         and the copy loads because its primary serves it so"
    )]
    AliasModeBeside {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A DS record of a copy of a transfer whose digest has another length than its digest type
    /// makes, which a zone file refuses ([`ZoneError::DsDigestLength`]).
    #[error(
        "zone {id} holds a DS record at {name} with a {digest_type} digest of {bytes} bytes, and \
         that digest is {expected} bytes. The copy loads because its primary serves it so"
    )]
    DsDigestLength {
        id: ZoneId,
        name: Name<'static>,
        digest_type: dns_proto::DigestType,
        bytes: usize,
        expected: usize,
    },
    /// The apex of a zone file holds a ZONEMD record that a verifier of this build refuses: one with
    /// a supported pair that does not match the records of the zone, or one with no pair at all.
    /// The zone is served as it is.
    #[error(
        "zone {id}: the ZONEMD record of the zone does not match its records ({failure}), and a \
         secondary that verifies it refuses the zone"
    )]
    ZonemdMismatch { id: ZoneId, failure: ZonemdFailure },
    /// A set of a copy of a transfer that the primary sent at two lifetimes or more, which RFC 2181
    /// forbids. A set is the records of one owner and one type, or for RRSIG records the ones of
    /// one owner that cover one type, so `signatures` is true and `rtype` is the type covered.
    #[error(
        "zone {id} holds a set of {} at {name} with mixed lifetimes, and a secondary of this \
         server that verifies ZONEMD refuses the copy that it sends",
        set_words(*.signatures, *.rtype)
    )]
    MixedLifetimes {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
        signatures: bool,
    },
    /// A signed copy of a transfer whose apex has no DNSKEY set with a signature of the zone. A primary
    /// that takes its signing off can remove the set first. A validator that trusts the zone finds
    /// each answer bogus.
    #[error(
        "zone {id}: the signed copy has no DNSKEY set with a usable signature, so a validator that \
         trusts the zone refuses its answers"
    )]
    KeysUnsigned { id: ZoneId },
    /// Sets of a signed copy of a transfer with no usable signature, `count` of them, the first in
    /// canonical order the one of `rtype` at `name`. They go out as they came.
    #[error(
        "zone {id}: {count} sets of the signed copy have no usable signature, the first one the \
         {rtype} set at {name}, and a validator refuses them"
    )]
    SetUnsigned {
        id: ZoneId,
        name: Name<'static>,
        rtype: RecordType,
        count: usize,
    },
    /// Names of a signed copy of a transfer, `count` of them, whose NSEC or NSEC3 record names other
    /// types than the copy holds there. `name` is the first in canonical order. A denial at such a
    /// name contradicts the zone, at the primary too.
    #[error(
        "zone {id}: the NSEC or NSEC3 records of {count} names of the signed copy name other types \
         than the copy holds there, the first one at {name}"
    )]
    BitmapDiffers {
        id: ZoneId,
        name: Name<'static>,
        count: usize,
    },
    /// The warnings of a copy of a transfer past the first
    /// [`Copy::MAX_WARNINGS`](crate::copy::Copy::MAX_WARNINGS), which the copy counts and does
    /// not keep.
    #[error("zone {id} holds {count} more warnings, and the copy keeps only the first ones")]
    More { id: ZoneId, count: usize },
}

impl ZoneWarning {
    /// The warning of a copy for `refusal`, a refusal of a zone file by a rule that only helps a
    /// person who writes a file: the alias rule of a target, a null MX beside another MX, a record
    /// in AliasMode beside another, and the length of a DS digest. Every other refusal stays one,
    /// and comes back as it is.
    pub(crate) fn of_copy(refusal: ZoneError) -> Result<Self, ZoneError> {
        Ok(match refusal {
            ZoneError::TargetIsAlias {
                id,
                name,
                rtype,
                target,
            } => Self::TargetIsAlias {
                id,
                name,
                rtype,
                target,
            },
            ZoneError::TargetBelowDname {
                id,
                name,
                rtype,
                target,
                dname,
            } => Self::TargetBelowDname {
                id,
                name,
                rtype,
                target,
                dname,
            },
            ZoneError::NullMxBeside { id, name } => Self::NullMxBeside { id, name },
            ZoneError::AliasModeBeside { id, name, rtype } => {
                Self::AliasModeBeside { id, name, rtype }
            }
            ZoneError::DsDigestLength {
                id,
                name,
                digest_type,
                bytes,
                expected,
            } => Self::DsDigestLength {
                id,
                name,
                digest_type,
                bytes,
                expected,
            },
            refusal => return Err(refusal),
        })
    }
}

/// The words of a warning about the lines after the first one of `lines` lines, as ", and on 2
/// more lines". None for one line.
pub(crate) fn more_lines(lines: &usize) -> String {
    match lines.saturating_sub(1) {
        0 => String::new(),
        1 => String::from(", and on 1 more line"),
        more => format!(", and on {more} more lines"),
    }
}

/// The words of a set in [`ZoneWarning::MixedLifetimes`].
fn set_words(signatures: bool, rtype: RecordType) -> String {
    match signatures {
        true => format!("RRSIG records that cover {rtype}"),
        false => format!("{rtype} records"),
    }
}

/// The type of the set that `record` is in, and whether it is a signature: the type of the record,
/// or for an RRSIG record the type that it covers. The signatures at one owner cover several sets,
/// each at the lifetime of its own set, so a key of the owner and the type 46 alone would put them
/// in one set. A copy takes the lowest lifetime of a set, and warns of a set at two lifetimes, by
/// this one key.
pub(crate) fn set_of(record: &Record<'_>) -> (RecordType, bool) {
    match &record.rdata {
        RData::Rrsig(signature) => (signature.type_covered(), true),
        rdata => (rdata.record_type(), false),
    }
}

/// The sets of `records` that hold two lifetimes or more, as `(owner, type, signatures)` in
/// canonical order of the owner, then by type. `records` come in the order of their identities, as
/// [`Copy::received`](crate::copy::Copy::received) gives them: the records of one set are then one
/// run, because the identity starts with the owner and the type, and the data of an RRSIG record
/// starts with the type that it covers. So one compare with the record before finds each set, and
/// nothing is held but the sets found.
pub(crate) fn mixed_lifetimes<'r>(
    records: impl IntoIterator<Item = &'r Record<'static>>,
) -> Vec<(Name<'static>, RecordType, bool)> {
    let mut found: Vec<(Name<'static>, RecordType, bool)> = Vec::new();
    let mut before: Option<&Record<'static>> = None;
    let mut flagged = false;
    for record in records {
        match before {
            Some(last) if last.name == record.name && set_of(last) == set_of(record) => {
                if !flagged && last.ttl != record.ttl {
                    let (rtype, signatures) = set_of(record);
                    found.push((record.name.clone(), rtype, signatures));
                    flagged = true;
                }
            }
            _ => flagged = false,
        }
        before = Some(record);
    }
    found.sort_by(|one, other| {
        one.0
            .canonical_cmp(&other.0)
            .then_with(|| one.1.value().cmp(&other.1.value()))
            .then_with(|| one.2.cmp(&other.2))
    });
    found
}
