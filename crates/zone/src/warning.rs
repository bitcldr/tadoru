//! What a zone that compiles holds that an operator wants to know about.

use dns_proto::{Name, RecordType};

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
}

impl ZoneWarning {
    /// The warning of a copy for a refusal of the alias rule of a target, which a zone file gives
    /// as an error. `None` for every other refusal, which stays one.
    pub(crate) fn of_target(refusal: ZoneError) -> Option<Self> {
        match refusal {
            ZoneError::TargetIsAlias {
                id,
                name,
                rtype,
                target,
            } => Some(Self::TargetIsAlias {
                id,
                name,
                rtype,
                target,
            }),
            ZoneError::TargetBelowDname {
                id,
                name,
                rtype,
                target,
                dname,
            } => Some(Self::TargetBelowDname {
                id,
                name,
                rtype,
                target,
                dname,
            }),
            _ => None,
        }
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
