//! Why a reply to a request that this server signed does not serve, and the reason that a failed
//! try of a secondary shows for it.

use dns_proto::tsig::{TsigError, TsigFault};

/// Why a reply, or a message of a stream, does not serve, by the order of the check.
///
/// A caller drops a reply that fails and waits on for a signed one (RFC 8945 section 5.4), so a
/// forged reply cannot end a check. A message of a stream that fails ends the stream. No variant
/// holds an octet of a message or of a MAC.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReplyFault {
    /// No TSIG record where one must be: a reply, the first or the last message of a stream, or
    /// the 100th message in a row with no record.
    #[error("the message carries no TSIG record where one must be")]
    Unsigned,
    #[error("the TSIG record does not read: {0}")]
    Malformed(TsigFault),
    #[error("the TSIG record names another key or another algorithm than the request")]
    Key,
    #[error("the TSIG record carries the Original ID {got}, and the request had another")]
    OriginalId { got: u16 },
    /// Another ID in the header than the request. The MAC does not cover the header ID, because
    /// its input takes the Original ID in that place, so this is a check of its own.
    #[error("the message carries the ID {got}, and the request had another")]
    HeaderId { got: u16 },
    /// The server sent a TSIG error. A BADTIME carries the time of the server, which nothing
    /// checked: it is for a log alone.
    #[error("the server refused the request with the TSIG error {error}{}", claimed(*.server_time))]
    Refused {
        error: TsigError,
        server_time: Option<u64>,
    },
    /// Other Data in a record with no error. Only a BADTIME carries Other Data.
    #[error("the TSIG record carries {len} octets of Other Data with no error")]
    OtherData { len: usize },
    /// A MAC Size below the bound of RFC 8945 section 5.2.2.1 or below the MAC that the key
    /// sends, or above the output of its hash.
    #[error("the TSIG record carries a MAC of {got} octets, out of the bounds of the key")]
    Size { got: usize },
    #[error("the MAC of the TSIG record does not match")]
    Mac,
    #[error("the TSIG record was signed at {time_signed}, outside its fudge of the clock here")]
    Time { time_signed: u64 },
    #[error("a message of a stream came after a message that failed")]
    After,
}

/// The time that a server claims in a BADTIME, as the text of a fault shows it.
fn claimed(server_time: Option<u64>) -> String {
    server_time.map_or_else(String::new, |time| {
        format!(", and claims the time {time}, unchecked")
    })
}

impl ReplyFault {
    /// The reason of a failed try of a secondary, one of four words. A refused
    /// truncation, another Original ID or header ID, Other Data with no error, and a TSIG error
    /// that has no word of its own all read as `tsig-badsig`. The fault keeps the exact error for the log.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Unsigned | Self::After => "tsig-unsigned",
            Self::Key => "tsig-badkey",
            Self::Refused { error, .. } if *error == TsigError::BADKEY => "tsig-badkey",
            Self::Time { .. } => "tsig-badtime",
            Self::Refused { error, .. } if *error == TsigError::BADTIME => "tsig-badtime",
            Self::Malformed(_)
            | Self::OriginalId { .. }
            | Self::HeaderId { .. }
            | Self::Refused { .. }
            | Self::OtherData { .. }
            | Self::Size { .. }
            | Self::Mac => "tsig-badsig",
        }
    }
}
