//! The DNS client, `POST /api/dns-client` (`11-console-parity/03-dns-client.md`, ADR-338): the
//! checks of its request ([`DnsClientQuery::check`]), its admission and its channel to the task of
//! the binary ([`DnsClientControl`]), and the answer.
//!
//! `api` does not depend on `resolver`, so the task of the binary that asks the server hands back
//! the octets of the reply, and the handler converts them here, on a blocking thread. The
//! conversion has bounds of its own, because a message of 65,535 octets with compressed names can
//! write megabytes of text ([`convert`]).

mod control;
mod convert;
mod message;
mod reply;
mod request;
pub(crate) mod route;

pub use control::{
    Accepted, Admitted, Answered, Charged, DnsClientActor, DnsClientAsk, DnsClientControl, Expired,
    NotAsked, RefusedAddress, Reply,
};
pub use convert::{
    Bound, Converted, MOST_ENTRIES, MOST_OPTIONS, MOST_TEXT, Unread, convert, convert_within,
};
pub use message::{
    DnsClientCounts, DnsClientEdns, DnsClientExtendedError, DnsClientFlags, DnsClientMessage,
    DnsClientOption, DnsClientQuestion, DnsClientRecord, NotAddableReason,
};
pub use reply::{
    ConversionPanicked, DnsClientAttempt, DnsClientAttemptOutcome, DnsClientOutcome,
    DnsClientReply, DnsClientServer, DnsClientTransport, Unanswered, Unconverted,
};
pub use request::{DnsClientQuery, DnsClientRequest, QueryRefusal, RequestEdns};
pub use route::PATH;
