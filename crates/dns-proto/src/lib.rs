//! DNS wire format: parse and build DNS messages.
//!
//! Rules for this crate (docs/00-project/01-architecture.md):
//! - No IO, no async, no tokio. Bytes in, structures out, and back.
//! - Zero-copy where possible: parsed types borrow the packet buffer.
//! - Never panics on network input; every entry point is fuzzed.
//! - Unknown record types round-trip losslessly (RFC 3597).
//!
//! Implementation follows docs/01-wire-format-and-transports/ in file order.

mod class;
mod error;
mod flags;
mod header;
mod name;
mod opcode;
mod rcode;
mod rdata;
mod record_type;

pub use class::Class;
pub use error::ProtoError;
pub use flags::{Flags, MessageKind};
pub use header::Header;
pub use name::{Labels, Name};
pub use opcode::Opcode;
pub use rcode::Rcode;
pub use rdata::{RData, Soa, TxtData, TxtStrings};
pub use record_type::RecordType;
