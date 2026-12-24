//! DNS wire format: parse and build DNS messages.
//!
//! Rules for this crate:
//! - No IO, no async, no tokio. Bytes in, structures out, and back.
//! - Zero-copy where possible: parsed types borrow the packet buffer.
//! - Never panics on network input; every entry point is fuzzed.
//! - Unknown record types round-trip losslessly (RFC 3597).
//!
//! Beside the wire format it holds [`IpNet`], an address or a range of them, which `zone` needs and
//! `zone` reaches nothing but this crate.

mod base64;
mod canonical;
mod canonical_set;
mod catalog;
mod class;
mod compress;
mod dnssec;
mod ecs;
mod ede;
mod edns;
mod error;
mod flags;
mod freshness;
mod header;
mod heap;
pub mod ip_net;
mod key_pin;
mod lowercase;
mod message;
mod name;
pub mod notify;
mod nsec;
mod opcode;
mod padding;
mod question;
mod rcode;
mod rdata;
mod record;
mod record_type;
mod serial;
mod svcb;
pub mod text;
pub mod transfer;
pub mod tsig;
mod ttl;
mod update;
mod zonemd;

pub use canonical_set::CanonicalSet;
pub use catalog::{Apl, AplItem, Caa, Dhcid, Hinfo, Naptr, Rp, Sshfp, Tlsa, Uri};
pub use class::Class;
#[cfg(fuzzing)]
pub use compress::fuzzing::name_offsets_for_fuzzing;
pub use dnssec::{Algorithm, DigestType, Dnskey, DnskeyFlags, Ds, Rrsig};
pub use ecs::{CLIENT_SUBNET, ClientSubnet, SubnetError};
pub use ede::{EXTENDED_ERROR, ExtendedError, InfoCode, MalformedExtendedError};
pub use edns::{EXPIRE, Edns, EdnsOptions, Expire, PADDING};
pub use error::{ProtoError, Section};
pub use flags::{Flags, MessageKind};
pub use freshness::freshness;
pub use header::Header;
pub use heap::heap_block;
pub use ip_net::IpNet;
pub use key_pin::KeyPin;
pub use lowercase::{LowercaseName, LowercaseSuffix, Suffixes};
#[cfg(fuzzing)]
pub use message::keeping::message_parse_keeping_for_fuzzing;
pub use message::{Kept, MAX_MESSAGE_LEN, Message, Padded, Refusal, Written};
pub use name::{Labels, Name, Rewrite};
#[cfg(fuzzing)]
pub use notify::fuzzing::notify_read_for_fuzzing;
pub use nsec::{HashedName, Nsec, Nsec3, Nsec3Hash, Nsec3Param, TypeBitmap};
pub use opcode::Opcode;
pub use padding::{Ceiling, Padding};
pub use question::Question;
pub use rcode::Rcode;
pub use rdata::{MailName, RData, Soa, TxtData, TxtStrings, UnknownRdata};
pub use record::Record;
pub use record_type::RecordType;
pub use serial::Serial;
pub use svcb::{ServiceBinding, SvcParam, SvcbError};
#[cfg(fuzzing)]
pub use transfer::fuzzing::{transfer_pack_for_fuzzing, transfer_read_for_fuzzing};
#[cfg(fuzzing)]
pub use tsig::fuzzing::tsig_find_for_fuzzing;
pub use ttl::Ttl;
pub use update::{Echoed, Prerequisite, Update, UpdateRecord, UpdateReply, header_free};
pub use zonemd::Zonemd;
