//! The message of a reply of the DNS client, as the answer of the route shows it. No field holds
//! raw octets of the reply (review DC-P-008).

use serde::Serialize;

/// The message of the last attempt that answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientMessage {
    /// The ID of the reply.
    pub id: u16,
    /// The opcode, such as `QUERY`, or `OPCODE7` for one with no name.
    pub opcode: String,
    /// The response code, with the extended code of the OPT record joined in, such as `NOERROR`,
    /// `BADVERS` or `RCODE23`.
    pub rcode: String,
    pub flags: DnsClientFlags,
    /// The questions. Empty in a reply that is `too-large`.
    pub question: Vec<DnsClientQuestion>,
    /// The answer section. Empty in a reply that is `too-large`.
    pub answer: Vec<DnsClientRecord>,
    /// The authority section. Empty in a reply that is `too-large`.
    pub authority: Vec<DnsClientRecord>,
    /// The additional section, without the OPT record, which is `edns`. Empty in a reply that is
    /// `too-large`.
    pub additional: Vec<DnsClientRecord>,
    /// The OPT record. Absent where the reply has none, and in a reply that is `too-large`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edns: Option<DnsClientEdns>,
    pub counts: DnsClientCounts,
}

/// The flags of the header (RFC 1035 section 4.1.1, RFC 4035 section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientFlags {
    pub qr: bool,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub ad: bool,
    pub cd: bool,
}

/// The four counts of the header, as the server wrote them. A reply that is `too-large` keeps
/// them. The additional count holds the OPT record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientCounts {
    pub question: u16,
    pub answer: u16,
    pub authority: u16,
    pub additional: u16,
}

/// One question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientQuestion {
    /// The name, in the case that the server wrote, escaped as a zone file escapes it.
    pub name: String,
    /// The type, such as `AAAA` or `TYPE65280`.
    #[serde(rename = "type")]
    pub rtype: String,
    /// The class, such as `IN` or `CH`.
    pub class: String,
}

/// One record of a section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientRecord {
    /// The owner, in the case that the server wrote, escaped as a zone file escapes it.
    pub owner: String,
    /// The TTL that the server sent, as a resolver reads it. A DoH reply keeps its TTLs, and its
    /// `Age` is in the attempt. A value of the wire with its top bit set reads as 0 (RFC 2181
    /// section 8), here and in `zone_line`, and `wire_ttl` holds it.
    pub ttl: u32,
    /// The TTL field as the wire holds it, where its top bit is set and `ttl` reads it as 0. The
    /// server broke RFC 2181 section 8 there. Absent for every other record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wire_ttl: Option<u32>,
    /// The class, such as `IN` or `CH`.
    pub class: String,
    /// The type, such as `MX` or `TYPE65280`.
    #[serde(rename = "type")]
    pub rtype: String,
    /// The data in its presentation form. Data of a class other than IN is in the generic form of
    /// RFC 3597 (decision 495).
    pub data: String,
    /// The line of the record for `add` of `POST /api/zones/{id}/records`, where a zone can hold
    /// the record. Absent otherwise, and `not_addable` says why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_line: Option<String>,
    /// Why the record has no `zone_line`. Absent where it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_addable: Option<NotAddableReason>,
}

/// Why a record of a reply does not go into a zone (`zone::NotAddable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum NotAddableReason {
    /// A zone holds records of class IN alone.
    Class,
    /// A SOA changes through a freeze of the zone.
    Soa,
    /// A signer makes records of this type.
    SignerType,
    /// OPT is the metadata of a message.
    Opt,
    /// The type is reserved, a question, or the metadata of a message.
    NotData,
    /// The data does not read as its type in a zone, or breaks a rule of its type.
    Data,
}

impl From<zone::NotAddable> for NotAddableReason {
    fn from(reason: zone::NotAddable) -> Self {
        match reason {
            zone::NotAddable::Class => Self::Class,
            zone::NotAddable::Soa => Self::Soa,
            zone::NotAddable::SignerType => Self::SignerType,
            zone::NotAddable::Opt => Self::Opt,
            zone::NotAddable::NotData => Self::NotData,
            zone::NotAddable::Data => Self::Data,
        }
    }
}

/// The OPT record of the reply (RFC 6891).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientEdns {
    pub version: u8,
    pub payload_size: u16,
    /// The DO bit.
    pub dnssec_ok: bool,
    /// The Extended DNS Errors that read, in their order (RFC 8914).
    pub extended_errors: Vec<DnsClientExtendedError>,
    /// Every other option, in its order, by its code and its length. An option of code 15 that
    /// does not read as an Extended DNS Error is here too.
    pub options: Vec<DnsClientOption>,
}

/// One Extended DNS Error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientExtendedError {
    /// The INFO-CODE.
    pub code: u16,
    /// The name that the registry gives the code, where this server knows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The extra text, empty where the option carries none.
    pub text: String,
}

/// One option of the OPT record that is not an Extended DNS Error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DnsClientOption {
    pub code: u16,
    /// The octets of its value.
    pub length: u16,
}
