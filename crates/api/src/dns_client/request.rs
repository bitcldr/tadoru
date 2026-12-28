//! The request of `POST /api/dns-client` and its checks.
//!
//! The body names the question and the target alone. Each field is read here, so a refusal names
//! its field in `setting`, and the checked [`DnsClientRequest`] holds the types of `core` that the
//! task of the binary builds its query from. No message and no `Debug` shows the text of `server`
//! as the caller wrote it: it can hold a user and a password, or a token in the path of a DoH URL.

use std::fmt;
use std::time::Duration;

use axum::http::StatusCode;
use dns_proto::Class;
use serde::Deserialize;
use tadoru_core::{
    AttemptTime, ClientQuestion, ClientTarget, ClientTargetError, PayloadSize, QuestionRefusal,
    Transport,
};

use crate::problem::Problem;

/// The body of `POST /api/dns-client`. [`DnsClientQuery::read`] reads it.
///
/// `server` and `name` are required, and their refusal names them. Every other field can be left
/// out, or be `null`, which reads as left out. A field that this body does not name is refused, and
/// so is a value of the wrong JSON type: both answer `422 unreadable-body`, as every body of the
/// API, with words that repeat no part of the body.
#[derive(Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsClientQuery {
    /// The server: an address with a port or without, an entry of `forwarders` that starts with
    /// `tcp://`, `tls://`, `https://`, `quic://` or `h3://`, or a host name, alone or after a
    /// scheme.
    #[schema(
        example = "https://cloudflare-dns.com/dns-query (1.1.1.1)",
        required = true,
        nullable = false
    )]
    pub server: Option<String>,
    /// `udp`, `tcp`, `tls`, `https`, `quic` or `h3`. `udp` by default, or the transport of the
    /// scheme of `server`, which it must agree with.
    #[schema(example = "https")]
    pub transport: Option<String>,
    /// The name, in ASCII. An internationalized name is sent as its A-label.
    #[schema(example = "www.example.com", required = true, nullable = false)]
    pub name: Option<String>,
    /// A type by its name, as `TYPE` and its number, or by its number alone. `A` by default.
    /// AXFR, IXFR, OPT, TKEY, TSIG, MAILA and MAILB are refused.
    #[serde(rename = "type")]
    #[schema(example = "AAAA")]
    pub qtype: Option<String>,
    /// `IN`, the default, or `CH`.
    pub class: Option<String>,
    /// The RD bit, `true` by default.
    pub recursion: Option<bool>,
    /// The CD bit, `false` by default.
    pub checking_disabled: Option<bool>,
    /// The DO bit of the OPT record, `false` by default. It needs `edns`.
    pub dnssec: Option<bool>,
    /// Whether the query carries an OPT record, `true` by default.
    pub edns: Option<bool>,
    /// The payload size of the OPT record, 512 to 4096, 1232 by default. It needs `edns`.
    pub payload_size: Option<u64>,
    /// Whether a UDP reply with TC is asked again over TCP, `true` by default.
    pub tcp_after_truncation: Option<bool>,
    /// The time of one attempt in milliseconds, 100 to 5000, 3000 by default.
    pub timeout_ms: Option<u64>,
}

impl fmt::Debug for DnsClientQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsClientQuery")
            .field("server", &self.server.as_ref().map(|_| Withheld))
            .field("transport", &self.transport.as_ref().map(|_| Withheld))
            .field("name", &self.name.as_ref().map(|_| Withheld))
            .field("qtype", &self.qtype.as_ref().map(|_| Withheld))
            .field("class", &self.class.as_ref().map(|_| Withheld))
            .field("recursion", &self.recursion)
            .field("checking_disabled", &self.checking_disabled)
            .field("dnssec", &self.dnssec)
            .field("edns", &self.edns)
            .field("payload_size", &self.payload_size)
            .field("tcp_after_truncation", &self.tcp_after_truncation)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// A text of the body that `Debug` does not show.
struct Withheld;

impl fmt::Debug for Withheld {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("..")
    }
}

/// The OPT record of a query: its payload size and its DO bit, so DO cannot be asked without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestEdns {
    pub payload_size: PayloadSize,
    /// The DO bit (RFC 3225).
    pub dnssec: bool,
}

/// A request that passed its checks. Each field holds its own rule by its type.
///
/// Its `Debug` shows no name of the question and no host name of the target, because a log line
/// holds neither where `store_names` is off.
#[derive(Clone, PartialEq, Eq)]
pub struct DnsClientRequest {
    /// The question, in the case that the caller wrote.
    pub question: ClientQuestion,
    /// The server, before the rule of the target, which the task of the binary runs.
    pub target: ClientTarget,
    /// The RD bit.
    pub recursion: bool,
    /// The CD bit.
    pub checking_disabled: bool,
    /// The OPT record, or `None` for a query with none.
    pub edns: Option<RequestEdns>,
    /// Whether a UDP reply with TC is asked again over TCP.
    pub tcp_after_truncation: bool,
    /// The time of one attempt.
    pub attempt_time: AttemptTime,
}

impl fmt::Debug for DnsClientRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsClientRequest")
            .field("qtype", &self.question.qtype())
            .field("qclass", &self.question.qclass())
            .field("transport", &self.target.transport())
            .field("port", &self.target.port())
            .field("recursion", &self.recursion)
            .field("checking_disabled", &self.checking_disabled)
            .field("edns", &self.edns)
            .field("tcp_after_truncation", &self.tcp_after_truncation)
            .field("attempt_time", &self.attempt_time)
            .finish_non_exhaustive()
    }
}

/// Why a request is not one that the DNS client asks. Each refusal names its field
/// ([`QueryRefusal::field`]), and its message starts with that field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryRefusal {
    /// `transport` is not one of the six words.
    Transport,
    /// No `server`.
    ServerMissing,
    /// `server` does not read through [`ClientTarget::parse`], or disagrees with `transport`.
    /// `shown` is the subject of a message that follows the entry: the scheme and the host that
    /// [`tadoru_core::redact::shown`] keeps, or "the server" for text with no scheme.
    Server {
        shown: String,
        error: ClientTargetError,
    },
    /// No `name`.
    NameMissing,
    /// `name` is not a name in ASCII.
    Name,
    /// `type` is not a type.
    Type,
    /// The rule of the question refuses the type, such as AXFR.
    Question(QuestionRefusal),
    /// `class` is not `IN` or `CH`.
    Class,
    /// `dnssec` is true and `edns` false.
    DnssecWithoutEdns,
    /// `payload_size` is given and `edns` is false.
    PayloadWithoutEdns,
    /// `payload_size` is outside 512 to 4096.
    PayloadSize(u64),
    /// `timeout_ms` is outside 100 to 5000.
    TimeoutMs(u64),
}

impl QueryRefusal {
    /// The field of the body that the refusal is about, as `setting` of its problem names it.
    #[must_use]
    pub fn field(&self) -> &'static str {
        match self {
            Self::Transport => "transport",
            Self::Server { error, .. } if names_the_transport(error) => "transport",
            Self::ServerMissing | Self::Server { .. } => "server",
            Self::NameMissing | Self::Name => "name",
            Self::Type | Self::Question(QuestionRefusal::Type(_)) => "type",
            Self::Class | Self::Question(QuestionRefusal::Class(_)) => "class",
            Self::DnssecWithoutEdns => "dnssec",
            Self::PayloadWithoutEdns | Self::PayloadSize(_) => "payload_size",
            Self::TimeoutMs(_) => "timeout_ms",
        }
    }
}

/// Whether a refusal of the target is about the transport that the request names: the server reads
/// alone, and the transport is what does not agree with it.
fn names_the_transport(error: &ClientTargetError) -> bool {
    matches!(
        error,
        ClientTargetError::SchemeDisagrees { .. }
            | ClientTargetError::PlainEncrypted(_)
            | ClientTargetError::WithoutUrl { .. }
    )
}

impl fmt::Display for QueryRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.field())?;
        match self {
            Self::Transport => f.write_str(
                "that is not a transport. The transports are udp, tcp, tls, https, quic and h3",
            ),
            Self::ServerMissing => f.write_str("the server is required"),
            Self::Server { shown, error } if error.follows_entry() => write!(f, "{shown} {error}"),
            Self::Server { error, .. } => write!(f, "{error}"),
            Self::NameMissing => f.write_str("the name is required"),
            Self::Name => f.write_str(
                "that is not a name. A name is ASCII, with labels of 63 octets at most and 255 \
                 octets in all, and an internationalized name is sent as its A-label",
            ),
            Self::Type => f.write_str(
                "that is not a type. Write a name such as AAAA, TYPE65, or a number from 0 to \
                 65535",
            ),
            Self::Question(refusal) => write!(f, "{refusal}"),
            Self::Class => f.write_str(
                "that is not a class that the DNS client asks. It asks in class IN or CH",
            ),
            Self::DnssecWithoutEdns => f.write_str(
                "the DO bit lives in the OPT record, so dnssec needs edns. Set edns, or leave \
                 dnssec out",
            ),
            Self::PayloadWithoutEdns => f.write_str(
                "a query with no OPT record has no payload size. Leave payload_size out, or set \
                 edns",
            ),
            Self::PayloadSize(size) => write!(
                f,
                "{size} is outside {} to {}",
                PayloadSize::MIN,
                PayloadSize::MAX
            ),
            Self::TimeoutMs(time) => write!(
                f,
                "{time} is outside {} to {}",
                AttemptTime::MIN.as_millis(),
                AttemptTime::MAX.as_millis()
            ),
        }
    }
}

impl From<QueryRefusal> for Problem {
    fn from(refusal: QueryRefusal) -> Self {
        Self {
            setting: Some(refusal.field().to_owned()),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unusable-query",
                "That is not a query the DNS client can ask",
                refusal.to_string(),
            )
        }
    }
}

impl DnsClientQuery {
    /// The request, or the first refusal of its fields, in this order: `transport`, `server`,
    /// `name`, `type`, `class`, the rule of the question, `dnssec`, `payload_size`, `timeout_ms`.
    pub fn check(self) -> Result<DnsClientRequest, QueryRefusal> {
        let transport = self.transport.as_deref().map(transport_of).transpose()?;
        let server = self.server.as_deref().ok_or(QueryRefusal::ServerMissing)?;
        let target =
            ClientTarget::parse(server, transport).map_err(|error| QueryRefusal::Server {
                shown: shown(server),
                error,
            })?;
        let name = self.name.as_deref().ok_or(QueryRefusal::NameMissing)?;
        let name = crate::cache::name_of(name).ok_or(QueryRefusal::Name)?;
        let qtype = match self.qtype.as_deref() {
            None => dns_proto::RecordType::A,
            Some(text) => crate::search::qtype_of(text).ok_or(QueryRefusal::Type)?,
        };
        let qclass = match self.class.as_deref() {
            None => Class::IN,
            Some(text) if text.eq_ignore_ascii_case("IN") => Class::IN,
            Some(text) if text.eq_ignore_ascii_case("CH") => Class::CH,
            Some(_) => return Err(QueryRefusal::Class),
        };
        let question = ClientQuestion::new(name, qtype, qclass).map_err(QueryRefusal::Question)?;
        let dnssec = self.dnssec.unwrap_or(false);
        let edns = match (self.edns.unwrap_or(true), self.payload_size) {
            (false, _) if dnssec => return Err(QueryRefusal::DnssecWithoutEdns),
            (false, Some(_)) => return Err(QueryRefusal::PayloadWithoutEdns),
            (false, None) => None,
            (true, None) => Some(RequestEdns {
                payload_size: PayloadSize::DEFAULT,
                dnssec,
            }),
            (true, Some(size)) => Some(RequestEdns {
                payload_size: u16::try_from(size)
                    .ok()
                    .and_then(PayloadSize::new)
                    .ok_or(QueryRefusal::PayloadSize(size))?,
                dnssec,
            }),
        };
        let attempt_time = match self.timeout_ms {
            None => AttemptTime::DEFAULT,
            Some(time) => AttemptTime::new(Duration::from_millis(time))
                .ok_or(QueryRefusal::TimeoutMs(time))?,
        };
        Ok(DnsClientRequest {
            question,
            target,
            recursion: self.recursion.unwrap_or(true),
            checking_disabled: self.checking_disabled.unwrap_or(false),
            edns,
            tcp_after_truncation: self.tcp_after_truncation.unwrap_or(true),
            attempt_time,
        })
    }
}

/// A transport by its word.
fn transport_of(text: &str) -> Result<Transport, QueryRefusal> {
    match text {
        "udp" => Ok(Transport::Udp),
        "tcp" => Ok(Transport::Tcp),
        "tls" => Ok(Transport::Tls),
        "https" => Ok(Transport::Https),
        "quic" => Ok(Transport::Quic),
        "h3" => Ok(Transport::Http3),
        _ => Err(QueryRefusal::Transport),
    }
}

/// The subject of a message that follows the entry. A text of the scheme `tcp`, `tls`, `https`,
/// `quic` or `h3` shows the scheme and the host of its part before the list of addresses, as
/// `config` shows an entry of `forwarders` ([`tadoru_core::redact::shown_entry`]): never a user,
/// a password, a path or a query. Any other text shows nothing of itself: the user and the
/// password of `user:password@host` stand where a scheme would, and so can a prefix such as
/// `secret123://`.
fn shown(text: &str) -> String {
    match text.trim_start().split_once("://") {
        Some(("tcp" | "tls" | "https" | "quic" | "h3", _)) => {
            tadoru_core::redact::shown_entry(text)
        }
        _ => String::from("the server"),
    }
}

/// The JSON types of the fields of the body, so a value of the wrong type is named by its field
/// alone.
#[derive(Clone, Copy)]
enum Kind {
    Text,
    Flag,
    Number,
}

/// The fields of the body, with their JSON types.
const FIELDS: [(&str, Kind); 12] = [
    ("server", Kind::Text),
    ("transport", Kind::Text),
    ("name", Kind::Text),
    ("type", Kind::Text),
    ("class", Kind::Text),
    ("recursion", Kind::Flag),
    ("checking_disabled", Kind::Flag),
    ("dnssec", Kind::Flag),
    ("edns", Kind::Flag),
    ("payload_size", Kind::Number),
    ("tcp_after_truncation", Kind::Flag),
    ("timeout_ms", Kind::Number),
];

impl DnsClientQuery {
    /// The body as the route reads it: `415` for a body that is not JSON by its type, `400` for one
    /// that does not read as JSON, and `422 unreadable-body` for a value that is not an object, a
    /// field that the body does not name, or a value of the wrong type.
    ///
    /// The words name a field of [`FIELDS`] or nothing, never a value or a key of the body: the
    /// errors of serde quote the value they refuse, and a value can hold a URL with a token or a
    /// password. The routes that take a password or a proof, those of the accounts, of their groups and of
    /// `/api/tokens`, `POST /api/session` and `POST /api/setup`, read with
    /// [`crate::problem::secret_json_of`] or [`crate::problem::SecretBody`]. The other routes keep
    /// [`crate::problem::json_of`].
    pub fn read(headers: &axum::http::HeaderMap, body: &[u8]) -> Result<Self, Problem> {
        let value: serde_json::Value = crate::problem::json_of(headers, body)?;
        let unreadable = |detail: String| {
            Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unreadable-body",
                "The body is not one this route can use",
                detail,
            )
        };
        let Some(fields) = value.as_object() else {
            return Err(unreadable(String::from(
                "the body is a JSON object of the fields of a query",
            )));
        };
        for (key, value) in fields {
            let Some(&(field, kind)) = FIELDS.iter().find(|(field, _)| field == key) else {
                let names: Vec<&str> = FIELDS.iter().map(|(field, _)| *field).collect();
                return Err(unreadable(format!(
                    "the body names a field that a query does not take. The fields are {}",
                    names.join(", ")
                )));
            };
            let fits = match kind {
                Kind::Text => value.is_string(),
                Kind::Flag => value.is_boolean(),
                Kind::Number => value.is_u64(),
            };
            if !fits && !value.is_null() {
                return Err(unreadable(format!(
                    "{field}: the value is not {}",
                    match kind {
                        Kind::Text => "a string",
                        Kind::Flag => "true or false",
                        Kind::Number => "a whole number of 0 or more",
                    }
                )));
            }
        }
        // Every key is a field of its type, so serde takes the value. Should it not, its words are
        // not shown either.
        serde_json::from_value(value)
            .map_err(|_| unreadable(String::from("the body does not read as a query")))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
