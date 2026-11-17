//! The DNS client: one question that a person asks of one server that they name
//! (`11-console-parity/03-dns-client.md`, ADR-338).
//!
//! This holds the query and its server ([`ClientQuery`]), the rule that each attempt meets before
//! its socket opens ([`Gate`]), the rules of a reply on its octets ([`Sent::judge`]), and what the
//! attempts gave ([`Attempt`], [`ClientReply`]). These parts are pure. [`ask`] is the one entry: it
//! asks a plain server over UDP and TCP, and a server over DoT, DoH or DoQ with one attempt, each of
//! which opens its sockets with what [`Transports`] holds.
//!
//! Nothing here is the forwarder's. The query carries the bits that the person asks for, and the
//! name in the case that they wrote. No case is chosen at random and none is written back, no OPT
//! record is dropped after a FORMERR, and no second address is asked. The person sees what the
//! server answered.

use std::net::{IpAddr, SocketAddr};

use dns_proto::{Edns, MAX_MESSAGE_LEN, Message, Opcode, Padded, Padding, ProtoError, Question};
use tadoru_core::{
    ClientEncryption, ClientQuestion, ClientTarget, ClientTransport, PayloadSize, PeerName,
    PlainTransport, Transport,
};

use crate::client::transaction_id;
use crate::request::Recursion;

mod ask;
mod attempt;
mod doh;
mod doq;
mod dot;
mod gate;
mod h3;
mod plain;
mod reply;
mod step;
mod tcp;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
mod transports;
mod udp;

pub use ask::ask;
#[cfg(all(debug_assertions, feature = "test-lingering"))]
pub use attempt::Closes;
pub use attempt::{
    Attempt, AttemptOutcome, ClientReply, Lingering, Local, NoRetry, NotRetried, Timeout,
};
pub use gate::Gate;
pub use reply::{Answer, Broken};
pub use transports::Transports;

/// The OPT record of a query. A query carries one only where it has this, so the DO bit, which
/// lives in the record, cannot be asked without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientEdns {
    /// The payload size that the record names.
    pub payload_size: PayloadSize,
    /// The DO bit (RFC 3225).
    pub dnssec_ok: bool,
}

/// What a UDP reply with TC set leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterTruncation {
    /// The query asks again over TCP, to the same address and port, through the gate.
    AskOverTcp,
    /// The reply with TC is the answer.
    Keep,
}

/// How the DNS client speaks to its server: plain, or encrypted with the name that the certificate
/// must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientProtocol {
    /// Plain DNS over UDP or TCP.
    Plain(PlainTransport),
    /// DNS over TLS, HTTPS on either version, or QUIC. The handshake checks the certificate
    /// against `name`.
    Encrypted {
        /// The name of the certificate: a host name, or an address that the certificate lists.
        name: PeerName,
        /// The transport, with the path of DoH.
        protocol: ClientEncryption,
    },
}

impl ClientProtocol {
    /// The transport of the first attempt.
    #[must_use]
    pub fn transport(&self) -> Transport {
        match self {
            Self::Plain(plain) => plain.transport(),
            Self::Encrypted { protocol, .. } => protocol.transport(),
        }
    }
}

/// The server of one query, with its address pinned: every attempt of the query, the retry over
/// TCP included, goes to this address and port, and nothing looks a name up again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientServer {
    address: SocketAddr,
    protocol: ClientProtocol,
}

impl ClientServer {
    /// The server of `target`, pinned to `address`, at the port of the target.
    ///
    /// A plain target takes its own address alone, and an encrypted entry one of the addresses that
    /// it lists. An entry that lists none, which goes through a proxy, takes no address, so it fails
    /// closed. A host name takes any address: the caller pins one that its lookup gave.
    pub fn pinned(target: &ClientTarget, address: IpAddr) -> Result<Self, Unlisted> {
        match target {
            ClientTarget::Plain(plain) if plain.address().ip() == address => Ok(Self {
                address: plain.address(),
                protocol: ClientProtocol::Plain(plain.transport()),
            }),
            ClientTarget::Encrypted(entry) if entry.addresses().listed().contains(&address) => {
                Ok(Self {
                    address: SocketAddr::new(address, entry.port()),
                    protocol: ClientProtocol::Encrypted {
                        name: entry.name().clone(),
                        protocol: entry.protocol().clone(),
                    },
                })
            }
            ClientTarget::Plain(_) | ClientTarget::Encrypted(_) => Err(Unlisted(address)),
            ClientTarget::Named(named) => Ok(Self {
                address: SocketAddr::new(address, named.port()),
                protocol: match named.protocol() {
                    ClientTransport::Plain(plain) => ClientProtocol::Plain(*plain),
                    ClientTransport::Encrypted(protocol) => ClientProtocol::Encrypted {
                        name: PeerName::Host(named.name().clone()),
                        protocol: protocol.clone(),
                    },
                },
            }),
        }
    }

    /// The address and the port that each attempt goes to.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The transport, with the name of the certificate and the path of DoH.
    #[must_use]
    pub fn protocol(&self) -> &ClientProtocol {
        &self.protocol
    }
}

/// An address that the target does not name, so a query to it is not the query that was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0} is not an address of the target")]
pub struct Unlisted(IpAddr);

impl Unlisted {
    /// The address that the target does not name.
    #[must_use]
    pub fn address(&self) -> IpAddr {
        self.0
    }
}

/// One query of the DNS client: the checked question and its server, and the bits that the person
/// asks for. Each field holds its own rule, so a value that exists can be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientQuery {
    /// The question, in the case that the caller wrote.
    pub question: ClientQuestion,
    /// The server, with its address pinned.
    pub server: ClientServer,
    /// The RD bit.
    pub recursion: Recursion,
    /// The CD bit.
    pub checking_disabled: bool,
    /// The OPT record, or `None` for a query with none.
    pub edns: Option<ClientEdns>,
    /// What a UDP reply with TC leads to. Only a first attempt over UDP reads it.
    pub after_truncation: AfterTruncation,
    /// The time of one attempt.
    pub attempt_time: tadoru_core::AttemptTime,
}

/// How a query is padded, so its length says less about the name that it asks
/// (`11-console-parity/03-dns-client.md`, decision 494).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryPadding {
    /// No padding: plain UDP and TCP, and DoT or DoH where the query has no OPT record to hold it.
    Unpadded,
    /// The padding option of RFC 8467 in the OPT record, to a block of 128 octets: DoT, DoH and DoQ
    /// with EDNS.
    Block,
    /// DoQ without EDNS. The message stays as the person asked, with no OPT record, and the attempt
    /// pads the datagrams of application data that carry it to the MTU (RFC 9250 section 5.4).
    QuicPackets,
}

impl ClientQuery {
    /// How an attempt over `transport` pads its query.
    #[must_use]
    pub fn padding(&self, transport: Transport) -> QueryPadding {
        match (transport, self.edns.is_some()) {
            (Transport::Udp | Transport::Tcp, _) => QueryPadding::Unpadded,
            (Transport::Tls | Transport::Https | Transport::Quic | Transport::Http3, true) => {
                QueryPadding::Block
            }
            (Transport::Quic, false) => QueryPadding::QuicPackets,
            (Transport::Tls | Transport::Https | Transport::Http3, false) => QueryPadding::Unpadded,
        }
    }

    /// The message of the query with the ID `id`. The opcode is QUERY. RD and CD are the person's,
    /// and AD and RA stay clear. The OPT record is there only where [`ClientQuery::edns`] is, with
    /// the DO bit that it names and no other option.
    #[must_use]
    pub fn message(&self, id: u16) -> Message<'static> {
        let question = Question {
            name: self.question.name().clone(),
            qtype: self.question.qtype(),
            qclass: self.question.qclass(),
        };
        let mut query = Message::query(id, Opcode::QUERY, question);
        query.flags = query
            .flags
            .with_recursion_desired(self.recursion == Recursion::Desired)
            .with_checking_disabled(self.checking_disabled);
        query.edns = self.edns.map(|asked| {
            let mut edns = Edns::new(asked.payload_size.value());
            edns.dnssec_ok = asked.dnssec_ok;
            edns
        });
        query
    }

    /// The query of the first attempt, over the transport of the server.
    pub fn first(&self) -> Result<Sent, Unsent> {
        self.sent(self.server.protocol.transport())
    }

    /// The query of the retry over TCP after a UDP reply with TC, with an ID of its own. `None`
    /// where the server is not asked over UDP, or where the query keeps a reply with TC.
    pub fn retry_over_tcp(&self) -> Option<Result<Sent, Unsent>> {
        let over_udp = self.server.protocol == ClientProtocol::Plain(PlainTransport::Udp);
        (over_udp && self.after_truncation == AfterTruncation::AskOverTcp)
            .then(|| self.sent(Transport::Tcp))
    }

    /// The query of one attempt over `transport`. The ID is random over UDP, TCP and TLS, and 0
    /// over HTTPS, on both versions, and QUIC (RFC 8484 section 4.1, RFC 9250 section 4.2.1). The octets carry the
    /// padding of [`ClientQuery::padding`] where it is [`QueryPadding::Block`], and a query that
    /// the writer could not pad is refused rather than sent without it.
    fn sent(&self, transport: Transport) -> Result<Sent, Unsent> {
        let id = match transport {
            Transport::Udp | Transport::Tcp | Transport::Tls => transaction_id(),
            Transport::Https | Transport::Quic | Transport::Http3 => 0,
        };
        let message = self.message(id);
        let padding = self.padding(transport);
        let mut octets = Vec::new();
        match padding {
            QueryPadding::Block => {
                let written = message
                    .write_within_padded(&mut octets, MAX_MESSAGE_LEN, Padding::query())
                    .map_err(Unsent::Unwritable)?;
                padded(written.padded)?;
            }
            QueryPadding::Unpadded | QueryPadding::QuicPackets => {
                message.write(&mut octets).map_err(Unsent::Unwritable)?;
            }
        }
        Ok(Sent {
            id,
            transport,
            padding,
            question: self.question.clone(),
            octets,
        })
    }
}

/// Whether the writer padded a query that asked for it.
fn padded(padded: Padded) -> Result<(), Unsent> {
    match padded {
        Padded::Yes => Ok(()),
        other => Err(Unsent::Unpadded(other)),
    }
}

/// Why the query of an attempt was not written or not sent. A checked query reaches neither
/// [`Unsent::Unwritable`] nor [`Unsent::Unpadded`], and [`Unsent::NotUdp`], [`Unsent::NotTcp`],
/// [`Unsent::NotTls`], [`Unsent::NotHttps`], [`Unsent::NotQuic`], [`Unsent::NotHttp3`] and
/// [`Unsent::NotPlain`] are calls that no correct caller makes. Nothing panics for any of them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unsent {
    /// The writer refused the message.
    #[error("the query could not be written: {0}")]
    Unwritable(ProtoError),
    /// The query was to be padded, and the writer could not pad it.
    #[error("the query could not be padded ({0:?}), and it does not go out without its padding")]
    Unpadded(Padded),
    /// The attempt over UDP was given a query whose server is not asked over plain UDP. No correct
    /// caller does this, and nothing is written or sent for it.
    #[error("the query is for a server that is not asked over UDP, so it was not sent over UDP")]
    NotUdp,
    /// The attempt over DoT was given a query whose server is not asked over DoT.
    #[error(
        "the query is for a server that is not asked over DNS over TLS, so it was not sent over it"
    )]
    NotTls,
    /// The attempt over DoH was given a query whose server is not asked over DoH.
    #[error(
        "the query is for a server that is not asked over DNS over HTTPS, so it was not sent over it"
    )]
    NotHttps,
    /// The attempt over DoQ was given a query whose server is not asked over DoQ.
    #[error(
        "the query is for a server that is not asked over DNS over QUIC, so it was not sent over it"
    )]
    NotQuic,
    /// The attempt over HTTP/3 was given a query whose server is not asked over DoH on HTTP/3.
    #[error(
        "the query is for a server that is not asked over DNS over HTTPS on HTTP/3, so it was not \
         sent over it"
    )]
    NotHttp3,
    /// The attempt over TCP was given a query whose transport is not TCP.
    #[error("the query is not one for TCP, so it was not sent over TCP")]
    NotTcp,
    /// The query of a plain server was asked of a server over DoT, DoH or DoQ.
    #[error("the server is not asked over plain DNS, so it was not asked over UDP or TCP")]
    NotPlain,
}

/// The query that one attempt sends: its ID, its transport, its padding, its question and its
/// octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    id: u16,
    transport: Transport,
    padding: QueryPadding,
    question: ClientQuestion,
    octets: Vec<u8>,
}

impl Sent {
    /// The ID that went out, which the reply must carry.
    #[must_use]
    pub fn id(&self) -> u16 {
        self.id
    }

    /// The transport of the attempt.
    #[must_use]
    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// How the query is padded. [`QueryPadding::QuicPackets`] asks the attempt to pad its packets.
    #[must_use]
    pub fn padding(&self) -> QueryPadding {
        self.padding
    }

    /// The question asked, which the reply must answer.
    #[must_use]
    pub fn question(&self) -> &ClientQuestion {
        &self.question
    }

    /// The octets of the message, with no length field in front.
    #[must_use]
    pub fn octets(&self) -> &[u8] {
        &self.octets
    }
}
