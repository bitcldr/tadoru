//! What a refresh of a learned stub asks one primary, and what it makes of the replies
//! (`09-authoritative-zones/07-zone-types.md`, ADR-072).
//!
//! Pure: [`Learning`] says the next question, and takes the reply to it. It sends nothing and
//! reads no clock, so the task that runs a refresh does the IO, and `zone` stays free of it. A
//! refresh asks one primary for the SOA of the apex, then for its NS set, then for the A and the
//! AAAA records of each server inside the zone. Every reply comes from that one primary, so a
//! failure at any step ends the refresh, and the task asks the next primary from the start. A
//! `Learning` is not `Clone`, so no copy of a refresh can go on with another primary.

use core::fmt;
use std::net::IpAddr;
use std::time::SystemTime;

use dns_proto::{
    Class, Message, MessageKind, Name, Opcode, Question, RData, Rcode, Record, RecordType,
};

use crate::learned_stub::{LearnedStub, StubTimers};
use crate::stub::{StubError, StubServers};
use crate::{MAX_STUB_ADDRESSES, MAX_STUB_SERVERS};

/// A refresh in progress with one primary: what it learned so far, and what it asks next.
///
/// It is not `Clone`, so no copy of a refresh goes on with another primary: a refresh that fails
/// starts again from [`Learning::new`]. Review found a clone mixing the SOA of one primary with the
/// NS set of another.
///
/// ```compile_fail
/// fn copy(learning: &zone::Learning) -> zone::Learning {
///     learning.clone()
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Learning {
    apex: Name<'static>,
    asking: Asking,
    /// The timers of the SOA, once the SOA came.
    timers: Option<StubTimers>,
    /// The NS set of the apex in the order of the reply, each with its addresses so far.
    servers: Vec<(Name<'static>, Vec<IpAddr>)>,
}

/// The question that a refresh asks next.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asking {
    Soa,
    Ns,
    /// The addresses of the server at this place of `servers`, by its name, of this type.
    Address {
        server: usize,
        name: Name<'static>,
        rtype: RecordType,
    },
}

/// What a reply leads to: the next question, or the stub at the end.
#[derive(Debug, PartialEq, Eq)]
pub enum Learned {
    /// The refresh asks again.
    Ask(Learning),
    /// The refresh is done, and this is what it learned.
    Done(LearnedStub),
}

/// Why a refresh with one primary failed. The task asks the next primary.
///
/// A detail enum beside the crate error, [`crate::ZoneError`], as [`crate::ReplayError`] is
/// (`06-rust-style.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LearnError {
    /// A message that is no reply to a standard query.
    NotAReply { asked: RecordType },
    /// A reply cut short. The client asks again over TCP, so one that still arrives cut short
    /// cannot be read whole.
    Truncated { asked: RecordType },
    /// A reply that does not echo the question.
    OtherQuestion { asked: RecordType },
    /// A reply with another code than NOERROR, where only NOERROR does.
    Rcode { asked: RecordType, rcode: Rcode },
    /// A reply without the AA bit that is no referral. A primary answers for its own zone with it.
    NotAuthoritative { asked: RecordType },
    /// A record in the answer that is not of the asked owner, type and class.
    Unexpected {
        asked: RecordType,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// No SOA, or more than one, at the apex in the reply to the question of the SOA.
    NoSoa,
    /// No NS record at the apex in the reply to the question of the NS set.
    NoServers,
    /// More servers in the NS set than a stub names. The count stops at the first one past it.
    TooManyServers { servers: usize },
    /// More addresses of one server than a stub holds.
    TooManyAddresses { server: Name<'static> },
    /// The servers break a rule of a stub, such as a server under `localhost` or no server that the
    /// walk can reach.
    Servers(StubError),
}

impl fmt::Display for LearnError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAReply { asked } => {
                write!(
                    out,
                    "the reply to the {asked} question is no reply to a query"
                )
            }
            Self::Truncated { asked } => {
                write!(out, "the reply to the {asked} question is cut short")
            }
            Self::OtherQuestion { asked } => {
                write!(
                    out,
                    "the reply to the {asked} question answers another question"
                )
            }
            Self::Rcode { asked, rcode } => {
                write!(out, "the primary answers the {asked} question with {rcode}")
            }
            Self::NotAuthoritative { asked } => write!(
                out,
                "the primary answers the {asked} question without the AA bit and with no \
                 referral, so it does not serve the zone"
            ),
            Self::Unexpected { asked, name, rtype } => write!(
                out,
                "the reply to the {asked} question holds a {rtype} record at {name}, of an owner, \
                 a type or a class that it did not ask for"
            ),
            Self::NoSoa => write!(out, "the primary holds no single SOA record at the apex"),
            Self::NoServers => write!(out, "the primary holds no NS record at the apex"),
            Self::TooManyServers { servers } => write!(
                out,
                "the primary names {servers} servers or more, and a stub names {MAX_STUB_SERVERS} \
                 at most"
            ),
            Self::TooManyAddresses { server } => write!(
                out,
                "the primary gives {server} more than {MAX_STUB_ADDRESSES} addresses, and a \
                 server has {MAX_STUB_ADDRESSES} at most"
            ),
            // The rules of a stub speak of a file. The primary's servers are no file, so the two
            // that its replies can break have their own sentences.
            Self::Servers(StubError::Unreachable { apex }) => write!(
                out,
                "every server that the primary names for {apex} is inside the zone, and the \
                 primary gives an address for none"
            ),
            Self::Servers(StubError::LocalServer { server, .. }) => write!(
                out,
                "the primary names the server {server}, which is under localhost and so is this \
                 machine"
            ),
            Self::Servers(error) => write!(
                out,
                "the servers that the primary names break a rule of a stub: {}",
                error.without_line()
            ),
        }
    }
}

impl std::error::Error for LearnError {}

impl Learning {
    /// A refresh of the stub at `apex`, which asks for the SOA first.
    pub fn new(apex: &Name<'_>) -> Self {
        Self {
            apex: apex.clone().into_owned(),
            asking: Asking::Soa,
            timers: None,
            servers: Vec::new(),
        }
    }

    /// The question to ask the primary now, of class IN. The task sends it with recursion clear,
    /// because a primary is asked for its own data.
    pub fn question(&self) -> Question<'static> {
        let (name, qtype) = match &self.asking {
            Asking::Soa => (self.apex.clone(), RecordType::SOA),
            Asking::Ns => (self.apex.clone(), RecordType::NS),
            Asking::Address { name, rtype, .. } => (name.clone(), *rtype),
        };
        Question {
            name,
            qtype,
            qclass: Class::IN,
        }
    }

    /// Take the reply to [`Self::question`], from the primary that this refresh asks. `now` is the
    /// time that a refresh which ends here keeps.
    ///
    /// The caller has matched the reply to its query already: the ID, the address and the port of
    /// the primary, and the transport. It sends each question with recursion clear and without the
    /// DO bit, because a refresh validates nothing.
    ///
    /// Each reply is a NOERROR answer to the question with the AA bit, cut short nowhere, whose
    /// answer records are of the asked owner, type and class IN. The SOA comes alone, and gives the
    /// timers. The NS set holds one to [`MAX_STUB_SERVERS`] servers. Each server inside the zone is
    /// asked for A and then for AAAA, and its addresses together are [`MAX_STUB_ADDRESSES`] at
    /// most, a record the reply repeats counted once (RFC 2181 section 5). An address question
    /// may also come back as NXDOMAIN with the AA bit, or as a referral: no AA bit, no answer, no
    /// SOA, and an NS set of class IN at a cut below the apex and at or above the server. The
    /// server then has no address of that type, and no glue of the referral is taken. At the end,
    /// the servers meet the rules of a stub ([`StubServers`]).
    pub fn take(mut self, reply: &Message<'_>, now: SystemTime) -> Result<Learned, LearnError> {
        let question = self.question();
        let asked = question.qtype;
        if reply.flags.kind() != MessageKind::Response || reply.flags.opcode() != Opcode::QUERY {
            return Err(LearnError::NotAReply { asked });
        }
        if reply.flags.truncated() {
            return Err(LearnError::Truncated { asked });
        }
        let echoed = matches!(reply.questions.as_slice(), [one]
            if one.name == question.name && one.qtype == question.qtype && one.qclass == question.qclass);
        if !echoed {
            return Err(LearnError::OtherQuestion { asked });
        }
        let none = reply.answers.is_empty()
            && matches!(self.asking, Asking::Address { .. })
            && ((reply.rcode() == Rcode::NXDOMAIN && reply.flags.authoritative())
                || (reply.rcode() == Rcode::NOERROR
                    && !reply.flags.authoritative()
                    && self.is_referral(reply, &question.name)));
        if !none {
            if reply.rcode() != Rcode::NOERROR {
                return Err(LearnError::Rcode {
                    asked,
                    rcode: reply.rcode(),
                });
            }
            if !reply.flags.authoritative() {
                return Err(LearnError::NotAuthoritative { asked });
            }
        }
        if let Some(other) = reply.answers.iter().find(|record| {
            record.name != question.name
                || record.record_type() != asked
                || record.class != Class::IN
        }) {
            return Err(LearnError::Unexpected {
                asked,
                name: other.name.clone().into_owned(),
                rtype: other.record_type(),
            });
        }

        match self.asking.clone() {
            Asking::Soa => {
                let [record] = reply.answers.as_slice() else {
                    return Err(LearnError::NoSoa);
                };
                let RData::Soa(soa) = &record.rdata else {
                    return Err(LearnError::NoSoa);
                };
                self.timers = Some(StubTimers::of_soa(soa));
                self.asking = Asking::Ns;
                Ok(Learned::Ask(self))
            }
            Asking::Ns => {
                for record in &reply.answers {
                    let RData::Ns(server) = &record.rdata else {
                        continue;
                    };
                    if self.servers.iter().any(|(name, _)| name == server) {
                        continue;
                    }
                    // The first server past the bound ends the refresh, and no more are read.
                    if self.servers.len() == MAX_STUB_SERVERS {
                        return Err(LearnError::TooManyServers {
                            servers: MAX_STUB_SERVERS + 1,
                        });
                    }
                    self.servers.push((server.clone().into_owned(), Vec::new()));
                }
                if self.servers.is_empty() {
                    return Err(LearnError::NoServers);
                }
                self.next_server(0, now)
            }
            Asking::Address {
                server,
                name,
                rtype,
            } => {
                if let Some((_, addresses)) = self.servers.get_mut(server) {
                    for record in &reply.answers {
                        let address = match &record.rdata {
                            RData::A(address) => IpAddr::V4(*address),
                            RData::Aaaa(address) => IpAddr::V6(*address),
                            _ => continue,
                        };
                        // A set holds each record once, so a record the reply repeats is one.
                        if addresses.contains(&address) {
                            continue;
                        }
                        if addresses.len() == MAX_STUB_ADDRESSES {
                            return Err(LearnError::TooManyAddresses { server: name });
                        }
                        addresses.push(address);
                    }
                }
                if rtype == RecordType::A {
                    self.asking = Asking::Address {
                        server,
                        name,
                        rtype: RecordType::AAAA,
                    };
                    Ok(Learned::Ask(self))
                } else {
                    self.next_server(server + 1, now)
                }
            }
        }
    }

    /// Whether an empty reply without the AA bit to the address question of `server` is a
    /// referral: no SOA in its authority section, and an NS set of class IN at a cut strictly
    /// below the apex and at or above the server. An empty reply of a primary that does not serve
    /// the zone is none, and neither is one that points up.
    fn is_referral(&self, reply: &Message<'_>, server: &Name<'_>) -> bool {
        let soa = reply
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA);
        let cut = |record: &&Record<'_>| {
            record.record_type() == RecordType::NS
                && record.class == Class::IN
                && record.name != self.apex
                && record.name.is_subdomain_of(&self.apex)
                && server.is_subdomain_of(&record.name)
        };
        !soa && reply.authorities.iter().any(|record| cut(&record))
    }

    /// The question of the A records of the first server inside the zone from the place `from`
    /// on, or the end of the refresh where none is left. A server outside the zone is not asked:
    /// the walk finds its addresses on the path of any other name.
    fn next_server(mut self, from: usize, now: SystemTime) -> Result<Learned, LearnError> {
        let inside = self
            .servers
            .iter()
            .enumerate()
            .skip(from)
            .find(|(_, (name, _))| name.is_subdomain_of(&self.apex))
            .map(|(at, (name, _))| (at, name.clone()));
        if let Some((server, name)) = inside {
            self.asking = Asking::Address {
                server,
                name,
                rtype: RecordType::A,
            };
            return Ok(Learned::Ask(self));
        }
        let Some(timers) = self.timers else {
            return Err(LearnError::NoSoa);
        };
        // The servers as the text of a static stub, so one reader holds every rule of a stub.
        let mut text = String::from("$TTL 0\n");
        for (name, _) in &self.servers {
            text.push_str(&format!("{} IN NS {name}\n", self.apex));
        }
        for (name, addresses) in &self.servers {
            for address in addresses {
                let rtype = if address.is_ipv4() { "A" } else { "AAAA" };
                text.push_str(&format!("{name} IN {rtype} {address}\n"));
            }
        }
        let servers = StubServers::read(&self.apex, &text).map_err(LearnError::Servers)?;
        Ok(Learned::Done(LearnedStub::new(servers, now, timers)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Record, Soa, Ttl};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    fn apex() -> Name<'static> {
        name("corp.example")
    }

    fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
        Record::new(
            name(owner),
            Class::IN,
            Ttl::new(300).expect("a lifetime"),
            rdata,
        )
    }

    fn soa() -> RData<'static> {
        RData::Soa(Soa {
            mname: name("dc1.corp.example"),
            rname: name("admin.corp.example"),
            serial: 7,
            refresh: 30,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        })
    }

    /// 2026-10-16 12:00:00 UTC.
    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_792_152_000)
    }

    /// A reply to the question of `learning`, with the AA bit where `authoritative`.
    fn reply(
        learning: &Learning,
        authoritative: bool,
        rcode: Rcode,
        answers: Vec<Record<'static>>,
    ) -> Message<'static> {
        let query = Message::query(7, Opcode::QUERY, learning.question());
        let mut reply = Message::response_to(&query, 1232);
        reply.flags = reply.flags.with_authoritative(authoritative);
        reply.set_rcode(rcode);
        reply.answers = answers;
        reply
    }

    /// What the primary of these tests answers: the SOA, the NS set of `dc1`, `dc2` and a server
    /// outside the zone, an A and an AAAA record of `dc1`, an A record of `dc2`, and NODATA for the
    /// rest.
    fn primary(learning: &Learning) -> Message<'static> {
        let question = learning.question();
        let answers = match (question.name.to_string().as_str(), question.qtype) {
            ("corp.example.", RecordType::SOA) => vec![record("corp.example", soa())],
            ("corp.example.", RecordType::NS) => [
                "dc1.corp.example",
                "dc2.corp.example",
                "ns.elsewhere.example",
            ]
            .into_iter()
            .map(|server| record("corp.example", RData::Ns(name(server))))
            .collect(),
            ("dc1.corp.example.", RecordType::A) => {
                vec![record(
                    "dc1.corp.example",
                    RData::A(Ipv4Addr::new(10, 0, 0, 53)),
                )]
            }
            ("dc1.corp.example.", RecordType::AAAA) => vec![record(
                "dc1.corp.example",
                RData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53)),
            )],
            ("dc2.corp.example.", RecordType::A) => {
                vec![record(
                    "dc2.corp.example",
                    RData::A(Ipv4Addr::new(10, 0, 0, 54)),
                )]
            }
            _ => Vec::new(),
        };
        reply(learning, true, Rcode::NOERROR, answers)
    }

    /// Run a refresh against `answer`, and give what it learned or why it failed, with the
    /// questions it asked.
    fn run(
        mut answer: impl FnMut(&Learning) -> Message<'static>,
    ) -> (Result<LearnedStub, LearnError>, Vec<(String, RecordType)>) {
        let mut learning = Learning::new(&apex());
        let mut asked = Vec::new();
        for _ in 0..64 {
            let question = learning.question();
            asked.push((question.name.to_string(), question.qtype));
            let reply = answer(&learning);
            match learning.take(&reply, now()) {
                Ok(Learned::Ask(next)) => learning = next,
                Ok(Learned::Done(stub)) => return (Ok(stub), asked),
                Err(failure) => return (Err(failure), asked),
            }
        }
        panic!("a refresh that does not end: {asked:?}");
    }

    /// The refresh asks the SOA, the NS set, and A then AAAA of each server inside the zone, in
    /// order, and none of the server outside. It learns the servers with their addresses, the
    /// timers of the SOA held to their bounds, and the time it ended.
    #[test]
    fn a_refresh_asks_in_order_and_learns_the_servers() {
        let (learned, asked) = run(primary);
        let stub = learned.expect("a refresh that succeeds");
        let asked: Vec<(&str, RecordType)> = asked
            .iter()
            .map(|(name, rtype)| (name.as_str(), *rtype))
            .collect();
        assert_eq!(
            asked,
            [
                ("corp.example.", RecordType::SOA),
                ("corp.example.", RecordType::NS),
                ("dc1.corp.example.", RecordType::A),
                ("dc1.corp.example.", RecordType::AAAA),
                ("dc2.corp.example.", RecordType::A),
                ("dc2.corp.example.", RecordType::AAAA),
            ]
        );
        let servers: Vec<(String, usize)> = stub
            .servers()
            .servers()
            .iter()
            .map(|server| (server.name().to_string(), server.addresses().len()))
            .collect();
        assert_eq!(
            servers,
            [
                (String::from("dc1.corp.example."), 2),
                (String::from("dc2.corp.example."), 1),
                (String::from("ns.elsewhere.example."), 0),
            ]
        );
        assert_eq!(
            stub.timers().refresh(),
            Duration::from_secs(300),
            "held to its bounds"
        );
        assert_eq!(stub.refreshed(), now());
    }
}
