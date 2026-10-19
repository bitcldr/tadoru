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
    /// The primaries of the stub, which the stub it learns records.
    primaries: Vec<std::net::SocketAddr>,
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
    /// A refresh of the stub at `apex` with `primaries`, which asks one of them for the SOA first.
    pub fn new(apex: &Name<'_>, primaries: &[std::net::SocketAddr]) -> Self {
        Self {
            apex: apex.clone().into_owned(),
            primaries: primaries.to_vec(),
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
        Ok(Learned::Done(LearnedStub::new(
            servers,
            now,
            timers,
            &self.primaries,
        )))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The primary of the stubs of these tests.
    fn primary_address() -> std::net::SocketAddr {
        "192.0.2.53:53".parse().expect("an address")
    }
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
        let mut learning = Learning::new(&apex(), &[primary_address()]);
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

    /// An address question answered by a referral without the AA bit gives no address, and its
    /// glue is not taken. NXDOMAIN with the AA bit gives no address either. The server is then a
    /// warning of the stub, beside a reachable one.
    #[test]
    fn a_referral_for_an_address_gives_no_address_and_no_glue() {
        for (authoritative, rcode) in [(false, Rcode::NOERROR), (true, Rcode::NXDOMAIN)] {
            let (learned, _) = run(|learning| {
                if learning.question().name == name("dc2.corp.example") {
                    let mut referral = reply(learning, authoritative, rcode, Vec::new());
                    referral.authorities.push(record(
                        "dc2.corp.example",
                        RData::Ns(name("dc2.corp.example")),
                    ));
                    referral.additionals.push(record(
                        "dc2.corp.example",
                        RData::A(Ipv4Addr::new(192, 0, 2, 99)),
                    ));
                    return referral;
                }
                primary(learning)
            });
            let stub = learned.expect("dc1 is reachable");
            let dc2 = &stub.servers().servers()[1];
            assert!(dc2.addresses().is_empty(), "{dc2:?}");
            assert_eq!(stub.servers().warnings().len(), 1);
        }
    }

    /// The seeds of the fuzz target `stub_learn`: the apex `home.arpa`, then the replies of a
    /// refresh, each with the choice that writes the asked question, its length and its octets.
    /// One refresh that succeeds, one with a referral for an address, and one that fails at the
    /// NS set. Written by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.
    #[test]
    fn seeds_for_the_stub_learn_target() {
        let wire = |reply: &Message<'static>| -> Vec<u8> {
            let mut bytes = Vec::new();
            reply.write(&mut bytes).expect("a reply that writes");
            bytes
        };
        let seed = |answer: &dyn Fn(&Learning) -> Message<'static>| -> Vec<u8> {
            let apex = name("home.arpa");
            let mut learning = Learning::new(&apex, &[primary_address()]);
            let mut out = vec![0u8];
            for _ in 0..64 {
                let reply = answer(&learning);
                let bytes = wire(&reply);
                out.push(1);
                out.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
                out.extend_from_slice(&bytes);
                match learning.take(&reply, now()) {
                    Ok(Learned::Ask(next)) => learning = next,
                    Ok(Learned::Done(_)) | Err(_) => break,
                }
            }
            out
        };
        // The primary of these tests at `home.arpa`, the apex of the first byte 0.
        let home = |learning: &Learning| -> Message<'static> {
            let question = learning.question();
            let at = |owner: &str| name(&format!("{owner}home.arpa"));
            let answers = match (question.name.to_string().as_str(), question.qtype) {
                ("home.arpa.", RecordType::SOA) => vec![Record::new(
                    at(""),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    soa(),
                )],
                ("home.arpa.", RecordType::NS) => ["dc1.", "dc2."]
                    .into_iter()
                    .map(|server| {
                        Record::new(
                            at(""),
                            Class::IN,
                            Ttl::new(300).unwrap(),
                            RData::Ns(at(server)),
                        )
                    })
                    .chain([Record::new(
                        at(""),
                        Class::IN,
                        Ttl::new(300).unwrap(),
                        RData::Ns(name("ns.elsewhere.example")),
                    )])
                    .collect(),
                ("dc1.home.arpa.", RecordType::A) => vec![Record::new(
                    at("dc1."),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::A(Ipv4Addr::new(10, 0, 0, 53)),
                )],
                _ => Vec::new(),
            };
            reply(learning, true, Rcode::NOERROR, answers)
        };
        let referral = |learning: &Learning| -> Message<'static> {
            if learning.question().name == name("dc2.home.arpa") {
                let mut referral = reply(learning, false, Rcode::NOERROR, Vec::new());
                referral.authorities.push(Record::new(
                    name("dc2.home.arpa"),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Ns(name("dc2.home.arpa")),
                ));
                referral.additionals.push(Record::new(
                    name("dc2.home.arpa"),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::A(Ipv4Addr::new(192, 0, 2, 99)),
                ));
                return referral;
            }
            home(learning)
        };
        let refused = |learning: &Learning| -> Message<'static> {
            let mut answer = home(learning);
            if learning.question().qtype == RecordType::NS {
                answer.set_rcode(Rcode::SERVFAIL);
            }
            answer
        };
        // An address of class CH, which a refresh refuses, so a refresh that read the class
        // nowhere fails the target on this seed.
        let chaos = |learning: &Learning| -> Message<'static> {
            let mut answer = home(learning);
            if learning.question().name == name("dc1.home.arpa") {
                for record in &mut answer.answers {
                    record.class = Class::CH;
                }
            }
            answer
        };
        // A server under `localhost`, which is this machine, so the refresh fails at the end.
        let local = |learning: &Learning| -> Message<'static> {
            let mut answer = home(learning);
            if learning.question().qtype == RecordType::NS {
                answer.answers = vec![Record::new(
                    name("home.arpa"),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Ns(name("ns.localhost")),
                )];
            }
            answer
        };
        // A server whose address is this machine, which the walk never asks, so the refresh fails
        // with the refusal of the servers, as a static stub refuses it (ST1-002).
        let loopback = |learning: &Learning| -> Message<'static> {
            let mut answer = home(learning);
            if learning.question().name == name("dc1.home.arpa") {
                for record in &mut answer.answers {
                    record.rdata = RData::A(Ipv4Addr::LOCALHOST);
                }
            }
            answer
        };
        let mut learning = Learning::new(&name("home.arpa"), &[primary_address()]);
        let unsendable = loop {
            let reply = loopback(&learning);
            match learning.take(&reply, now()) {
                Ok(Learned::Ask(next)) => learning = next,
                Ok(Learned::Done(stub)) => panic!("a stub of this machine: {stub:?}"),
                Err(error) => break error,
            }
        };
        assert!(
            matches!(
                unsendable,
                LearnError::Servers(crate::StubError::Unsendable { .. })
            ),
            "{unsendable}"
        );
        // Eight servers inside the zone, each with an address: the 18 questions of the longest
        // refresh, and the input ends with the last reply.
        let eight = |learning: &Learning| -> Message<'static> {
            let question = learning.question();
            let at = |owner: &str| name(&format!("{owner}home.arpa"));
            let answers = match question.qtype {
                RecordType::SOA => vec![Record::new(
                    at(""),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    soa(),
                )],
                RecordType::NS => (0..8)
                    .map(|n| {
                        Record::new(
                            at(""),
                            Class::IN,
                            Ttl::new(300).unwrap(),
                            RData::Ns(at(&format!("ns{n}."))),
                        )
                    })
                    .collect(),
                RecordType::A => vec![Record::new(
                    question.name.clone(),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::A(Ipv4Addr::new(10, 0, 4, 1)),
                )],
                _ => Vec::new(),
            };
            reply(learning, true, Rcode::NOERROR, answers)
        };
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/stub_learn");
        for (label, bytes) in [
            ("refresh", seed(&home)),
            ("referral", seed(&referral)),
            ("servfail", seed(&refused)),
            ("chaos", seed(&chaos)),
            ("localhost", seed(&local)),
            ("eight", seed(&eight)),
            ("unsendable", seed(&loopback)),
        ] {
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(label), &bytes).unwrap();
            }
            assert_eq!(
                std::fs::read(dir.join(label)).unwrap(),
                bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
            );
        }
    }

    /// An empty reply without the AA bit to an address question is a referral only with an NS set
    /// of class IN at a cut below the apex and at or above the server, and no SOA. Any other ends
    /// the refresh as not authoritative: a lame primary is a reason to ask the next one. Review
    /// found every empty reply without the AA bit read as a referral.
    #[test]
    fn an_empty_reply_without_the_aa_bit_is_no_referral() {
        let dc2 = || name("dc2.corp.example");
        let cut = |owner: &str, class: Class| {
            Record::new(name(owner), class, Ttl::new(300).unwrap(), RData::Ns(dc2()))
        };
        for (label, authorities) in [
            ("lame and empty", vec![]),
            ("pointing up", vec![cut(".", Class::IN)]),
            ("at the apex", vec![cut("corp.example", Class::IN)]),
            (
                "beside the server",
                vec![cut("other.corp.example", Class::IN)],
            ),
            ("of another class", vec![cut("dc2.corp.example", Class::CH)]),
            (
                "with a SOA",
                vec![
                    cut("dc2.corp.example", Class::IN),
                    record("dc2.corp.example", soa()),
                ],
            ),
        ] {
            let (learned, _) = run(|learning| {
                if learning.question().name == dc2() {
                    let mut empty = reply(learning, false, Rcode::NOERROR, Vec::new());
                    empty.authorities = authorities.clone();
                    return empty;
                }
                primary(learning)
            });
            assert_eq!(
                learned.expect_err(label),
                LearnError::NotAuthoritative {
                    asked: RecordType::A
                },
                "{label}"
            );
        }
    }

    /// A record of another class than IN is refused at each step, as a record of another owner or
    /// type is. Review found the class unread, and a CH record written out as one of class IN.
    #[test]
    fn a_record_of_another_class_is_refused() {
        for qtype in [RecordType::SOA, RecordType::NS, RecordType::A] {
            let (learned, _) = run(|learning| {
                let mut answer = primary(learning);
                if learning.question().qtype == qtype {
                    for record in &mut answer.answers {
                        record.class = Class::CH;
                    }
                }
                answer
            });
            let owner = match qtype {
                RecordType::A => name("dc1.corp.example"),
                _ => apex(),
            };
            assert_eq!(
                learned.expect_err("a record of class CH"),
                LearnError::Unexpected {
                    asked: qtype,
                    name: owner,
                    rtype: qtype
                },
                "{qtype}"
            );
        }
    }

    /// A record that a reply repeats is one address, as a set holds each record once (RFC 2181
    /// section 5), and the bound counts distinct addresses. Review found each copy kept.
    #[test]
    fn a_repeated_address_counts_once() {
        let (learned, _) = run(|learning| {
            let mut answer = primary(learning);
            if learning.question().name == name("dc1.corp.example") {
                let copies = answer.answers.clone();
                answer.answers.extend(copies);
            }
            answer
        });
        let stub = learned.expect("the copies are one address");
        assert_eq!(stub.servers().servers()[0].addresses().len(), 2);

        let (learned, _) = run(|learning| {
            let mut answer = primary(learning);
            if learning.question().name == name("dc1.corp.example") {
                let eight: Vec<Record<'static>> = (0..8)
                    .map(|at| match learning.question().qtype {
                        RecordType::A => {
                            record("dc1.corp.example", RData::A(Ipv4Addr::new(10, 0, 2, at)))
                        }
                        _ => record("dc1.corp.example", RData::A(Ipv4Addr::new(10, 0, 2, at))),
                    })
                    .collect();
                if learning.question().qtype == RecordType::A {
                    answer.answers = eight.iter().chain(&eight).cloned().collect();
                } else {
                    answer.answers.clear();
                }
            }
            answer
        });
        let stub = learned.expect("eight distinct addresses, each twice");
        assert_eq!(stub.servers().servers()[0].addresses().len(), 8);
    }

    /// The sentences of a failure of the servers say what the primary did, and name no file and no
    /// line.
    #[test]
    fn a_failure_of_the_servers_names_the_primary() {
        let unreachable = LearnError::Servers(StubError::Unreachable { apex: apex() });
        assert_eq!(
            unreachable.to_string(),
            "every server that the primary names for corp.example. is inside the zone, and the \
             primary gives an address for none"
        );
        let local = LearnError::Servers(StubError::LocalServer {
            line: 3,
            server: name("ns.localhost"),
        });
        assert_eq!(
            local.to_string(),
            "the primary names the server ns.localhost., which is under localhost and so is this \
             machine"
        );
    }

    /// Each fault of a reply ends the refresh with this primary, with its reason.
    #[test]
    fn a_reply_that_breaks_a_rule_ends_the_refresh() {
        // The control: the primary of these tests, with no fault, gives a stub.
        assert!(run(primary).0.is_ok(), "the primary without a fault");
        let at = |qtype: RecordType| move |learning: &Learning| learning.question().qtype == qtype;
        let ns = at(RecordType::NS);
        let a = at(RecordType::A);
        let failure = |change: &dyn Fn(&Learning, Message<'static>) -> Message<'static>| {
            run(|learning| change(learning, primary(learning)))
                .0
                .expect_err("a fault")
        };

        let failed = failure(&|learning, mut reply| {
            if at(RecordType::SOA)(learning) {
                reply.flags = reply.flags.with_authoritative(false);
            }
            reply
        });
        assert_eq!(
            failed,
            LearnError::NotAuthoritative {
                asked: RecordType::SOA
            }
        );
        let failed = failure(&|learning, mut reply| {
            if ns(learning) {
                reply.set_rcode(Rcode::SERVFAIL);
            }
            reply
        });
        assert_eq!(
            failed,
            LearnError::Rcode {
                asked: RecordType::NS,
                rcode: Rcode::SERVFAIL
            }
        );
        let failed = failure(&|learning, mut reply| {
            if a(learning) {
                reply.set_rcode(Rcode::NXDOMAIN);
                reply.flags = reply.flags.with_authoritative(false);
                reply.answers.clear();
            }
            reply
        });
        assert_eq!(
            failed,
            LearnError::Rcode {
                asked: RecordType::A,
                rcode: Rcode::NXDOMAIN
            }
        );
        let failed = failure(&|_, mut reply| {
            reply.flags = reply.flags.with_truncated(true);
            reply
        });
        assert_eq!(
            failed,
            LearnError::Truncated {
                asked: RecordType::SOA
            }
        );
        let failed = failure(&|_, mut reply| {
            reply.flags = reply.flags.with_kind(MessageKind::Query);
            reply
        });
        assert_eq!(
            failed,
            LearnError::NotAReply {
                asked: RecordType::SOA
            }
        );
        let failed = failure(&|_, mut reply| {
            reply.questions[0].qtype = RecordType::TXT;
            reply
        });
        assert_eq!(
            failed,
            LearnError::OtherQuestion {
                asked: RecordType::SOA
            }
        );
        let failed = failure(&|learning, mut reply| {
            if a(learning) {
                reply.answers.push(record(
                    "dc1.corp.example",
                    RData::Cname(name("other.example")),
                ));
            }
            reply
        });
        assert_eq!(
            failed,
            LearnError::Unexpected {
                asked: RecordType::A,
                name: name("dc1.corp.example"),
                rtype: RecordType::CNAME
            }
        );
        let failed = failure(&|learning, mut reply| {
            if at(RecordType::SOA)(learning) {
                reply.answers.push(record("corp.example", soa()));
            }
            reply
        });
        assert_eq!(failed, LearnError::NoSoa);
        let failed = failure(&|learning, mut reply| {
            if ns(learning) {
                reply.answers.clear();
            }
            reply
        });
        assert_eq!(failed, LearnError::NoServers);
        let failed = failure(&|learning, mut reply| {
            if ns(learning) {
                reply.answers = (0..9)
                    .map(|at| {
                        record(
                            "corp.example",
                            RData::Ns(name(&format!("ns{at}.corp.example"))),
                        )
                    })
                    .collect();
            }
            reply
        });
        assert_eq!(failed, LearnError::TooManyServers { servers: 9 });
        // Nine addresses in the A reply alone, and none of AAAA, so the ninth is the one refused.
        let failed = failure(&|learning, mut reply| {
            if a(learning) {
                reply.answers = (0..9)
                    .map(|at| record("dc1.corp.example", RData::A(Ipv4Addr::new(10, 0, 1, at))))
                    .collect();
            }
            if learning.question().qtype == RecordType::AAAA {
                reply.answers.clear();
            }
            reply
        });
        assert_eq!(
            failed,
            LearnError::TooManyAddresses {
                server: name("dc1.corp.example")
            }
        );
        let failed = failure(&|learning, mut reply| {
            if ns(learning) {
                reply.answers = vec![record("corp.example", RData::Ns(name("ns.localhost")))];
            }
            reply
        });
        // Line 2 of the text that the servers are written into: the `$TTL` line, then the NS.
        assert_eq!(
            failed,
            LearnError::Servers(StubError::LocalServer {
                line: 2,
                server: name("ns.localhost")
            })
        );
        assert!(!failed.to_string().contains("line"), "{failed}");
        let failed = failure(&|learning, mut reply| {
            if learning.question().qtype == RecordType::A
                || learning.question().qtype == RecordType::AAAA
            {
                reply.answers.clear();
            }
            if ns(learning) {
                reply.answers.truncate(2);
            }
            reply
        });
        assert_eq!(
            failed,
            LearnError::Servers(StubError::Unreachable { apex: apex() })
        );
    }

    /// The code of a reply and its AA bit decide before what the reply holds: an empty reply
    /// without the AA bit to the question of the NS set is no answer of the primary, and NXDOMAIN
    /// to the question of the SOA is its code, each before the count of the records.
    #[test]
    fn the_code_and_the_aa_bit_come_before_the_records() {
        let (learned, _) = run(|learning| {
            if learning.question().qtype == RecordType::NS {
                return reply(learning, false, Rcode::NOERROR, Vec::new());
            }
            primary(learning)
        });
        assert_eq!(
            learned.expect_err("no AA bit"),
            LearnError::NotAuthoritative {
                asked: RecordType::NS
            }
        );
        let (learned, _) = run(|learning| {
            if learning.question().qtype == RecordType::SOA {
                return reply(learning, true, Rcode::NXDOMAIN, Vec::new());
            }
            primary(learning)
        });
        assert_eq!(
            learned.expect_err("NXDOMAIN"),
            LearnError::Rcode {
                asked: RecordType::SOA,
                rcode: Rcode::NXDOMAIN
            }
        );
    }

    /// The bound of addresses counts the A and the AAAA records of a server together: four of
    /// each are taken, and a fifth A with four AAAA is refused at the AAAA reply. Eight servers are
    /// taken, and so are nine NS records of which one names a server again, in another case.
    #[test]
    fn the_bounds_count_addresses_together_and_servers_once() {
        let addresses = |a: u8, aaaa: u16| {
            move |learning: &Learning| {
                let mut answer = primary(learning);
                let question = learning.question();
                if question.name == name("dc1.corp.example") {
                    answer.answers = match question.qtype {
                        RecordType::A => (0..a)
                            .map(|at| {
                                record("dc1.corp.example", RData::A(Ipv4Addr::new(10, 0, 3, at)))
                            })
                            .collect(),
                        _ => (0..aaaa)
                            .map(|at| {
                                record(
                                    "dc1.corp.example",
                                    RData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 3, at)),
                                )
                            })
                            .collect(),
                    };
                }
                answer
            }
        };
        let (learned, _) = run(addresses(4, 4));
        let stub = learned.expect("four of each");
        assert_eq!(stub.servers().servers()[0].addresses().len(), 8);
        let (learned, asked) = run(addresses(5, 4));
        assert_eq!(
            learned.expect_err("nine together"),
            LearnError::TooManyAddresses {
                server: name("dc1.corp.example")
            }
        );
        assert_eq!(
            asked.last(),
            Some(&(String::from("dc1.corp.example."), RecordType::AAAA)),
            "refused at the AAAA reply"
        );

        let servers = |names: Vec<String>| {
            move |learning: &Learning| {
                let mut answer = primary(learning);
                if learning.question().qtype == RecordType::NS {
                    answer.answers = names
                        .iter()
                        .map(|server| record("corp.example", RData::Ns(name(server))))
                        .collect();
                }
                answer
            }
        };
        let eight: Vec<String> = (0..8)
            .map(|at| format!("ns{at}.elsewhere.example"))
            .collect();
        let (learned, _) = run(servers(eight.clone()));
        assert_eq!(learned.expect("eight servers").servers().servers().len(), 8);
        let mut nine = eight;
        nine.push(String::from("NS3.elsewhere.example"));
        let (learned, _) = run(servers(nine));
        assert_eq!(
            learned
                .expect("eight servers, one named twice")
                .servers()
                .servers()
                .len(),
            8
        );
    }
}
