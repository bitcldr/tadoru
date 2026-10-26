//! Fuzz the exchange of a learned stub with a primary: any replies in, a learned stub or a failure
//! out, and never a panic (`09-authoritative-zones/07-zone-types.md`).
//!
//! The first byte chooses the apex, as in `zone_read`. The rest is a sequence of replies, each a
//! byte of choices, two bytes of length and the message. Where the low bit of the choices is set,
//! the target writes the asked question into the reply, so a mutation reaches the checks after the
//! echo of the question rather than stopping there. A reply that does not parse ends the input, as
//! a client drops it.
//!
//! What this target holds `Learning` to, against a model of its own that shares no code with it,
//! the bounds of the timers included, written here as numbers:
//!
//! - It answers. A reply gives the next question, the learned stub, or a failure that reads as a
//!   sentence, and never a panic.
//! - The model reads each reply by the rules on its own: a response to a standard query, not cut
//!   short, echoing the question, NOERROR with the AA bit, or for an address NXDOMAIN with the AA
//!   bit or a referral, and each answer record of the asked owner, type and class IN. It counts the
//!   servers and the addresses without repeats, to their bounds, and checks the servers at the end.
//!   The code gives the same outcome, an ask, the end or a failure, for every reply.
//! - Each question is the one the model expects, checked the moment the code gives it: the SOA and
//!   the NS set of the apex, then A and AAAA of each server inside the zone, in the order of the NS
//!   set. A 19th question is a defect, whether or not the input goes on.
//! - A learned stub holds what the model learned: the apex, the servers in order, the addresses of
//!   each, and the timers of the SOA held to their bounds. It holds the rules of a stub and of its
//!   file, and its time is the time given.

#![no_main]

use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use dns_proto::{Class, Message, MessageKind, Name, Opcode, Question, RData, Rcode, RecordType};
use libfuzzer_sys::fuzz_target;
use zone::{LearnError, Learned, Learning, StubError};

/// The rules of a static stub and of a learned one, shared with the replay of the regressions.
#[path = "../../tests/support/stub_rules.rs"]
mod stub_rules;

/// The oracle of the escapes of a zone file, which the rules of a stub use. The fuzz targets
/// `zone_read` and `zone_rewrite` use the rest of it.
#[allow(dead_code)]
#[path = "../../tests/support/escape_rules.rs"]
mod escape_rules;

/// The most questions one refresh asks: the SOA, the NS set, and A and AAAA of eight servers.
const MOST_QUESTIONS: usize = 18;

/// The timers of the model, in seconds, held to the bounds of the design.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Timers {
    refresh: u64,
    retry: u64,
    expire: u64,
}

impl Timers {
    fn of(refresh: u32, retry: u32, expire: u32) -> Self {
        let refresh = u64::from(refresh).clamp(300, 86_400);
        Self {
            refresh,
            retry: u64::from(retry).clamp(60, 3_600).min(refresh),
            expire: u64::from(expire).clamp(refresh, 2_419_200),
        }
    }
}

/// What the model expects a reply to lead to.
#[derive(Debug)]
enum Outcome {
    Ask(Name<'static>, RecordType),
    Done,
    Fail,
}

/// A refresh as the model reads it.
struct Model {
    apex: Name<'static>,
    asking: (Name<'static>, RecordType),
    /// The place of the server asked, for an address question.
    server: usize,
    timers: Option<Timers>,
    servers: Vec<(Name<'static>, Vec<IpAddr>)>,
}

impl Model {
    fn new(apex: &Name<'static>) -> Self {
        Self {
            apex: apex.clone(),
            asking: (apex.clone(), RecordType::SOA),
            server: 0,
            timers: None,
            servers: Vec::new(),
        }
    }

    /// Whether an empty reply without the AA bit to the address question of `server` is a
    /// referral: no SOA, and an NS record of class IN at a cut below the apex, at or above it.
    fn is_referral(&self, reply: &Message<'_>, server: &Name<'_>) -> bool {
        let soa = reply
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA);
        let cut = reply.authorities.iter().any(|record| {
            record.record_type() == RecordType::NS
                && record.class == Class::IN
                && record.name != self.apex
                && record.name.is_subdomain_of(&self.apex)
                && server.is_subdomain_of(&record.name)
        });
        !soa && cut
    }

    /// Read `reply` to the question asked, and say what it leads to.
    fn take(&mut self, reply: &Message<'_>) -> Outcome {
        let (name, qtype) = self.asking.clone();
        if reply.flags.kind() != MessageKind::Response || reply.flags.opcode() != Opcode::QUERY {
            return Outcome::Fail;
        }
        if reply.flags.truncated() {
            return Outcome::Fail;
        }
        let echoed = matches!(reply.questions.as_slice(), [one]
            if one.name == name && one.qtype == qtype && one.qclass == Class::IN);
        if !echoed {
            return Outcome::Fail;
        }
        let address = qtype == RecordType::A || qtype == RecordType::AAAA;
        let aa = reply.flags.authoritative();
        let none = address
            && reply.answers.is_empty()
            && ((reply.rcode() == Rcode::NXDOMAIN && aa)
                || (reply.rcode() == Rcode::NOERROR && !aa && self.is_referral(reply, &name)));
        if !none && (reply.rcode() != Rcode::NOERROR || !aa) {
            return Outcome::Fail;
        }
        let fits = reply.answers.iter().all(|record| {
            record.name == name && record.record_type() == qtype && record.class == Class::IN
        });
        if !fits {
            return Outcome::Fail;
        }
        match qtype {
            RecordType::SOA => {
                let [record] = reply.answers.as_slice() else {
                    return Outcome::Fail;
                };
                let RData::Soa(soa) = &record.rdata else {
                    return Outcome::Fail;
                };
                self.timers = Some(Timers::of(soa.refresh, soa.retry, soa.expire));
                self.asking = (self.apex.clone(), RecordType::NS);
                Outcome::Ask(self.apex.clone(), RecordType::NS)
            }
            RecordType::NS => {
                for record in &reply.answers {
                    let RData::Ns(server) = &record.rdata else {
                        continue;
                    };
                    if self.servers.iter().any(|(known, _)| known == server) {
                        continue;
                    }
                    if self.servers.len() == 8 {
                        return Outcome::Fail;
                    }
                    self.servers.push((server.clone().into_owned(), Vec::new()));
                }
                if self.servers.is_empty() {
                    return Outcome::Fail;
                }
                self.next(0)
            }
            _ => {
                let Some((_, addresses)) = self.servers.get_mut(self.server) else {
                    return Outcome::Fail;
                };
                for record in &reply.answers {
                    let address = match &record.rdata {
                        RData::A(address) => IpAddr::V4(*address),
                        RData::Aaaa(address) => IpAddr::V6(*address),
                        _ => continue,
                    };
                    if addresses.contains(&address) {
                        continue;
                    }
                    if addresses.len() == 8 {
                        return Outcome::Fail;
                    }
                    addresses.push(address);
                }
                if qtype == RecordType::A {
                    self.asking = (name.clone(), RecordType::AAAA);
                    Outcome::Ask(name, RecordType::AAAA)
                } else {
                    self.next(self.server + 1)
                }
            }
        }
    }

    /// The A question of the next server inside the zone from `from` on, or the end, where the
    /// servers meet the rules of a stub that replies can break.
    fn next(&mut self, from: usize) -> Outcome {
        let inside = self
            .servers
            .iter()
            .enumerate()
            .skip(from)
            .find(|(_, (name, _))| name.is_subdomain_of(&self.apex))
            .map(|(at, (name, _))| (at, name.clone()));
        if let Some((at, name)) = inside {
            self.server = at;
            self.asking = (name.clone(), RecordType::A);
            return Outcome::Ask(name, RecordType::A);
        }
        let local = self
            .servers
            .iter()
            .any(|(name, _)| stub_rules::under_localhost(name));
        // An address that the walk never asks refuses the servers, as it refuses a static stub.
        let unsendable = self.servers.iter().any(|(_, addresses)| {
            !addresses
                .iter()
                .all(|address| stub_rules::sendable(*address))
        });
        let reachable = self
            .servers
            .iter()
            .any(|(name, addresses)| !addresses.is_empty() || !name.is_subdomain_of(&self.apex));
        match !local && !unsendable && reachable {
            true => Outcome::Done,
            false => Outcome::Fail,
        }
    }
}

/// Hold the question that the code asks to the one the model expects.
fn expected(question: &Question<'_>, name: &Name<'_>, qtype: RecordType) {
    assert_eq!(question.qclass, Class::IN, "a question of another class");
    assert!(
        question.name.eq_exact(name) && question.qtype == qtype,
        "asked {question:?}, and the model expects {qtype} {name}"
    );
}

fuzz_target!(|data: &[u8]| {
    let (choice, mut rest) = data.split_first().unwrap_or((&0, &[]));
    let apex = match choice % 3 {
        0 => Name::from_text("home.arpa"),
        1 => Name::from_text("iot.home.arpa"),
        _ => Name::from_text("."),
    }
    .expect("an apex this target writes");
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_792_152_000);

    // Two primaries out of order, which the learned stub keeps sorted.
    let primaries: [std::net::SocketAddr; 2] = [
        std::net::SocketAddr::from(([192, 0, 2, 54], 53)),
        std::net::SocketAddr::from(([192, 0, 2, 53], 53)),
    ];
    let mut learning = Learning::new(&apex, &primaries);
    let mut model = Model::new(&apex);
    let mut asked = 1;
    expected(&learning.question(), &apex, RecordType::SOA);
    while let [choices, high, low, tail @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        let Some((bytes, after)) = tail.split_at_checked(length) else {
            return;
        };
        rest = after;
        let Ok(mut reply) = Message::parse(bytes) else {
            return;
        };
        if choices & 1 == 1 {
            reply.questions = vec![learning.question()];
        }

        let outcome = model.take(&reply);
        match (learning.take(&reply, now), outcome) {
            (Ok(Learned::Ask(next)), Outcome::Ask(name, qtype)) => {
                asked += 1;
                assert!(
                    asked <= MOST_QUESTIONS,
                    "a question past the {MOST_QUESTIONS} of a refresh"
                );
                expected(&next.question(), &name, qtype);
                learning = next;
            }
            (Ok(Learned::Done(stub)), Outcome::Done) => {
                assert_eq!(stub.refreshed(), now, "the time of the refresh");
                assert!(stub.from_primaries(&primaries), "the primaries of the stub");
                let timers = stub.timers();
                let model_timers = model.timers.expect("the timers of the SOA");
                assert_eq!(
                    (
                        timers.refresh().as_secs(),
                        timers.retry().as_secs(),
                        timers.expire().as_secs()
                    ),
                    (
                        model_timers.refresh,
                        model_timers.retry,
                        model_timers.expire
                    ),
                    "the timers of the SOA"
                );
                let servers = stub.servers();
                assert_eq!(servers.apex(), &apex);
                let learned: Vec<(Name<'static>, Vec<IpAddr>)> = servers
                    .servers()
                    .iter()
                    .map(|server| (server.name().clone(), server.addresses().to_vec()))
                    .collect();
                assert_eq!(learned, model.servers, "the servers of the model");
                stub_rules::learned_holds(&apex, &stub.to_text(), "the learned stub");
                assert_eq!(
                    zone::LearnedStub::read(&apex, &stub.to_text()).as_ref(),
                    Ok(&stub),
                    "the learned stub does not read back"
                );
                return;
            }
            (Err(failure), Outcome::Fail) => {
                assert!(!failure.to_string().is_empty());
                if let LearnError::Servers(error) = &failure {
                    assert!(
                        matches!(
                            error,
                            StubError::Unreachable { .. }
                                | StubError::LocalServer { .. }
                                | StubError::Unsendable { .. }
                        ),
                        "the servers broke a rule of the file: {error}"
                    );
                }
                return;
            }
            (code, model) => panic!("the code gives {code:?}, and the model {model:?}"),
        }
    }
});
