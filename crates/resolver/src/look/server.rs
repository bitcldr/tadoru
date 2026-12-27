//! What one server of a signed zone says about it: the SOA, the DNSKEY set, the denial set at the
//! apex, and the SOA again, each with the keys that signed it.
//!
//! Each server is asked on its own, with no cache. The keys of the zone are given, so no chain of
//! trust takes part. An answer that none of them signed says nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::SystemTime;

use dns_proto::{Class, Dnskey, Message, Name, RData, Rcode, Record, RecordType, Serial, Ttl};
use tadoru_core::RecordSet;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use super::{AT_ONCE, Delivery, LookBudget, NoReply, NoValidator, Wire};
use crate::iterate::{DNS_PORT, Iteration};
use crate::keys::{CandidateKeys, Support};
use crate::serial_time::SerialTime;
use crate::signature::{CryptoBudget, Signers};
use crate::wall::Wall;

/// The most signatures over one set, and the most keys of one DNSKEY set. An answer with more says
/// nothing: a list that is cut can lack the signature of the key that has to go.
const MOST_SIGNATURES: usize = 8;
const MOST_KEYS: usize = 16;

/// The most replies that go out for one server: after each of the first three answers, after the
/// second reading of the first SOA, and the last one.
const MOST_REPLIES: usize = 5;

/// The judgments that run at once, of each look. A place goes into the job, because a job that runs
/// outlives the look that began it.
static JUDGING: Semaphore = Semaphore::const_new(AT_ONCE);

/// The denial set at the apex of a signed zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApexDenial {
    Nsec,
    Nsec3Param,
}

impl ApexDenial {
    fn rtype(self) -> RecordType {
        match self {
            Self::Nsec => RecordType::NSEC,
            Self::Nsec3Param => RecordType::NSEC3PARAM,
        }
    }
}

/// What a look asks each server of one zone.
#[derive(Debug, Clone)]
pub struct ServerQuestion {
    pub apex: Name<'static>,
    pub denial: ApexDenial,
    /// The keys that the zone has by this server. No other key makes an answer valid.
    pub keys: Vec<Dnskey<'static>>,
}

/// The servers that one look asks, each once, and the way to the reader of the replies. It has room
/// for each reply that the look can make, so a slow reader loses nothing and holds nothing up.
#[derive(Debug)]
pub struct ServersToAsk {
    servers: BTreeSet<SocketAddr>,
    replies: mpsc::Sender<ServerReply>,
}

impl ServersToAsk {
    pub fn new(
        servers: impl IntoIterator<Item = SocketAddr>,
    ) -> (Self, mpsc::Receiver<ServerReply>) {
        let servers: BTreeSet<SocketAddr> = servers.into_iter().collect();
        let (replies, reader) = mpsc::channel((servers.len() * MOST_REPLIES).max(1));
        (Self { servers, replies }, reader)
    }
}

/// How far a server answered: the first of these that one of its questions gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Heard {
    /// A reply with AA.
    Authority,
    /// Another reply, or something that is no reply.
    Other,
    /// A question that did not go out, or not with its full time.
    NotAsked,
    /// This host has no route to the server.
    NoRoute,
    /// Nothing listens at the port, and each other try had its full time with nothing back. A server that
    /// starts again can look so for a moment, so this does not say that it is gone.
    Closed,
    /// REFUSED or NOTAUTH, so no resolver gets data of the zone there.
    Refused,
    /// Each question went out as often as it can, with its full time, and nothing came back.
    NoReply,
}

/// What an answer holds, with the keys whose signature over it verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBy<T> {
    pub what: T,
    pub keys: Vec<Dnskey<'static>>,
    /// Whether each signature was tried with each key that fits it, of the question and of
    /// [`KeysReply::Set`]. If so, a key of the question signed. If not, the answer confirms nothing,
    /// and the keys that were found still count. Where the reply has no such set, a key that only
    /// this server has can have signed too.
    pub ended: bool,
}

/// The answer to the DNSKEY question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeysReply {
    Missing,
    /// A set with AA that this look does not judge, because it has too many keys or signatures, or
    /// because the clock is not confirmed. It can be an older copy of the zone.
    Unjudged,
    /// The server says with AA that the zone has no DNSKEY set. Nobody signs that.
    NoSet,
    /// A set with AA whose scan ended, and no key of the question signed it. It can be an older copy
    /// of the zone. A set whose own signature ended, or is not valid yet, is one too. Nobody can vouch
    /// for it, so it says only that a cache can take it.
    Foreign,
    Set(SignedBy<Vec<Dnskey<'static>>>),
}

/// What one server says. `None` is an answer that did not come, or that no key of the question
/// signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerReply {
    pub server: SocketAddr,
    pub heard: Heard,
    /// Whether each question went out, as often as it can and with its full time. A server that this
    /// host has no route to is asked in full too. `heard` does not say it, because an answer to one
    /// question comes before a question that did not go out.
    pub all_asked: bool,
    /// Whether the clock was confirmed before the first question and at each judgment. If not, no
    /// signature counts, and the reply confirms nothing.
    pub clock: bool,
    /// Whether no later reply of this server comes. A reader joins all replies of a server, because
    /// the last one can lack what an earlier one had where the look failed in between.
    pub last: bool,
    pub soa: [Option<SignedBy<Serial>>; 2],
    pub keys: KeysReply,
    pub denial: Option<SignedBy<()>>,
}

impl ServerReply {
    /// The reply of a server before its first question.
    fn new(server: SocketAddr) -> Self {
        Self {
            server,
            heard: Heard::NotAsked,
            all_asked: false,
            clock: true,
            last: false,
            soa: [None, None],
            keys: KeysReply::Missing,
            denial: None,
        }
    }
}

impl Iteration {
    /// What each server of `asked` says about the zone of `question`. The reply of a server goes to
    /// the reader again after each answer that was judged, before the next question to that server,
    /// so an old thing is with the reader at once. The last one of each server says so, also where
    /// the server was never asked. No question goes out after `deadline`, and every send counts in
    /// `budget`. The result says whether the reader was there for each last reply.
    ///
    /// # Errors
    ///
    /// [`NoValidator`] where the walk has none, so no clock says whether a signature counts.
    pub async fn server_answers(
        &self,
        asked: ServersToAsk,
        question: &ServerQuestion,
        budget: &LookBudget,
        deadline: std::time::Instant,
    ) -> Result<Delivery, NoValidator> {
        if self.validator.is_none() {
            return Err(NoValidator);
        }
        let look = Look {
            wire: Wire {
                walk: self.clone(),
                budget: budget.clone(),
                deadline: deadline.into(),
            },
            question: question.clone(),
            replies: asked.replies,
        };
        // The servers with no last reply yet.
        let mut open: BTreeMap<SocketAddr, ServerReply> = (asked.servers.iter())
            .map(|&server| (server, ServerReply::new(server)))
            .collect();
        let mut left = asked.servers.into_iter();
        let mut asking = JoinSet::new();
        let mut delivery = Delivery::Whole;
        loop {
            while asking.len() < AT_ONCE
                && !look.wire.late()
                && let Some(server) = left.next()
            {
                asking.spawn(look.clone().server(server));
            }
            let Some(joined) = asking.join_next().await else {
                break;
            };
            // The reply of a task that panicked stays open.
            let Ok((server, delivered)) = joined else {
                continue;
            };
            open.remove(&server);
            if !delivered {
                delivery = Delivery::Part;
            }
            if look.replies.is_closed() {
                return Ok(Delivery::Part);
            }
        }
        for mut reply in open.into_values() {
            reply.clock = look.time().is_some();
            reply.last = true;
            if !look.deliver(reply) {
                delivery = Delivery::Part;
            }
        }
        Ok(delivery)
    }
}

/// How far the questions to one server came.
struct Sent {
    heard: Heard,
    all: bool,
}

/// One look at the servers of one zone.
#[derive(Clone)]
struct Look {
    wire: Wire,
    question: ServerQuestion,
    replies: mpsc::Sender<ServerReply>,
}

impl Look {
    /// Ask `server` each question, and give whether the reader was there for its last reply.
    async fn server(self, server: SocketAddr) -> (SocketAddr, bool) {
        let mut reply = ServerReply::new(server);
        // Asked here too, because a server can give nothing to judge.
        reply.clock = self.time().is_some();
        let mut sent = Sent {
            heard: Heard::NoReply,
            all: true,
        };

        let first = self.asked(server, RecordType::SOA, &mut sent).await;
        let first = first.and_then(|message| self.set(&message, RecordType::SOA));
        reply.soa[0] = self.soa(first.clone(), &[], &mut reply.clock).await;
        if !self.deliver(reply.clone()) {
            return (server, false);
        }

        let keys = self.asked(server, RecordType::DNSKEY, &mut sent).await;
        let mut held = Vec::new();
        if let Some(message) = keys {
            if self.denies_keys(&message) {
                reply.keys = KeysReply::NoSet;
            } else if let Some(set) = self.set(&message, RecordType::DNSKEY) {
                let of_set = dnskeys(&set);
                let scan = match set.count() <= MOST_KEYS {
                    true => self.scanned(set, &of_set, &mut reply.clock).await,
                    false => None,
                };
                match scan {
                    None => reply.keys = KeysReply::Unjudged,
                    Some(scan) if self.is_foreign(&scan) => reply.keys = KeysReply::Foreign,
                    Some(scan) => {
                        held.clone_from(&of_set);
                        // A key that only this server has can sign the first SOA too.
                        if let Some(soa) = &mut reply.soa[0] {
                            soa.ended = false;
                        }
                        reply.keys = KeysReply::Set(scan.with(of_set));
                    }
                }
            }
        }
        if !self.deliver(reply.clone()) {
            return (server, false);
        }
        if !held.is_empty() {
            let again = self.soa(first, &held, &mut reply.clock).await;
            reply.soa[0] = joined(reply.soa[0].take(), again);
            if !self.deliver(reply.clone()) {
                return (server, false);
            }
        }

        let denial = self.question.denial.rtype();
        let message = self.asked(server, denial, &mut sent).await;
        if let Some(set) = message.and_then(|message| self.set(&message, denial)) {
            reply.denial = self.signed(set, &held, &mut reply.clock).await;
        }
        if !self.deliver(reply.clone()) {
            return (server, false);
        }

        let second = self.asked(server, RecordType::SOA, &mut sent).await;
        let second = second.and_then(|message| self.set(&message, RecordType::SOA));
        reply.soa[1] = self.soa(second, &held, &mut reply.clock).await;
        (reply.heard, reply.all_asked) = (sent.heard, sent.all);
        reply.last = true;
        (server, self.deliver(reply))
    }

    /// Whether the reader was there for `reply`. There is room for it.
    fn deliver(&self, reply: ServerReply) -> bool {
        self.replies.try_send(reply).is_ok()
    }

    /// The time by a clock that is confirmed.
    fn time(&self) -> Option<SerialTime> {
        let validator = self.wire.walk.validator.as_ref()?;
        let now = std::time::Instant::now();
        match validator.wall(&self.question.apex, SystemTime::now(), now) {
            Wall::Checked(time) => Some(time),
            _ => None,
        }
    }

    /// The reply of `server` to `qtype` for the apex where it has AA. How far it came joins `sent`.
    async fn asked(
        &self,
        server: SocketAddr,
        qtype: RecordType,
        sent: &mut Sent,
    ) -> Option<Message<'static>> {
        // The walk names the port of an address on port 53 itself.
        let at = match server.port() == DNS_PORT {
            true => self.wire.walk.socket(server.ip()),
            false => server,
        };
        let reply = self.wire.ask_at(&self.question.apex, qtype, at).await;
        let heard = heard(&reply);
        sent.heard = heard.min(sent.heard);
        sent.all &= heard != Heard::NotAsked;
        reply.ok().filter(|_| heard == Heard::Authority)
    }

    /// Whether `reply` says that the zone has no DNSKEY set. It needs no SOA, because a resolver can
    /// keep such an answer for a short time too.
    fn denies_keys(&self, reply: &Message<'_>) -> bool {
        let refers = |record: &Record<'_>| record.record_type() == RecordType::NS;
        !reply.flags.truncated()
            && reply.answers.is_empty()
            && !reply.authorities.iter().any(refers)
    }

    /// The set `qtype` of the apex in `reply`, with its signatures, where the answer section holds
    /// that alone.
    fn set(&self, reply: &Message<'static>, qtype: RecordType) -> Option<RecordSet> {
        if reply.flags.truncated() || reply.rcode() != Rcode::NOERROR {
            return None;
        }
        let signs = |record: &Record<'static>| matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == qtype);
        let (signatures, records): (Vec<_>, Vec<_>) =
            reply.answers.iter().cloned().partition(signs);
        let set = RecordSet::new(records)?;
        let is_asked =
            set.rtype() == qtype && set.class() == Class::IN && *set.name() == self.question.apex;
        is_asked.then(|| set.with_signatures(signatures)).flatten()
    }

    /// The serial of the SOA in `set`, with the keys that signed it.
    async fn soa(
        &self,
        set: Option<RecordSet>,
        held: &[Dnskey<'static>],
        clock: &mut bool,
    ) -> Option<SignedBy<Serial>> {
        let set = set?;
        let [RData::Soa(soa)] = set.rdata() else {
            return None;
        };
        let serial = soa.serial;
        Some(self.signed(set, held, clock).await?.with(serial))
    }

    /// The keys that signed `set`, as [`Look::scanned`] finds them. `None` where no key of the
    /// question signed, too.
    async fn signed(
        &self,
        set: RecordSet,
        held: &[Dnskey<'static>],
        clock: &mut bool,
    ) -> Option<SignedBy<()>> {
        let scan = self.scanned(set, held, clock).await?;
        (!self.is_foreign(&scan)).then_some(scan)
    }

    /// Whether the scan ended and no key of the question signed.
    fn is_foreign(&self, scan: &SignedBy<()>) -> bool {
        scan.ended && !(scan.keys.iter()).any(|key| self.question.keys.contains(key))
    }

    /// The keys that signed `set`, of the question and of `held`, the DNSKEY set of the same server.
    /// `None` where the set has too many signatures, and under a clock that is not confirmed, which
    /// `clock` then says.
    async fn scanned(
        &self,
        set: RecordSet,
        held: &[Dnskey<'static>],
        clock: &mut bool,
    ) -> Option<SignedBy<()>> {
        if set.signatures().len() > MOST_SIGNATURES {
            return None;
        }
        let Some(time) = self.time() else {
            *clock = false;
            return None;
        };
        let mut keys = self.question.keys.clone();
        keys.extend_from_slice(held);
        let support = self.wire.walk.validator.as_ref()?.support;
        let work = move || signers(&set, keys, support, time);
        let found = in_place(&JUDGING, self.wire.deadline, work).await;
        // Nobody knows who signed a set that was not tried.
        let found = found.flatten().unwrap_or(Signers {
            keys: Vec::new(),
            ended: false,
        });
        Some(SignedBy {
            what: (),
            keys: found.keys,
            ended: found.ended,
        })
    }
}

impl SignedBy<()> {
    fn with<T>(self, what: T) -> SignedBy<T> {
        SignedBy {
            what,
            keys: self.keys,
            ended: self.ended,
        }
    }
}

/// What `work` gives on the blocking pool, and `None` where that does not come before `deadline`. The
/// place that it takes from `places` goes free when the work ends, not when the caller stops waiting.
pub(super) async fn in_place<T: Send + 'static>(
    places: &'static Semaphore,
    deadline: tokio::time::Instant,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let place = tokio::time::timeout_at(deadline, places.acquire()).await;
    let place = place.ok()?.ok()?;
    let mut job = tokio::task::spawn_blocking(move || {
        let _place = place;
        // The job can wait in the queue of a full pool.
        (tokio::time::Instant::now() < deadline).then(work)
    });
    match tokio::time::timeout_at(deadline, &mut job).await {
        Ok(Ok(done)) => done,
        _ => {
            job.abort();
            None
        }
    }
}

/// Two judgments of one SOA, the second with more keys. A key that the first one found stays, also
/// where a bound, the time or the clock ended the second one before it came to that key.
fn joined(
    first: Option<SignedBy<Serial>>,
    second: Option<SignedBy<Serial>>,
) -> Option<SignedBy<Serial>> {
    let Some(mut all) = first else {
        return second;
    };
    all.ended = second.as_ref().is_some_and(|second| second.ended);
    for key in second.into_iter().flat_map(|second| second.keys) {
        if !all.keys.contains(&key) {
            all.keys.push(key);
        }
    }
    Some(all)
}

/// How far one question came.
pub(super) fn heard(reply: &Result<Message<'static>, NoReply>) -> Heard {
    match reply {
        Ok(reply) => match reply.rcode() {
            Rcode::REFUSED | Rcode::NOTAUTH => Heard::Refused,
            Rcode::NOERROR | Rcode::NXDOMAIN if reply.flags.authoritative() => Heard::Authority,
            _ => Heard::Other,
        },
        Err(NoReply::Useless) => Heard::Other,
        Err(NoReply::Spent | NoReply::Untried) => Heard::NotAsked,
        Err(NoReply::NoRoute) => Heard::NoRoute,
        Err(NoReply::Closed) => Heard::Closed,
        Err(NoReply::Silent) => Heard::NoReply,
    }
}

fn dnskeys(set: &RecordSet) -> Vec<Dnskey<'static>> {
    let keys = set.rdata().iter().filter_map(|rdata| match rdata {
        RData::Dnskey(key) => Some(key.clone()),
        _ => None,
    });
    keys.collect()
}

/// Which of `keys` signed `set` at `time`. `None` where there is no key.
fn signers(
    set: &RecordSet,
    keys: Vec<Dnskey<'static>>,
    support: Support,
    time: SerialTime,
) -> Option<Signers> {
    let record = |key| {
        Record::new(
            set.name().clone(),
            set.class(),
            Ttl::ZERO,
            RData::Dnskey(key),
        )
    };
    let keys = RecordSet::new(keys.into_iter().map(record).collect())?;
    let candidates = CandidateKeys::new(&keys, support)?;
    Some(candidates.signers(set, time, &mut CryptoBudget::default()))
}
