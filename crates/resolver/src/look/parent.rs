//! What each address of a parent says about the DS set of one zone, judged by the chain of trust.
//!
//! Each address is asked on its own, with no cache. A reply that does not prove what it says is
//! silence, so it never reads as "no DS set".

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use dns_proto::{Class, Ds, Message, Name, Question, RData, Rcode, Record, RecordType, Ttl};
use tadoru_core::{Evidence, Fault, RecordSet, Unsigned, Validation};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::{AT_ONCE, Below, Descent, LookBudget, NoReply, ParentServers, Wire, below};
use crate::chain::Chain;
use crate::chase::{Chase, Chased, DecidedBy, Speaker, Trust, Validator, Verdict};
use crate::denial::{self, Claim};
use crate::iterate::Iteration;
use crate::keys::ZoneKeys;
use crate::serial_time::SerialTime;
use crate::signature::CryptoBudget;
use crate::wall::Wall;

/// The most DS records of one answer that are told apart.
const MOST_DS: usize = 32;

/// The DS records above [`MOST_DS`] that one answer is still judged with. A larger set is not
/// judged, so it costs no canonical form.
const JUDGED_PAST_MOST: usize = 32;

/// The most keys of a DNSKEY set of a parent whose judgments count. The crypto calls of each set
/// are bounded apart, by [`crate::signature::CryptoLimits`].
const MOST_KEYS: usize = 16;

/// What one reply says about the DS set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsAnswer {
    /// The DS set, signed by the parent.
    Names(Vec<Ds<'static>>),
    /// A signed DS set with more records than any zone has.
    TooMany,
    /// A valid proof that no DS set exists.
    Absent,
    /// The parent is proved to be unsigned, and this server says that no DS set exists.
    AbsentUnsigned,
    /// Something came, and this look cannot say what it holds: it does not have the shape of an
    /// answer, it has more records, more signatures or a parent with more keys than a look judges, or
    /// the chain to the parent was not there in time or under a confirmed clock. It can name a key.
    Unjudged,
    /// No reply, REFUSED or NOTAUTH, or a reply that does not prove what it says.
    Silent,
}

/// What one address says about the name servers of the zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delegated {
    /// A referral: the servers that the parent names, with the addresses that came with them.
    Referral {
        names: Vec<Name<'static>>,
        glue: Vec<(Name<'static>, IpAddr)>,
    },
    /// The address answers for the zone itself, so it sends no client to a delegation.
    ServesZone,
    /// The address says that no zone starts at the name, and the records that the parent signed show no NS
    /// set there: the name does not exist, or it is no cut.
    Denied,
    /// None of these, so the list of the servers of the zone is not whole.
    Unknown,
}

/// What one address of the parent says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentReply {
    pub address: IpAddr,
    /// The answer to the DS question.
    pub ds: DsAnswer,
    /// The DS set of a referral, where the reply to the NS question held one.
    pub referred: Option<DsAnswer>,
    pub delegated: Delegated,
    /// Whether the DS or the NS question got a reply other than REFUSED and NOTAUTH, also one that is of
    /// no use here. Such an address is a server that said something, so it is not one that nobody
    /// reached.
    pub has_spoken: bool,
    /// The TTL of the DS sets of this address, the referral included.
    pub ttl: DsTtl,
    /// Whether each question went out as often as it can, with its full time. An address that this
    /// host has no route to is asked in full too. If not, silence says nothing of the address.
    pub all_asked: bool,
}

impl ParentReply {
    /// The reply of an address that was not asked.
    fn silent(address: IpAddr) -> Self {
        Self {
            address,
            ds: DsAnswer::Silent,
            referred: None,
            delegated: Delegated::Unknown,
            has_spoken: false,
            ttl: DsTtl::default(),
            all_asked: false,
        }
    }
}

/// What the signatures over the DS sets of one address say about their TTL. With no DS set that was
/// proved, it has neither, and that does not say that none was there.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DsTtl {
    /// The largest original TTL over each signature that verifies.
    pub largest: Option<Ttl>,
    /// A DS set was proved, and the largest TTL that signs it is not known. It takes nothing from
    /// `largest`, which can be of another DS set of the address.
    pub not_known: bool,
}

impl DsTtl {
    /// Count one more DS set that was proved. `None` is one whose largest TTL is not known.
    fn add(&mut self, ttl: Option<Ttl>) {
        self.largest = self.largest.max(ttl);
        self.not_known |= ttl.is_none();
    }
}

/// Whether the reader of [`Iteration::parent_answers`] got the reply of each address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Whole,
    /// Some reply did not go out before the deadline, or nobody reads any more.
    Part,
}

/// The server has no validator, so no reply can be judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("this server validates nothing")]
pub struct NoValidator;

/// What judges the replies of one look: one empty chain store, and one descent for the questions
/// of the chain.
struct Judge {
    validator: Arc<Validator>,
    parent: Name<'static>,
    apex: Name<'static>,
    descent: Descent,
}

/// What one chase concluded, with what it judged by.
struct Concluded {
    verdict: Verdict,
    /// The keys of the parent, where the chase holds it as Secure.
    keys: Option<Arc<ZoneKeys>>,
    /// The time the chase judged the signatures against.
    time: SerialTime,
    /// What the chase left of the crypto budget of this reply.
    budget: CryptoBudget,
}

/// The reply of `address` to the question `qtype` for `apex`.
async fn asked(
    wire: Wire,
    apex: Name<'static>,
    address: IpAddr,
    qtype: RecordType,
) -> (IpAddr, RecordType, Result<Message<'static>, NoReply>) {
    let reply = wire.ask(&apex, qtype, address).await;
    (address, qtype, reply)
}

/// Whether the question of `reply` went out as often as it can, with its full time.
pub(super) fn is_in_full(reply: &Result<Message<'static>, NoReply>) -> bool {
    !matches!(reply, Err(NoReply::Spent | NoReply::Untried))
}

/// Whether `reply` is what a server says that answers for a zone here, also where it is of no use.
fn has_spoken(reply: &Result<Message<'static>, NoReply>) -> bool {
    match reply {
        Ok(message) => !matches!(message.rcode(), Rcode::REFUSED | Rcode::NOTAUTH),
        Err(failed) => *failed == NoReply::Useless,
    }
}

/// Whether `reply` went out before `deadline`.
async fn deliver(
    replies: &mpsc::Sender<ParentReply>,
    reply: ParentReply,
    deadline: tokio::time::Instant,
) -> bool {
    let sent = tokio::time::timeout_at(deadline, replies.send(reply)).await;
    matches!(sent, Ok(Ok(())))
}

impl Iteration {
    /// What each address of `parent` says about the DS set of `apex`, each sent to `replies` as
    /// soon as both its questions are over. Each address of the parent gets one reply, a silent
    /// one where it was never asked. No judgment starts after `deadline`, and no reply waits for
    /// room in `replies` after it. The result says whether each reply went out. Every send counts
    /// in `budget`.
    ///
    /// # Errors
    ///
    /// [`NoValidator`] where the walk has none.
    pub async fn parent_answers(
        &self,
        parent: &ParentServers,
        apex: &Name<'static>,
        budget: &LookBudget,
        deadline: Instant,
        replies: mpsc::Sender<ParentReply>,
    ) -> Result<Delivery, NoValidator> {
        let validator = self.validator.as_ref().ok_or(NoValidator)?;
        // A chain store of its own, so nothing that was proved earlier takes part, and no
        // negative trust anchor.
        let mut validator = validator.ignoring_negative_anchors();
        validator.chain = Arc::new(Chain::new(Chain::FORWARD_BYTES));
        let wire = Wire {
            walk: self.clone(),
            budget: budget.clone(),
            deadline: deadline.into(),
        };
        let mut judge = Judge {
            validator: Arc::new(validator),
            parent: parent.zone.clone(),
            apex: apex.clone(),
            descent: Descent {
                wire: wire.clone(),
                cuts: HashMap::new(),
                found: HashMap::new(),
                silent: HashSet::new(),
            },
        };
        let addresses = parent.addresses();
        let mut open: BTreeMap<IpAddr, ParentReply> = addresses
            .iter()
            .map(|&address| (address, ParentReply::silent(address)))
            .collect();
        let mut left = addresses.into_iter();
        let mut asking = JoinSet::new();
        let mut delivery = Delivery::Whole;
        // The addresses whose answer to the DS question proves that no NS set is at the apex.
        let mut no_cut = BTreeSet::new();
        loop {
            // The number bounds the questions in flight, not the replies that wait to be judged.
            while asking.len() < AT_ONCE
                && tokio::time::Instant::now() < wire.deadline
                && let Some(address) = left.next()
            {
                asking.spawn(asked(wire.clone(), apex.clone(), address, RecordType::DS));
            }
            let joined = tokio::time::timeout_at(wire.deadline, asking.join_next()).await;
            let Ok(Some(joined)) = joined else { break };
            // The reply of a task that panicked stays open, and goes out silent at the end.
            let Ok((address, qtype, message)) = joined else {
                continue;
            };
            let Some(reply) = open.get_mut(&address) else {
                continue;
            };
            if qtype == RecordType::DS {
                // Asked before the judgment, so a slow chain does not hold the second question.
                asking.spawn(asked(wire.clone(), apex.clone(), address, RecordType::NS));
                reply.all_asked = is_in_full(&message);
                reply.has_spoken = has_spoken(&message);
                reply.ds = match message {
                    Ok(message) if plain(&message, apex) => {
                        let (answer, is_no_cut) = judge.judge(&message, &mut reply.ttl).await;
                        if is_no_cut {
                            no_cut.insert(address);
                        }
                        answer
                    }
                    // It answers for no zone here, so no resolver gets a DS set there.
                    Ok(message) if matches!(message.rcode(), Rcode::REFUSED | Rcode::NOTAUTH) => {
                        DsAnswer::Silent
                    }
                    Ok(_) | Err(NoReply::Useless) => DsAnswer::Unjudged,
                    Err(_) => DsAnswer::Silent,
                };
                continue;
            }
            reply.all_asked &= is_in_full(&message);
            reply.has_spoken |= has_spoken(&message);
            if let Ok(message) = message {
                let is_no_cut = no_cut.contains(&address);
                judge.delegation(&message, is_no_cut, reply).await;
            }
            if let Some(reply) = open.remove(&address)
                && !deliver(&replies, reply, wire.deadline).await
            {
                delivery = Delivery::Part;
            }
            if replies.is_closed() {
                return Ok(Delivery::Part);
            }
        }
        for mut reply in open.into_values() {
            // Its DS question can be over, and its NS question is not.
            reply.all_asked = false;
            if !deliver(&replies, reply, wire.deadline).await {
                delivery = Delivery::Part;
            }
        }
        Ok(delivery)
    }
}

impl Judge {
    /// Take what `ns`, the reply to the NS question, says about the delegation. `is_no_cut` says that the
    /// same address proved that no NS set is there.
    async fn delegation(
        &mut self,
        ns: &Message<'static>,
        is_no_cut: bool,
        reply: &mut ParentReply,
    ) {
        match below(ns, reply.address, &self.apex, &self.parent) {
            Below::Cut(cut) if !cut.held_by.is_empty() => reply.delegated = Delegated::ServesZone,
            Below::Cut(cut) => {
                let glue = cut.glue.into_iter().flat_map(|(name, addresses)| {
                    addresses.into_iter().map(move |at| (name.clone(), at))
                });
                reply.delegated = Delegated::Referral {
                    glue: glue.collect(),
                    names: cut.servers,
                };
                if let Some(referred) = referred(ns, &self.apex) {
                    let (judged, _) = self.judge(&referred, &mut reply.ttl).await;
                    reply.referred = Some(judged);
                }
            }
            Below::Same if is_no_cut => reply.delegated = Delegated::Denied,
            Below::Same | Below::Unclear => {}
        }
    }

    /// The verdict on `message`, a reply about the DS set of the apex, as this look takes it, and whether
    /// its proof also shows that no NS set is at the apex.
    async fn judge(&mut self, message: &Message<'static>, ttl: &mut DsTtl) -> (DsAnswer, bool) {
        // The validation reads the filtered message. An absence reads the one from the network.
        let empty = message.answers.is_empty();
        let message = exact(message, &self.apex);
        let ds = ds_set(&message, &self.apex);
        if ds
            .as_ref()
            .is_some_and(|ds| ds.count() > MOST_DS + JUDGED_PAST_MOST)
        {
            return (DsAnswer::Unjudged, false);
        }
        let question = Question {
            name: self.apex.clone(),
            qtype: RecordType::DS,
            qclass: Class::IN,
        };
        let chase = Chase::new(&message, &question, Speaker::Resolver)
            .with_decider()
            .with_budget(CryptoBudget::default());
        let Some(concluded) = self.drive(chase).await else {
            return (DsAnswer::Unjudged, false);
        };
        let answer = self.read(&concluded.verdict, ds.as_ref(), &message, empty);
        let too_many_keys = concluded
            .keys
            .as_ref()
            .is_some_and(|keys| keys.set().count() > MOST_KEYS);
        if too_many_keys && !matches!(answer, DsAnswer::AbsentUnsigned) {
            return (DsAnswer::Unjudged, false);
        }
        if matches!(answer, DsAnswer::Names(_) | DsAnswer::TooMany)
            && let Some(ds) = ds
        {
            let deadline = self.descent.wire.deadline;
            ttl.add(match concluded.keys {
                Some(keys) => {
                    signed_ttl(keys, ds, concluded.time, concluded.budget, deadline).await
                }
                None => None,
            });
        }
        let is_no_cut = answer == DsAnswer::Absent && shows_no_ns(&concluded.verdict, &self.apex);
        (answer, is_no_cut)
    }

    /// Run `chase` to its verdict, with each question of the chain asked at the servers of the
    /// zone that holds it. `None` where the chain cannot be built in time, or where the clock is
    /// not confirmed, because a verdict under such a clock proves nothing.
    async fn drive(&mut self, mut chase: Chase) -> Option<Concluded> {
        let anchors = self.validator.anchors.load();
        let (system_time, read_at) = (SystemTime::now(), Instant::now());
        let wall = self.validator.wall(&self.apex, system_time, read_at);
        if !matches!(wall, Wall::Checked(_)) {
            return None;
        }
        let deadline = self.descent.wire.deadline;
        loop {
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            let validator = Arc::clone(&self.validator);
            let anchors = Arc::clone(&anchors);
            let step = chase.next_blocking(deadline, move |chase| {
                // The job can wait in the queue of a full pool.
                if tokio::time::Instant::now() >= deadline {
                    return Chased::Unresolvable;
                }
                let chains = |_: &Name<'_>| &*validator.chain;
                let negative = validator.negative.load();
                let trust = Trust {
                    anchors: &anchors,
                    chains: &chains,
                    cuts: None,
                    wall,
                    negative: &negative,
                    system_time,
                    read_at,
                    support: validator.support,
                    failure_ttl: validator.failure_ttl,
                    seen: None,
                };
                chase.next(&trust, Instant::now())
            });
            let next;
            (chase, next) = step.await.ok()?;
            match next {
                Chased::Ask(question) => {
                    let reply = self.chain_reply(&question).await;
                    chase.hear(&question, reply.as_ref(), None);
                }
                Chased::Done(verdict) => {
                    let gone = chase.judged_at()?.saturating_duration_since(read_at);
                    let Wall::Checked(time) = wall.after(system_time, gone) else {
                        return None;
                    };
                    let keys = chase.keys_of(&self.parent);
                    return Some(Concluded {
                        verdict,
                        keys,
                        time,
                        budget: chase.into_budget(),
                    });
                }
                Chased::Unresolvable => return None,
            }
        }
    }

    /// The first reply with AA to a question of the chain, from the servers of its zone.
    async fn chain_reply(&mut self, question: &Question<'static>) -> Option<Message<'static>> {
        let name = &question.name;
        // The DS set of a zone is in the zone above it.
        let holder = match question.qtype {
            RecordType::DS => name.parent()?.into_owned(),
            _ => name.clone(),
        };
        let cut = self.descent.zone_of(&holder, 0).await.ok()?;
        let read = |reply: &Message<'_>, _| {
            let ended = matches!(reply.rcode(), Rcode::NOERROR | Rcode::NXDOMAIN);
            (ended && reply.flags.authoritative()).then(|| reply.clone().into_owned())
        };
        let reply = self
            .descent
            .of_zone(&cut, name, question.qtype, 0, read)
            .await;
        reply.ok().flatten()
    }

    fn read(
        &self,
        verdict: &Verdict,
        ds: Option<&RecordSet>,
        reply: &Message<'_>,
        empty: bool,
    ) -> DsAnswer {
        let [judged] = verdict.sets.as_slice() else {
            return DsAnswer::Silent;
        };
        let parent = &self.parent;
        match (judged.validation, judged.by.as_deref(), ds) {
            (Validation::Secure, Some(DecidedBy::Keys(zone)), Some(ds)) if zone == parent => {
                records(ds)
            }
            (
                Validation::Secure | Validation::Insecure(Unsigned::OptOut),
                Some(DecidedBy::Keys(zone)),
                None,
                // An opt-out span that the parent signed does prove this: a delegation with a DS
                // set has an NSEC3 record of its own (RFC 5155, section 7.1).
            ) if zone == parent && empty => DsAnswer::Absent,
            (
                Validation::Insecure(Unsigned::Proved | Unsigned::OptOut),
                Some(DecidedBy::Zone { name, .. }),
                None,
            ) if parent.is_subdomain_of(name) && empty && soa_of(reply, parent) => {
                DsAnswer::AbsentUnsigned
            }
            // The check stopped before it knew.
            (Validation::Bogus(Fault::Budget(_)) | Validation::Indeterminate(_), _, _) => {
                DsAnswer::Unjudged
            }
            _ => DsAnswer::Silent,
        }
    }
}

/// Whether the records that proved `verdict`, a denial of the DS set of `apex`, also prove that no NS set is
/// there. The signatures of these records are checked already. A proof with an opt-out span is not Secure,
/// and a delegation can be in such a span.
fn shows_no_ns(verdict: &Verdict, apex: &Name<'static>) -> bool {
    let [judged] = verdict.sets.as_slice() else {
        return false;
    };
    let Some(proof) = judged.spans.as_ref() else {
        return false;
    };
    let Some(evidence) = Evidence::new(proof.sets.clone(), Vec::new()) else {
        return false;
    };
    let no_ns = Claim::NoData {
        name: apex,
        qtype: RecordType::NS,
    };
    judged.validation == Validation::Secure
        && [Claim::NoName { name: apex }, no_ns]
            .into_iter()
            .any(|claim| {
                denial::plan_in(&proof.apex, claim, &evidence, &mut CryptoBudget::default()).is_ok()
            })
}

/// The largest original TTL that signs `ds` with `keys` at `time`, checked on the blocking pool. `None`
/// where the check did not end in time.
async fn signed_ttl(
    keys: Arc<ZoneKeys>,
    ds: RecordSet,
    time: SerialTime,
    mut budget: CryptoBudget,
    deadline: tokio::time::Instant,
) -> Option<Ttl> {
    if tokio::time::Instant::now() >= deadline {
        return None;
    }
    let mut job = tokio::task::spawn_blocking(move || {
        // The job can wait in the queue of a full pool.
        match tokio::time::Instant::now() >= deadline {
            true => Ok(None),
            false => keys.largest_original_ttl(&ds, time, &mut budget),
        }
    });
    match tokio::time::timeout_at(deadline, &mut job).await {
        Ok(Ok(Ok(Some(ttl)))) => Some(ttl),
        _ => {
            job.abort();
            None
        }
    }
}

fn records(ds: &RecordSet) -> DsAnswer {
    let records: Vec<Ds<'static>> = ds
        .rdata()
        .iter()
        .filter_map(|rdata| match rdata {
            RData::Ds(ds) => Some(ds.clone().into_owned()),
            _ => None,
        })
        .collect();
    match records.len() > MOST_DS {
        true => DsAnswer::TooMany,
        false => DsAnswer::Names(records),
    }
}

fn signs_ds(record: &Record<'_>) -> bool {
    matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::DS)
}

/// Whether `reply` to the DS question for `apex` has the shape of an answer: AA, not cut, NOERROR
/// or NXDOMAIN, and in the answer section nothing but the DS set of the apex and its signatures.
fn plain(reply: &Message<'_>, apex: &Name<'_>) -> bool {
    let of_apex = |record: &Record<'_>| {
        record.class == Class::IN
            && record.name == *apex
            && (record.record_type() == RecordType::DS || signs_ds(record))
    };
    reply.flags.authoritative()
        && !reply.flags.truncated()
        && matches!(reply.rcode(), Rcode::NOERROR | Rcode::NXDOMAIN)
        && reply.answers.iter().all(of_apex)
        && (reply.answers.is_empty() || reply.rcode() == Rcode::NOERROR)
}

/// `reply` without each signature over a DS set whose label count is not that of `apex`. A
/// wildcard signs no delegation, so a set that only such a signature covers has none here.
fn exact<'a>(reply: &'a Message<'static>, apex: &Name<'_>) -> Cow<'a, Message<'static>> {
    let labels = apex.rrsig_label_count();
    let other = |record: &Record<'_>| {
        matches!(&record.rdata, RData::Rrsig(rrsig)
            if rrsig.type_covered() == RecordType::DS && usize::from(rrsig.labels()) != labels)
    };
    if !reply.answers.iter().any(other) {
        return Cow::Borrowed(reply);
    }
    let mut kept = reply.clone();
    kept.answers.retain(|record| !other(record));
    Cow::Owned(kept)
}

/// The DS set of `apex` in the answer section of `reply`, with its signatures.
fn ds_set(reply: &Message<'_>, apex: &Name<'_>) -> Option<RecordSet> {
    let (signatures, ds): (Vec<_>, Vec<_>) = reply
        .answers
        .iter()
        .filter(|record| record.class == Class::IN && record.name == *apex)
        .map(|record| record.clone().into_owned())
        .partition(signs_ds);
    let set = RecordSet::new(ds)?;
    (set.rtype() == RecordType::DS)
        .then(|| set.with_signatures(signatures))
        .flatten()
}

/// The DS set that the referral `reply` holds for `apex`, as a reply to the DS question.
fn referred(reply: &Message<'static>, apex: &Name<'_>) -> Option<Message<'static>> {
    let held: Vec<Record<'static>> = reply
        .authorities
        .iter()
        .filter(|record| {
            record.class == Class::IN
                && record.name == *apex
                && (record.record_type() == RecordType::DS || signs_ds(record))
        })
        .cloned()
        .collect();
    let any = held
        .iter()
        .any(|record| record.record_type() == RecordType::DS);
    any.then(|| {
        let mut as_answer = reply.clone();
        as_answer.answers = held;
        as_answer.authorities = Vec::new();
        as_answer.additionals = Vec::new();
        as_answer
    })
}

fn soa_of(reply: &Message<'_>, zone: &Name<'_>) -> bool {
    reply.authorities.iter().any(|record| {
        record.class == Class::IN && record.record_type() == RecordType::SOA && record.name == *zone
    })
}
