//! Building an answer out of what the cache already holds.
//!
//! A lookup is not one map lookup. An answer behind an alias is a chain: the
//! name has a CNAME, the target has the records, and both are cached under
//! their own names because that is where their records live. Asking only for
//! the type at the name that was queried misses every aliased name, which is
//! most of the popular internet.

use std::time::{Instant, SystemTime};

use cache::{Cache, ClientRead, Freshness, LookupMode, LookupResult};
use dns_proto::{Class, Name, Question, RData, Rcode, Record, RecordType, Ttl};
use tadoru_core::hops::HopProofs;
use tadoru_core::{
    CacheKey, NegativeAnchors, Partition, Prefetch, RecordSet, Validation, Value, Via,
};

use crate::delegations::Delegations;
use crate::synthesis::{self, Synthesis, Wildcard};

/// The longest alias chain the cache will follow.
///
/// Sixteen is far past anything real and short enough that following a chain
/// costs a bounded number of lookups. A chain that needs more than this is
/// either misconfigured or an attempt to make one query cost many.
const MAX_HOPS: usize = 16;

/// An answer built from what the cache holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedAnswer {
    pub rcode: Rcode,
    /// The alias chain, and the records at the end of it when there are any.
    pub records: Vec<Record<'static>>,
    /// The SOA of a negative answer. RFC 2308 section 6 requires a cached
    /// negative reply to carry it, so a client can cache the denial too.
    pub authorities: Vec<Record<'static>>,
    /// The proof of each alias of the chain that a wildcard made. The writer puts each set behind
    /// the authority section one time, and fails the reply where two parts differ.
    pub hops: Option<Box<HopProofs>>,
    /// `Stale` where any link of the chain was past its time to live, which only
    /// [`assemble_stale`] builds.
    pub freshness: Freshness,
    /// The answer that failed validation, where the entry read is the failure entry of one. Every
    /// reader takes this answer as a failure, and a client with CD set reads what it holds (RFC
    /// 4035 section 3.2.2).
    pub held: Option<Box<tadoru_core::BadAnswer>>,
    /// Whether this read claimed the one prefetch of a link's life, so the caller refreshes the
    /// question. Only a read given a rule claims.
    pub claimed: bool,
    /// Whether the spans of proven denials made this answer, rather than an entry stored under the
    /// name (RFC 8198). The query log names such an answer apart, and it is not a hit of the answer
    /// cache.
    pub synthesized: bool,
    /// The weakest DNSSEC state of the links the answer is read from, folded the way `freshness`
    /// is. A denial above the chain gives the state
    /// that its entry kept.
    pub validation: Validation,
}

impl CachedAnswer {
    /// Which kind of negative answer this is, for the metric that counts them
    /// apart. `None` when the cache answered with records.
    pub fn negative(&self) -> Option<&'static str> {
        // NOERROR with an SOA and nothing of the type asked for. The SOA is what makes it a
        // denial rather than an answer. A positive answer can carry the proof of a wildcard set in
        // its authority section, and a proof holds no SOA.
        let soa = self
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA);
        match self.rcode {
            Rcode::NXDOMAIN => Some("nxdomain"),
            Rcode::SERVFAIL => Some("failed"),
            Rcode::NOERROR if soa => Some("nodata"),
            _ => None,
        }
    }
}

/// The answer to `question` from the cache, or nothing.
///
/// All of it or none of it. A chain whose end is not cached is a miss, even
/// though the links are there: returning the links alone would answer a
/// question about an address with an alias, and the client would have to ask
/// again for the rest. The forward that follows fetches the whole chain, which
/// is one exchange rather than two.
///
/// Where `client` is given, the read is a client's with prefetch on. The walk claims the first link
/// that is due where the whole answer turns out positive, and it marks the name asked as asked by a
/// client where the answer stands: it is no failure, and its state is not the one that
/// `client.dropped` names, which the caller drops. A read on behalf of no client's question passes
/// `None`.
///
/// Where `aggressive` is given, a name the chain ends at can be answered from the spans of proven
/// denials. See [`from_spans`].
pub fn assemble<'p>(
    cache: &Cache,
    question: &Question<'_>,
    partition: impl Into<Partition<'p>>,
    client: Option<ClientRead>,
    aggressive: Option<Aggressive<'_>>,
    now: Instant,
) -> Option<CachedAnswer> {
    lookup(
        cache,
        question,
        &partition.into(),
        Read::Fresh {
            reach: None,
            client,
            aggressive,
        },
        now,
    )
}

/// The same, and where the chain ends at a name the cache misses, a denial of a name above it that
/// reaches that far (RFC 8020).
///
/// The recursive mode's lookup. The climb starts at the end of the alias chain, because that is the
/// name that went unanswered, and the aliases that led there stay in the answer. See
/// [`denial_above`] for the limits.
pub fn assemble_reaching<'p>(
    cache: &Cache,
    question: &Question<'_>,
    partition: impl Into<Partition<'p>>,
    delegations: &Delegations,
    client: Option<ClientRead>,
    aggressive: Option<Aggressive<'_>>,
    now: Instant,
) -> Option<CachedAnswer> {
    lookup(
        cache,
        question,
        &partition.into(),
        Read::Fresh {
            reach: Some(delegations),
            client,
            aggressive,
        },
        now,
    )
}

/// The same, where a link of the chain can be stale: past its time to live and inside the stale
/// window.
///
/// It differs from [`assemble`] in three ways. It does not call `Cache::record`, because the fresh
/// lookup of the same query already counted each name once, and a second count is the admission
/// error of the cache. It does not climb to a denial above the name: the reach of RFC 8020 reads a
/// denial the walk proved while it lives, and a stale one covers a subtree nobody asked about. And
/// it reads past a failure, because `Cache::get_or_stale` never answers one. Each link keeps its
/// own time to live: a fresh alias what is left of it, a stale link the stale answer time to live.
pub fn assemble_stale<'p>(
    cache: &Cache,
    question: &Question<'_>,
    partition: impl Into<Partition<'p>>,
    wall: u32,
    now: Instant,
) -> Option<CachedAnswer> {
    lookup(
        cache,
        question,
        &partition.into(),
        Read::Stale { wall },
        now,
    )
}

/// What a read needs to answer a miss from the spans of proven denials, which is the aggressive use
/// of RFC 8198.
///
/// Only a route that validates builds one, and only while the clock gate trusts the wall clock.
#[derive(Debug, Clone, Copy)]
pub struct Aggressive<'a> {
    /// The route the name goes by. A span proven on one route answers nothing on another.
    pub via: &'a Via<'a>,
    /// The wall clock in seconds since 1970, as the clock gate trusts it. A span past the
    /// expiration of a signature over it answers nothing.
    pub wall: u32,
    /// The negative trust anchors that stand. No name at or below one synthesizes, because the
    /// operator turned validation off there.
    pub negative: &'a NegativeAnchors,
    /// The time an anchor's end is judged against.
    pub system_time: SystemTime,
}

/// What the prefetch rule sees in the chain a question reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Due {
    /// The earliest moment any link of the chain comes due, or `None` where no link is eligible.
    pub at: Option<Instant>,
    /// Whether a client asked for the first link, the name asked for, in its life.
    pub asked: bool,
    /// Whether the chain reaches a positive, eligible link past its time to live. Such a link is a
    /// miss auto prefetch would have prevented.
    pub expired: bool,
}

/// The chain walk of [`assemble`] over `Cache::peek`, which counts and touches nothing and sees an
/// entry past its time to live that the cache still holds.
///
/// Read where the plain cache misses, for the late counter. One peek at the question's name alone
/// misses a live alias whose target expired, so the walk follows the chain.
pub fn due_at<'p>(
    cache: &Cache,
    question: &Question<'_>,
    partition: impl Into<Partition<'p>>,
    rule: Prefetch,
    now: Instant,
) -> Option<Due> {
    let partition = partition.into();
    let mut wanted = question.name.borrowed();
    let mut due = Due {
        at: None,
        asked: false,
        expired: false,
    };
    let mut first = true;
    let mut seen: Vec<Name<'_>> = Vec::new();
    let note = |peeked: &cache::Peek, first: bool, due: &mut Due| {
        if first {
            due.asked = peeked.asked;
        }
        if !peeked.positive || !rule.eligible(peeked.stored) {
            return;
        }
        let share = u64::from(peeked.stored.seconds()) * 1_000 * u64::from(rule.percent()) / 100;
        let starts = peeked
            .expires_at
            .checked_sub(std::time::Duration::from_millis(share))
            .unwrap_or(peeked.expires_at);
        due.at = Some(due.at.map_or(starts, |at| at.min(starts)));
        if !peeked.live {
            due.expired = true;
        }
    };
    for _ in 0..=MAX_HOPS {
        let key = CacheKey::borrowing(&wanted, question.qclass, &partition);
        if let Some(peeked) = cache.peek(&key, question.qtype, now) {
            note(&peeked, first, &mut due);
            return Some(due);
        }
        let peeked = cache.peek(&key, RecordType::CNAME, now)?;
        note(&peeked, first, &mut due);
        first = false;
        let Some(target) = peeked.target else {
            return Some(due);
        };
        if target == wanted || seen.contains(&target) {
            return Some(due);
        }
        seen.push(wanted);
        wanted = target;
    }
    Some(due)
}

/// `held` folded with the state of one more link: the weaker of the two, or the link's own where it
/// is the first.
fn folded(held: Option<Validation>, next: Validation) -> Validation {
    held.map_or(next, |held| held.weakest(next))
}

/// Which data a lookup reads.
#[derive(Debug, Clone, Copy)]
enum Read<'a> {
    /// Live data alone, counting each name for admission. Where `reach` is set, a denial of a name
    /// above answers a name the chain ends at, which is the recursive mode. Where `client` is
    /// set, the first due link is claimed for a positive answer, and the name asked is marked where
    /// the answer stands. Where `aggressive` is set, the
    /// spans of proven denials can answer the name the chain ends at.
    Fresh {
        reach: Option<&'a Delegations>,
        client: Option<ClientRead>,
        aggressive: Option<Aggressive<'a>>,
    },
    /// Live or stale data, counting nothing. `wall` is the time a signature is judged against, so
    /// the window of a Secure set ends at its earliest Signature Expiration.
    Stale { wall: u32 },
}

fn lookup(
    cache: &Cache,
    question: &Question<'_>,
    partition: &Partition<'_>,
    read: Read<'_>,
    now: Instant,
) -> Option<CachedAnswer> {
    let mut records: Vec<Record<'static>> = Vec::new();
    // The proof of each link that a wildcard made, for the authority section. A validator behind
    // this server cannot judge such a link without it.
    let mut hops = HopProofs::default();
    // Borrowed from the question, and then owned by each alias target in turn, so no hop copies
    // the name it reads.
    let mut wanted = question.name.borrowed();
    let mut freshness = Freshness::Fresh;
    // The weakest state of the links read so far, or `None` before the first.
    let mut validation: Option<Validation> = None;
    let client = match read {
        Read::Fresh { client, .. } => client,
        Read::Stale { .. } => None,
    };
    // The first alias link found due, as the key and the type and the expiry that name its entry.
    // Copied for a due link alone, which is rare, so an ordinary hit allocates nothing new. A due
    // answer at the end of the chain is claimed by its own read.
    let mut due: Option<(CacheKey<'static>, RecordType, Instant)> = None;
    // The name asked, where the read of its own name found an alias: that read could not tell yet
    // whether the answer stands, so the mark of the name waits for the end of the chain. The read
    // that found the answer at the name asked marked it itself.
    let mark_first = |answer: CachedAnswer, hop: usize| {
        if hop > 0
            && let Some(client) = client
            && answer.negative() != Some("failed")
            && Some(answer.validation) != client.dropped
        {
            let first = CacheKey::borrowing(&question.name, question.qclass, partition);
            cache.mark_asked(&first, &[question.qtype, RecordType::CNAME], now);
        }
        answer
    };

    // One more turn than there are hops, so a chain of the full length still
    // gets the lookup that answers it. Counting the terminal lookup as a hop
    // would make the limit one shorter than it says.
    for hop in 0..=MAX_HOPS {
        let key = CacheKey::borrowing(&wanted, question.qclass, partition);

        // One read of the name, which counts it once for admission in a fresh read, before
        // either type is read. The admission policy is asking "was this name wanted", and a name
        // is wanted once per query however many types are looked up at it. Counting per lookup
        // would make an uncached name score twice where a cached one scores once, and a newcomer
        // would then beat a resident it should have lost to. Only the first due link of a chain is
        // claimed, so the read claims nothing once a link before it was due.
        let mode = match (read, client) {
            (Read::Stale { wall }, _) => LookupMode::Stale { wall },
            (Read::Fresh { .. }, None) => LookupMode::Fresh,
            (Read::Fresh { .. }, Some(client)) if hop == 0 => LookupMode::Asked(client),
            (Read::Fresh { .. }, Some(client)) if due.is_none() => {
                LookupMode::Claiming(client.prefetch)
            }
            (Read::Fresh { .. }, Some(_)) => LookupMode::Fresh,
        };

        // What the cache says about the type that was asked for, at the name
        // the chain has reached. A denial answers here as well as records do:
        // the entry for a name that does not exist stands in for every type.
        // Otherwise an alias may carry the question onward.
        let found = cache.lookup(&key, question.qtype, mode, now);
        if let LookupResult::Answer { hit, claimed } = found {
            if hit.freshness == Freshness::Stale {
                freshness = Freshness::Stale;
            }
            let validation = folded(validation, hit.validation);
            let answer = match hit.value {
                // Claimed only here, where the whole answer is positive. A due alias whose target
                // is a denial keeps its claim for a later answer that is positive. The hit holds a
                // count of the set the cache holds, and the records are built from it.
                Value::Positive(set) => {
                    records.extend(set.to_records(hit.ttl));
                    // The signatures over the set, which travel inside it. The writer takes them
                    // out for a client with DO clear.
                    records.extend(set.signature_records(hit.ttl));
                    // The read claimed this link where it was the first due one. Where a link
                    // before it was due, that one takes the claim.
                    let claimed = match due {
                        Some((key, rtype, expires_at)) => cache.claim(&key, rtype, expires_at, now),
                        None => claimed,
                    };
                    CachedAnswer {
                        rcode: Rcode::NOERROR,
                        records,
                        authorities: set.proof_records(hit.ttl),
                        hops: hops.boxed(),
                        freshness,
                        held: None,
                        claimed,
                        synthesized: false,
                        validation,
                    }
                }
                // The chain that reached the denial travels with it, because a
                // client asking about the alias needs to be told the alias.
                // The chain is the one this walk took, not one stored beside
                // the denial: two aliases can reach one missing name, and a
                // direct query for that name must receive neither of theirs.
                Value::NameDoesNotExist(denial) => CachedAnswer {
                    rcode: Rcode::NXDOMAIN,
                    records,
                    authorities: proof_of(&denial, hit.ttl),
                    hops: hops.boxed(),
                    freshness,
                    held: None,
                    claimed: false,
                    synthesized: false,
                    validation,
                },
                Value::NoRecordsOfThisType(denial) => CachedAnswer {
                    rcode: Rcode::NOERROR,
                    records,
                    authorities: proof_of(&denial, hit.ttl),
                    hops: hops.boxed(),
                    freshness,
                    held: None,
                    claimed: false,
                    synthesized: false,
                    validation,
                },
                // Nobody answered last time, and RFC 9520 section 3.2 says to
                // suppress the query that would ask again. The chain that
                // reached here is dropped: a failure is not an answer, and
                // records beside a SERVFAIL would claim more than is known.
                // An answer that failed validation is a failure the same way to
                // every client this reader serves. The one reader of the answer
                // it holds is a query with CD set.
                Value::Failed => CachedAnswer {
                    rcode: Rcode::SERVFAIL,
                    records: Vec::new(),
                    authorities: Vec::new(),
                    hops: None,
                    freshness,
                    held: None,
                    claimed: false,
                    synthesized: false,
                    validation,
                },
                // The failure entry of an answer that failed validation. A failure like any other,
                // carrying what a client with CD set reads. Every record of it lives as long as
                // the entry and no longer, so a downstream cache keeps the answer no longer either.
                Value::Bogus(bad) => CachedAnswer {
                    rcode: Rcode::SERVFAIL,
                    records: Vec::new(),
                    authorities: Vec::new(),
                    hops: None,
                    freshness,
                    held: Some(Box::new(tadoru_core::BadAnswer {
                        rcode: bad.rcode,
                        answers: bad
                            .answers
                            .into_iter()
                            .map(|record| with_ttl(record, hit.ttl))
                            .collect(),
                        // A set of the proofs can have less left than the entry, so it keeps
                        // its own.
                        authorities: bad
                            .authorities
                            .into_iter()
                            .map(|record| {
                                let ttl = record.ttl.min(hit.ttl);
                                with_ttl(record, ttl)
                            })
                            .collect(),
                        proofs: bad.proofs.map(|mut proofs| {
                            proofs.set_ttl(hit.ttl);
                            proofs
                        }),
                    })),
                    claimed: false,
                    synthesized: false,
                    validation,
                },
            };
            return Some(mark_first(answer, hop));
        }

        // A query **for** an alias was answered above, so an alias found here is a link rather
        // than the answer.
        let LookupResult::Alias(alias) = found else {
            // Nothing at the end of the chain. The spans of proven denials can answer, in either
            // mode. Then, in the recursive mode, a denial above it can still answer, and the chain
            // that led here goes with it. Found by review: the first version climbed from the name
            // asked rather than from the end of the chain. The spans go first, because they are
            // checked against this name, and the denial above against an ancestor. Found by review
            // as well. A stale read does neither.
            let Read::Fresh {
                reach, aggressive, ..
            } = read
            else {
                return None;
            };
            let found = aggressive.and_then(|aggressive| {
                from_spans(cache, question, &wanted, partition, reach, &aggressive, now)
            });
            match found {
                Some(Synthesis::Denied(denied)) => {
                    return Some(mark_first(
                        CachedAnswer {
                            rcode: denied.rcode,
                            records,
                            authorities: proof_of(&denied.denial, denied.ttl),
                            hops: hops.boxed(),
                            freshness,
                            held: None,
                            claimed: false,
                            synthesized: true,
                            validation: folded(validation, Validation::Secure),
                        },
                        hop,
                    ));
                }
                // A wildcard the answer cache cannot complete gives nothing, as a miss of the
                // spans does, so the denial above still answers. Found by review.
                Some(Synthesis::Wildcard(wildcard)) => {
                    if let Some(set) = expanded(cache, &wildcard, question, partition, now) {
                        records.extend(set.to_records(set.ttl()));
                        records.extend(set.signature_records(set.ttl()));
                        return Some(mark_first(
                            CachedAnswer {
                                rcode: Rcode::NOERROR,
                                records,
                                authorities: set.proof_records(set.ttl()),
                                hops: hops.boxed(),
                                freshness,
                                held: None,
                                claimed: false,
                                synthesized: true,
                                validation: folded(validation, Validation::Secure),
                            },
                            hop,
                        ));
                    }
                }
                None => {}
            }
            let (proof, state) = denial_above(cache, &wanted, question, partition, reach?, now)?;
            return Some(mark_first(
                CachedAnswer {
                    rcode: Rcode::NXDOMAIN,
                    records,
                    authorities: proof,
                    hops: hops.boxed(),
                    freshness,
                    held: None,
                    claimed: false,
                    synthesized: false,
                    validation: folded(validation, state),
                },
                hop,
            ));
        };
        if alias.freshness == Freshness::Stale {
            freshness = Freshness::Stale;
        }
        validation = Some(folded(validation, alias.validation));
        // The first due link, remembered so the whole answer can claim it where it turns out
        // positive. Copied for a due link alone, which is rare.
        if let Some(client) = client
            && due.is_none()
            && alias.set().is_some()
            && client.prefetch.due(
                alias.stored,
                alias.expires_at.saturating_duration_since(now),
            )
        {
            due = Some((
                key.clone().into_owned(),
                RecordType::CNAME,
                alias.expires_at,
            ));
        }
        // One alias or none. A name with two of them is a reply the DNS does
        // not allow, and following one of two would answer half a question.
        let signed = alias.set().filter(|set| set.count() == 1)?;
        let mut links = signed.to_records(alias.ttl);
        links.extend(signed.signature_records(alias.ttl));
        let Some(RData::Cname(target)) = links.first().map(|link| &link.rdata) else {
            return None;
        };
        let target = target.clone();
        let target = target.into_owned();

        // An early exit and not the guarantee. The hop limit above is what
        // bounds the walk; this ends it at the moment it is provably a loop,
        // which costs a walk of a list at most sixteen names long.
        if target == wanted || records.iter().any(|record| record.name == target) {
            return None;
        }

        records.extend(links);
        let secure = alias.validation == Validation::Secure;
        hops.push_stored(signed, alias.ttl, secure, now);
        wanted = target;
    }

    None
}

/// The set at the source of `wildcard`, expanded to the name asked, where the answer cache holds
/// it as Secure. It is read after the read of the spans ended, so the span lock is never held
/// while the answer cache is locked.
fn expanded(
    cache: &Cache,
    wildcard: &Wildcard,
    question: &Question<'_>,
    partition: &Partition<'_>,
    now: Instant,
) -> Option<RecordSet> {
    let key = CacheKey::borrowing(wildcard.source(), question.qclass, partition);
    let hit = cache.get(&key, question.qtype, now)?;
    wildcard.answer(hit.set()?, hit.validation, hit.ttl)
}

/// The SOA of a denial of a name above `name`, where the denial reaches that far.
///
/// RFC 8020 says an NXDOMAIN for a name means no name below it exists either. So a walk that was
/// told `foo.example` does not exist can answer `a.b.foo.example` from that denial rather than
/// asking.
///
/// Two limits come with it. The denial has to come from the zone that holds the name, with AA set,
/// which is every NXDOMAIN the walk stores: the reader takes none without AA. A forwarded one
/// carries no such proof, so only the recursive mode reads this. And the reach stops at the next
/// cut the store knows, and at a DNAME the cache holds. Below a cut a different zone answers, and
/// the parent never spoke for it. Below a DNAME the name is rewritten rather than denied.
///
/// The cut is tested at each name before anything the cache says there, the name itself included,
/// because a zone's apex exists whatever its parent says. Found by review. The denial is read on
/// its own through [`Cache::denial`], because a cached failure of one type can stand beside it and
/// [`Cache::get`] answers with the failure. Found by review as well.
///
/// A cut the store evicted no longer stops the reach. That matters only below a parent that denied
/// a name it delegated, and keeping every cut the store ever saw is a second table with no bound.
///
/// The answer is the ancestor's SOA, the ancestor's proof and its state. A proof that the ancestor
/// does not exist proves every name below it absent. With NSEC, the name sorts in the same gap, and
/// the next name is not below the ancestor, or the ancestor would exist. With NSEC3, the closest
/// encloser and the next closer name are the same for both names. So a downstream validator
/// accepts the proof for the longer name, and the state carries over. A denial with no proof
/// answers with its SOA alone, in the state it was kept with.
fn denial_above(
    cache: &Cache,
    name: &Name<'_>,
    question: &Question<'_>,
    partition: &Partition<'_>,
    delegations: &Delegations,
    now: Instant,
) -> Option<(Vec<Record<'static>>, Validation)> {
    if delegations.is_cut(name) {
        return None;
    }
    let mut at: Name<'static> = name.parent()?.into_owned();
    loop {
        if delegations.is_cut(&at) {
            return None;
        }
        let key = CacheKey::borrowing(&at, question.qclass, partition);
        if cache
            .get(&key, RecordType::DNAME, now)
            .is_some_and(|hit| hit.set().is_some())
        {
            return None;
        }
        if let Some(hit) = cache.denial(&key, now)
            && let Value::NameDoesNotExist(denial) = hit.value
        {
            return Some((proof_of(&denial, hit.ttl), hit.validation));
        }
        let up = at.parent()?.into_owned();
        at = up;
    }
}

/// What the spans of proven denials prove about `name`, the name the chain ends at
/// (RFC 8198 section 5). `None` where they prove nothing, and the query resolves.
///
/// The zone is the longest ancestor of the name whose spans the store holds on this route. The name
/// itself counts as an ancestor, except for a DS question. The parent's zone holds a DS set, so
/// that search starts at the parent.
///
/// The search stops at a DNAME the cache holds above the name, because below a DNAME the name is
/// rewritten rather than denied. In the recursive mode, it also stops at a cut the delegation store
/// knows, where the store does not hold the zone below it. The parent does not speak for the
/// names of its child. The forwarding mode knows no cuts, so there the ancestor delegation rule of
/// the plan refuses a parent's span below a cut. These are the stops of [`denial_above`].
///
/// No name at or below a negative trust anchor that stands synthesizes. A class other than IN
/// synthesizes nothing, because the walk and the forwards validate IN alone.
fn from_spans(
    cache: &Cache,
    question: &Question<'_>,
    name: &Name<'_>,
    partition: &Partition<'_>,
    reach: Option<&Delegations>,
    aggressive: &Aggressive<'_>,
    now: Instant,
) -> Option<Synthesis> {
    if question.qclass != Class::IN
        || aggressive
            .negative
            .covering(name, aggressive.system_time)
            .is_some()
    {
        return None;
    }
    let mut at: Name<'static> = if question.qtype == RecordType::DS {
        name.parent()?.into_owned()
    } else {
        name.clone().into_owned()
    };
    loop {
        if &at != name {
            let key = CacheKey::borrowing(&at, question.qclass, partition);
            if cache
                .get(&key, RecordType::DNAME, now)
                .is_some_and(|hit| hit.set().is_some())
            {
                return None;
            }
        }
        let found = cache.read_spans(
            &at,
            aggressive.via,
            partition.generation,
            now,
            aggressive.wall,
            |spans| synthesis::synthesize(&spans, &at, name, question.qtype),
        );
        if let Some(found) = found {
            // An error is a diagnosis only, and the query resolves. It never becomes Bogus.
            return found.ok();
        }
        if reach.is_some_and(|delegations| delegations.is_cut(&at)) {
            return None;
        }
        let up = at.parent()?.into_owned();
        at = up;
    }
}

/// The authority section of a cached denial: its SOA, and the proof it arrived with. Every record
/// carries the lifetime left of the entry, so a downstream cache keeps none of it longer than this
/// one. A bare denial has no SOA, so its section holds
/// the proof alone.
fn proof_of(denial: &tadoru_core::Denial, ttl: Ttl) -> Vec<Record<'static>> {
    let mut records: Vec<Record<'static>> = denial
        .soa
        .iter()
        .map(|soa| with_ttl(soa.clone(), ttl))
        .collect();
    records.extend(
        denial
            .evidence()
            .to_records()
            .into_iter()
            .map(|record| with_ttl(record, ttl)),
    );
    records
}

/// The same record, with the time to live a client must be told.
fn with_ttl(mut record: Record<'static>, ttl: Ttl) -> Record<'static> {
    record.ttl = ttl;
    record
}

#[cfg(test)]
mod tests;
