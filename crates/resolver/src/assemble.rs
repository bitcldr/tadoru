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
    let mut proofs: Vec<Record<'static>> = Vec::new();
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
                    proofs.extend(set.proof_records(hit.ttl));
                    // The read claimed this link where it was the first due one. Where a link
                    // before it was due, that one takes the claim.
                    let claimed = match due {
                        Some((key, rtype, expires_at)) => cache.claim(&key, rtype, expires_at, now),
                        None => claimed,
                    };
                    CachedAnswer {
                        rcode: Rcode::NOERROR,
                        records,
                        authorities: proofs,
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
                    authorities: [proof_of(&denial, hit.ttl), proofs].concat(),
                    freshness,
                    held: None,
                    claimed: false,
                    synthesized: false,
                    validation,
                },
                Value::NoRecordsOfThisType(denial) => CachedAnswer {
                    rcode: Rcode::NOERROR,
                    records,
                    authorities: [proof_of(&denial, hit.ttl), proofs].concat(),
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
                    freshness,
                    held: Some(Box::new(tadoru_core::BadAnswer {
                        rcode: bad.rcode,
                        answers: bad
                            .answers
                            .into_iter()
                            .map(|record| with_ttl(record, hit.ttl))
                            .collect(),
                        authorities: bad
                            .authorities
                            .into_iter()
                            .map(|record| with_ttl(record, hit.ttl))
                            .collect(),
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
                            authorities: [proof_of(&denied.denial, denied.ttl), proofs].concat(),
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
                        proofs.extend(set.proof_records(set.ttl()));
                        return Some(mark_first(
                            CachedAnswer {
                                rcode: Rcode::NOERROR,
                                records,
                                authorities: proofs,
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
                    authorities: [proof, proofs].concat(),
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
        proofs.extend(signed.proof_records(alias.ttl));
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use cache::TtlLimits;
    use dns_proto::{Class, Name, Ttl};
    use std::net::Ipv4Addr;
    use std::time::Duration;
    use tadoru_core::Generation;
    use tadoru_core::{Kept, RecordSet};

    /// The wall clock a stale read judges a signature against.
    const WALL: u32 = 1_790_000_000;

    fn name(wire: &[u8]) -> Name<'static> {
        Name::parse(wire, 0).unwrap().0.into_owned()
    }

    fn question(wire: &[u8], qtype: RecordType) -> Question<'static> {
        Question {
            name: name(wire),
            qtype,
            qclass: Class::IN,
        }
    }

    fn cache() -> Cache {
        Cache::new(
            TtlLimits::default(),
            cache::StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        )
    }

    fn store(cache: &Cache, record: Record<'static>, now: Instant) {
        let set = RecordSet::new(vec![record]).expect("a set");
        cache.insert(Generation::INITIAL, set, Kept::UNCHECKED, now);
    }

    fn address(wire: &[u8], last: u8, ttl: u32) -> Record<'static> {
        Record::new(
            name(wire),
            Class::IN,
            Ttl::new(ttl).unwrap(),
            RData::A(Ipv4Addr::new(192, 0, 2, last)),
        )
    }

    fn alias(from: &[u8], to: &[u8], ttl: u32) -> Record<'static> {
        Record::new(
            name(from),
            Class::IN,
            Ttl::new(ttl).unwrap(),
            RData::Cname(name(to)),
        )
    }

    /// One name of a long chain.
    fn hop(n: usize) -> Vec<u8> {
        let label = format!("hop{n}");
        let mut wire = vec![u8::try_from(label.len()).unwrap()];
        wire.extend_from_slice(label.as_bytes());
        wire.extend_from_slice(b"\x05other\x03com\x00");
        wire
    }

    const WWW: &[u8] = b"\x03www\x07example\x03com\x00";

    /// A chain is read in one part of the cache, the part of the route of the question. The alias
    /// `www CNAME back` sits in the part of a stub and in the shared part, and each part holds an
    /// address of its own for the target. Each route reads its own address, a target that its part
    /// lacks is a miss rather than the address of the other part, and the stale read takes the part
    /// too. A forward at its trust epoch is a third part, read as a route names it for one query,
    /// through a part that borrows its suffix, so each hop of the chain reads through a borrowed key.
    #[test]
    fn a_chain_is_read_in_the_part_of_its_route() {
        let now = Instant::now();
        let stub =
            tadoru_core::Partition::in_stub(Generation::INITIAL, name(b"\x07example\x03com\x00"));
        let shared = tadoru_core::Partition::from(Generation::INITIAL);
        let forward = tadoru_core::Partition::in_forward(Generation::INITIAL, name(b"\x03com\x00"))
            .at_epoch(1);
        let target = b"\x04back\x07example\x03com\x00";
        let set = |record| RecordSet::new(vec![record]).expect("a set");
        // The chain of `www` in each part, with the target there where `targets` names the part.
        let filled = |targets: &[&tadoru_core::Partition<'_>]| {
            let cache = cache();
            for (part, last) in [(&stub, 1), (&shared, 2), (&forward, 3)] {
                assert!(cache.insert(
                    part.clone(),
                    set(alias(WWW, target, 300)),
                    Kept::UNCHECKED,
                    now
                ));
                if targets.contains(&part) {
                    let address = set(address(target, last, 300));
                    assert!(cache.insert(part.clone(), address, Kept::UNCHECKED, now));
                }
            }
            cache
        };
        let read = |cache: &Cache, part: &tadoru_core::Partition<'_>| {
            let found = assemble(
                cache,
                &question(WWW, RecordType::A),
                part.borrowed(),
                None,
                None,
                now,
            )?;
            Some(found.records.last()?.rdata.clone())
        };
        let a = |last| RData::A(Ipv4Addr::new(192, 0, 2, last));
        let both = filled(&[&stub, &shared, &forward]);
        assert_eq!(read(&both, &stub), Some(a(1)), "the stub");
        assert_eq!(read(&both, &shared), Some(a(2)), "the shared part");
        assert_eq!(read(&both, &forward), Some(a(3)), "the forward");
        assert_eq!(
            read(&filled(&[&stub, &shared]), &forward),
            None,
            "the forward read the target of another part"
        );
        assert_eq!(
            read(&both, &forward.clone().at_epoch(2)),
            None,
            "a later epoch of the forward read the old chain"
        );
        let stale = assemble_stale(
            &both,
            &question(WWW, RecordType::A),
            stub.clone(),
            WALL,
            now,
        )
        .expect("the stale read of the stub");
        assert_eq!(
            stale.records.last().map(|record| record.rdata.clone()),
            Some(a(1))
        );
        assert_eq!(
            read(&filled(&[&shared]), &stub),
            None,
            "the stub read the shared target"
        );
        assert_eq!(
            read(&filled(&[&stub]), &shared),
            None,
            "the shared part read the stub"
        );
    }

    const CDN: &[u8] = b"\x03cdn\x05other\x03com\x00";
    const EDGE: &[u8] = b"\x04edge\x05other\x03com\x00";

    fn soa_record(ttl: u32) -> Record<'static> {
        Record::new(
            name(CDN),
            Class::IN,
            Ttl::new(ttl).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: name(b"\x03ns1\x05other\x03com\x00"),
                rname: name(b"\x04root\x05other\x03com\x00"),
                serial: dns_proto::Serial::new(1),
                refresh: 7_200,
                retry: 3_600,
                expire: 604_800,
                minimum: 300,
            }),
        )
    }

    fn deny(cache: &Cache, wire: &[u8], rtype: Option<RecordType>, ttl: u32, now: Instant) {
        assert!(cache.deny(
            Generation::INITIAL,
            &tadoru_core::NegativeAnswer {
                name: name(wire),
                class: Class::IN,
                rtype,
                denial: tadoru_core::Denial::new(soa_record(3_600)),
                ttl: Ttl::new(ttl).unwrap(),
            },
            Kept::UNCHECKED,
            now,
        ));
    }

    /// An answer read from the cache carries the weakest state of its links: an Insecure alias to
    /// a Secure address is Insecure, and the Secure address alone is Secure.
    #[test]
    fn a_cached_answer_carries_the_weakest_state_of_its_links() {
        let now = Instant::now();
        let cache = cache();
        let insecure = tadoru_core::Validation::Insecure(tadoru_core::Unsigned::Proved);
        let alias_set = RecordSet::new(vec![alias(WWW, CDN, 300)]).unwrap();
        assert!(cache.insert(
            Generation::INITIAL,
            alias_set,
            insecure.kept().unwrap(),
            now
        ));
        let target = RecordSet::new(vec![address(CDN, 1, 300)]).unwrap();
        let rrsig = dns_proto::Rrsig::new(
            RecordType::A,
            dns_proto::Algorithm::ED25519,
            3,
            300,
            2_000_000_000,
            1_000_000_000,
            7,
            name(b"\x05other\x03com\x00"),
            vec![0; 64],
        );
        let signature = Record::new(
            name(CDN),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Rrsig(rrsig),
        );
        let signed = target.with_signatures(vec![signature]).unwrap();
        let secure = tadoru_core::Validation::Secure.kept().unwrap();
        assert!(cache.insert(Generation::INITIAL, signed, secure, now));

        let through = assemble(
            &cache,
            &question(WWW, RecordType::A),
            Generation::INITIAL,
            None,
            None,
            now,
        )
        .expect("the chain");
        assert_eq!(through.validation, insecure);
        let direct = assemble(
            &cache,
            &question(CDN, RecordType::A),
            Generation::INITIAL,
            None,
            None,
            now,
        )
        .expect("the address");
        assert_eq!(direct.validation, tadoru_core::Validation::Secure);
    }

    /// The late counter's walk: a positive, eligible link past its time to live, asked for in its
    /// life, is a miss auto prefetch would have prevented. A live alias whose target expired counts,
    /// and a name nobody asked for does not.
    #[test]
    fn due_at_finds_an_expired_link_a_client_asked_for() {
        let rule = Prefetch::new(10, Ttl::new(10).unwrap()).unwrap();
        let cache = stale_cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, address(CDN, 7, 20), now);
        let asked = question(WWW, RecordType::A);
        assert!(assemble(&cache, &asked, Generation::INITIAL, None, None, now).is_some());
        let first = CacheKey::new(name(WWW), Class::IN, Generation::INITIAL);
        cache.mark_asked(&first, &[RecordType::A, RecordType::CNAME], now);

        let later = now + Duration::from_secs(25);
        let due = due_at(&cache, &asked, Generation::INITIAL, rule, later).expect("a chain");
        assert!(due.asked, "the alias was marked by a client's hit");
        assert!(due.expired, "the target is past its time to live");
        assert_eq!(
            due.at,
            Some(now + Duration::from_secs(18)),
            "the target is due first"
        );

        let unasked = question(EDGE, RecordType::A);
        store(&cache, address(EDGE, 8, 20), now);
        let due = due_at(&cache, &unasked, Generation::INITIAL, rule, later).expect("a name");
        assert!(due.expired && !due.asked, "nobody asked for it in its life");
    }

    /// A client's read with prefetch on, due in the last half of a life, that drops `dropped`.
    fn client_read(dropped: Option<Validation>) -> Option<ClientRead> {
        Some(ClientRead {
            prefetch: Prefetch::new(50, Ttl::new(1).unwrap()).unwrap(),
            dropped,
        })
    }

    fn peeked(cache: &Cache, wire: &[u8], rtype: RecordType, now: Instant) -> cache::Peek {
        let key = CacheKey::new(name(wire), Class::IN, Generation::INITIAL);
        cache.peek(&key, rtype, now).expect("held")
    }

    /// A client's hit marks the name it asked: in the read of the name where it holds the answer,
    /// and once the chain answers where it holds an alias. A read that is no client's marks
    /// nothing, and neither does a chain that ends in a failure or one whose state the reader
    /// drops.
    /// Break: drop the mark at the end of a chain, or its test of `dropped`.
    #[test]
    fn a_client_hit_marks_the_name_asked_and_a_chain_marks_its_first_link() {
        let cache = cache();
        let now = Instant::now();
        let read = |wire: &[u8], client| {
            assemble(
                &cache,
                &question(wire, RecordType::A),
                Generation::INITIAL,
                client,
                None,
                now,
            )
        };
        store(&cache, address(EDGE, 8, 300), now);
        read(EDGE, None).expect("the address");
        assert!(
            !peeked(&cache, EDGE, RecordType::A, now).asked,
            "no client's read"
        );
        read(EDGE, client_read(None)).expect("the address");
        assert!(peeked(&cache, EDGE, RecordType::A, now).asked);

        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, address(CDN, 7, 300), now);
        read(WWW, None).expect("the chain");
        assert!(!peeked(&cache, WWW, RecordType::CNAME, now).asked);
        read(WWW, client_read(None)).expect("the chain");
        assert!(
            peeked(&cache, WWW, RecordType::CNAME, now).asked,
            "the first link"
        );
        assert!(
            !peeked(&cache, CDN, RecordType::A, now).asked,
            "not the name asked"
        );

        let broken = b"\x06broken\x07example\x03com\x00";
        let failing = b"\x07failing\x05other\x03com\x00";
        store(&cache, alias(broken, failing, 300), now);
        assert!(cache.fail(
            Generation::INITIAL,
            name(failing),
            Class::IN,
            RecordType::A,
            Ttl::new(5).unwrap(),
            now
        ));
        let answer = read(broken, client_read(None)).expect("the failure");
        assert_eq!(answer.rcode, Rcode::SERVFAIL);
        assert!(
            !peeked(&cache, broken, RecordType::CNAME, now).asked,
            "a failure"
        );

        // Both links in the state of the clock gate, so the chain is in it too.
        let gate = Validation::Indeterminate(tadoru_core::Undecided::Clock);
        let clock = b"\x05clock\x07example\x03com\x00";
        let target = b"\x06target\x05other\x03com\x00";
        for record in [alias(clock, target, 30), address(target, 9, 30)] {
            let set = RecordSet::new(vec![record]).unwrap();
            assert!(cache.insert(Generation::INITIAL, set, gate.kept().unwrap(), now));
        }
        let answer = read(clock, client_read(Some(gate))).expect("the chain");
        assert_eq!(answer.validation, gate);
        assert!(
            !peeked(&cache, clock, RecordType::CNAME, now).asked,
            "the reader drops it"
        );
        read(clock, client_read(None)).expect("the chain");
        assert!(
            peeked(&cache, clock, RecordType::CNAME, now).asked,
            "a reader that keeps it"
        );
    }

    /// The claim of a due entry goes to the first read and to no read after it, for an address the
    /// name holds, and in a chain for the first link that is due: the alias where it is due, with
    /// its target due or not, and the target where the alias is not due.
    /// Break: claim on every read, in the read of the cache or in the claim at the end of a chain;
    /// let every link after the first claim, with no test of a due link before it; or let no link
    /// after the first claim.
    #[test]
    fn two_assembles_of_a_due_entry_give_one_claim() {
        let cache = cache();
        let now = Instant::now();
        let read = |wire: &[u8], at: Instant| {
            assemble(
                &cache,
                &question(wire, RecordType::A),
                Generation::INITIAL,
                client_read(None),
                None,
                at,
            )
            .expect("an answer")
            .claimed
        };
        store(&cache, address(EDGE, 8, 10), now);
        store(&cache, alias(WWW, CDN, 10), now);
        store(&cache, address(CDN, 7, 300), now);
        // 4 of 10 seconds left: the address and the alias are due, and the target is not.
        let due = now + Duration::from_secs(6);
        assert!(read(EDGE, due));
        assert!(!read(EDGE, due), "one claim in a life");
        assert!(read(WWW, due));
        assert!(!read(WWW, due), "one claim in a life of the link");
        assert!(peeked(&cache, WWW, RecordType::CNAME, due).claimed);
        assert!(
            !peeked(&cache, CDN, RecordType::A, due).claimed,
            "only the first due link"
        );

        // Both links due: the alias takes the claim, and the target, read after it, takes none.
        let both = b"\x04both\x07example\x03com\x00";
        let both_end = b"\x08both-end\x05other\x03com\x00";
        store(&cache, alias(both, both_end, 10), now);
        store(&cache, address(both_end, 9, 10), now);
        assert!(read(both, due));
        assert!(peeked(&cache, both, RecordType::CNAME, due).claimed);
        assert!(
            !peeked(&cache, both_end, RecordType::A, due).claimed,
            "a link before it was due"
        );
        assert!(!read(both, due), "one claim in a life of the link");

        // The alias not due and the target due: the read of the target takes the claim.
        let late = b"\x04late\x07example\x03com\x00";
        let late_end = b"\x08late-end\x05other\x03com\x00";
        store(&cache, alias(late, late_end, 300), now);
        store(&cache, address(late_end, 9, 10), now);
        assert!(read(late, due));
        assert!(!peeked(&cache, late, RecordType::CNAME, due).claimed);
        assert!(
            peeked(&cache, late_end, RecordType::A, due).claimed,
            "the first due link"
        );
        assert!(!read(late, due), "one claim in a life of the target");
    }

    fn stale_cache() -> Cache {
        Cache::new(
            TtlLimits::default(),
            cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap(),
            Cache::DEFAULT_BYTES,
        )
    }

    /// A chain with a fresh alias and a stale target is a stale answer, and each
    /// link keeps its own time to live. The fresh reader misses it.
    #[test]
    fn a_chain_with_a_stale_link_is_a_stale_answer() {
        let cache = stale_cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, address(CDN, 7, 10), now);
        let later = now + Duration::from_secs(20);
        let asked = question(WWW, RecordType::A);

        assert!(assemble(&cache, &asked, Generation::INITIAL, None, None, later).is_none());
        let answer = assemble_stale(&cache, &asked, Generation::INITIAL, WALL, later)
            .expect("a stale answer");
        assert_eq!(answer.freshness, Freshness::Stale);
        assert_eq!(answer.rcode, Rcode::NOERROR);
        assert_eq!(answer.records.len(), 2);
        assert_eq!(answer.records[0].ttl.seconds(), 280, "the fresh alias");
        assert_eq!(answer.records[1].ttl.seconds(), 30, "the stale target");
    }

    /// Where every link is fresh, the stale reader answers what the fresh one
    /// does, and says so.
    #[test]
    fn a_fresh_chain_is_a_fresh_answer_to_the_stale_reader() {
        let cache = stale_cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, address(CDN, 7, 300), now);
        let asked = question(WWW, RecordType::A);
        let fresh =
            assemble(&cache, &asked, Generation::INITIAL, None, None, now).expect("an answer");
        let either =
            assemble_stale(&cache, &asked, Generation::INITIAL, WALL, now).expect("an answer");
        assert_eq!(fresh, either);
        assert_eq!(either.freshness, Freshness::Fresh);
    }

    /// A failure at the end of the chain answers SERVFAIL to the fresh reader,
    /// and the stale reader reads past it to the data it hides.
    #[test]
    fn the_stale_reader_reads_past_a_failure_at_the_end() {
        let cache = stale_cache();
        let now = Instant::now();
        store(&cache, address(CDN, 7, 10), now);
        let later = now + Duration::from_secs(20);
        assert!(cache.fail(
            Generation::INITIAL,
            name(CDN),
            Class::IN,
            RecordType::A,
            Ttl::new(30).unwrap(),
            later,
        ));
        let asked = question(CDN, RecordType::A);
        let fresh =
            assemble(&cache, &asked, Generation::INITIAL, None, None, later).expect("the failure");
        assert_eq!(fresh.rcode, Rcode::SERVFAIL);
        let stale =
            assemble_stale(&cache, &asked, Generation::INITIAL, WALL, later).expect("the data");
        assert_eq!(stale.rcode, Rcode::NOERROR);
        assert_eq!(stale.freshness, Freshness::Stale);
    }

    /// A denial reached through an alias is served with the alias, because a
    /// client asking about the alias has to be told the alias. The chain is the
    /// one this walk took: two aliases can reach one missing name, and a direct
    /// query for that name must receive neither of theirs.
    #[test]
    fn a_denial_after_an_alias_is_served_with_the_chain() {
        let cache = cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        deny(&cache, CDN, None, 300, now);

        let answer = assemble(
            &cache,
            &question(WWW, RecordType::A),
            Generation::INITIAL,
            None,
            None,
            now,
        )
        .expect("a denial is an answer");

        assert_eq!(answer.rcode, Rcode::NXDOMAIN);
        assert_eq!(answer.records.len(), 1, "the alias must travel with it");
        assert_eq!(answer.records[0].record_type(), RecordType::CNAME);
        assert_eq!(
            answer.authorities.len(),
            1,
            "RFC 2308 section 6 wants the SOA"
        );
        assert_eq!(answer.authorities[0].record_type(), RecordType::SOA);
    }

    /// The same for a NODATA, which is NOERROR rather than NXDOMAIN.
    #[test]
    fn a_nodata_after_an_alias_keeps_its_response_code() {
        let cache = cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        deny(&cache, CDN, Some(RecordType::A), 300, now);

        let answer = assemble(
            &cache,
            &question(WWW, RecordType::A),
            Generation::INITIAL,
            None,
            None,
            now,
        )
        .expect("a denial is an answer");

        assert_eq!(answer.rcode, Rcode::NOERROR);
        assert_eq!(answer.records.len(), 1);
        assert_eq!(answer.authorities.len(), 1);
    }

    /// The SOA carries what is left of the denial's life, not what it was
    /// stored with. A downstream cache expires the denial in step with this one
    /// only if it is told the truth (RFC 2308 section 5).
    #[test]
    fn the_soa_of_a_denial_counts_down() {
        let cache = cache();
        let stored = Instant::now();
        deny(&cache, WWW, None, 300, stored);

        let later = stored + Duration::from_secs(100);
        let answer = assemble(
            &cache,
            &question(WWW, RecordType::A),
            Generation::INITIAL,
            None,
            None,
            later,
        )
        .expect("still denied");

        assert_eq!(
            answer.authorities[0].ttl.seconds(),
            200,
            "the SOA was served with the lifetime it started with"
        );
    }

    #[test]
    fn a_plain_name_is_answered() {
        let cache = cache();
        let now = Instant::now();
        store(&cache, address(WWW, 1, 300), now);

        let answer = assemble(
            &cache,
            &question(WWW, RecordType::A),
            Generation::INITIAL,
            None,
            None,
            now,
        )
        .expect("a hit");
        let records = answer.records;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].rdata, RData::A(Ipv4Addr::new(192, 0, 2, 1)));
    }

    /// The reason this module exists. Both halves of the chain are cached under
    /// their own names, and asking only for the type at the queried name finds
    /// neither.
    #[test]
    fn an_alias_chain_is_followed() {
        let cache = cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, address(CDN, 1, 300), now);

        let answer = assemble(
            &cache,
            &question(WWW, RecordType::A),
            Generation::INITIAL,
            None,
            None,
            now,
        )
        .expect("a hit");
        let records = answer.records;
        assert_eq!(records.len(), 2, "the chain lost a link");
        assert_eq!(records[0].record_type(), RecordType::CNAME);
        assert_eq!(records[1].record_type(), RecordType::A);
        assert_eq!(records[1].name, name(CDN));
    }

    #[test]
    fn a_chain_of_two_aliases_is_followed() {
        let cache = cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, alias(CDN, EDGE, 300), now);
        store(&cache, address(EDGE, 1, 300), now);

        let answer = assemble(
            &cache,
            &question(WWW, RecordType::A),
            Generation::INITIAL,
            None,
            None,
            now,
        )
        .expect("a hit");
        let records = answer.records;
        assert_eq!(records.len(), 3);
    }

    /// Half a chain is a miss. Returning the links alone would answer a
    /// question about an address with an alias, and the client would have to
    /// ask again for the rest.
    #[test]
    fn a_chain_whose_end_is_missing_is_a_miss() {
        let cache = cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);

        assert!(
            assemble(
                &cache,
                &question(WWW, RecordType::A),
                Generation::INITIAL,
                None,
                None,
                now
            )
            .is_none()
        );
    }

    /// Each link is served with its own remaining time to live, because each
    /// was cached at its own moment and expires at its own.
    #[test]
    fn every_link_carries_its_own_remaining_ttl() {
        let cache = cache();
        let start = Instant::now();
        store(&cache, alias(WWW, CDN, 300), start);
        store(
            &cache,
            address(CDN, 1, 100),
            start + Duration::from_secs(50),
        );

        let later = start + Duration::from_secs(80);
        let answer = assemble(
            &cache,
            &question(WWW, RecordType::A),
            Generation::INITIAL,
            None,
            None,
            later,
        )
        .expect("a hit");
        let records = answer.records;

        assert_eq!(records[0].ttl.seconds(), 220, "the alias");
        assert_eq!(records[1].ttl.seconds(), 70, "the address");
    }

    /// A link that expired takes the whole answer with it, because the chain is
    /// only as good as its weakest step.
    #[test]
    fn an_expired_link_is_a_miss() {
        let cache = cache();
        let start = Instant::now();
        store(&cache, alias(WWW, CDN, 60), start);
        store(&cache, address(CDN, 1, 3_600), start);

        let later = start + Duration::from_secs(120);
        assert!(
            assemble(
                &cache,
                &question(WWW, RecordType::A),
                Generation::INITIAL,
                None,
                None,
                later
            )
            .is_none()
        );
    }

    /// A query for the alias itself is answered by the alias, not followed.
    #[test]
    fn an_alias_query_is_answered_without_following_it() {
        let cache = cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, address(CDN, 1, 300), now);

        let answer = assemble(
            &cache,
            &question(WWW, RecordType::CNAME),
            Generation::INITIAL,
            None,
            None,
            now,
        )
        .expect("a hit");
        let records = answer.records;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].record_type(), RecordType::CNAME);
    }

    /// A loop must end the walk rather than the hop limit ending it, and
    /// neither may answer with a chain that goes nowhere.
    #[test]
    fn a_loop_is_a_miss() {
        let cache = cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, alias(CDN, WWW, 300), now);

        assert!(
            assemble(
                &cache,
                &question(WWW, RecordType::A),
                Generation::INITIAL,
                None,
                None,
                now
            )
            .is_none()
        );
    }

    /// A name is wanted once per query, however many lookups the answer takes.
    ///
    /// The admission policy reads this number. Counting per lookup would score
    /// an uncached name twice where a cached one scores once, and a name asked
    /// for once would then beat a resident asked for once, which is a flood
    /// getting in through the door admission exists to hold.
    #[test]
    fn a_name_is_counted_once_per_query() {
        let cache = cache();
        let now = Instant::now();
        let missing = CacheKey::new(name(WWW), Class::IN, Generation::INITIAL);

        // A miss: the type is looked up, then the alias, and neither is there.
        assert!(
            assemble(
                &cache,
                &question(WWW, RecordType::A),
                Generation::INITIAL,
                None,
                None,
                now
            )
            .is_none()
        );
        assert_eq!(cache.times_asked(&missing), 1, "a miss counted twice");

        // A hit: one lookup, and still one name wanted.
        store(&cache, address(WWW, 1, 300), now);
        assert!(
            assemble(
                &cache,
                &question(WWW, RecordType::A),
                Generation::INITIAL,
                None,
                None,
                now
            )
            .is_some()
        );
        assert_eq!(cache.times_asked(&missing), 2);
    }

    /// Each name of a chain is counted once, so following an alias does not
    /// make the names along it look more popular than the one that was asked
    /// for.
    #[test]
    fn every_name_of_a_chain_is_counted_once() {
        let cache = cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, address(CDN, 1, 300), now);

        assert!(
            assemble(
                &cache,
                &question(WWW, RecordType::A),
                Generation::INITIAL,
                None,
                None,
                now
            )
            .is_some()
        );

        let asked = CacheKey::new(name(WWW), Class::IN, Generation::INITIAL);
        let target = CacheKey::new(name(CDN), Class::IN, Generation::INITIAL);
        assert_eq!(cache.times_asked(&asked), 1);
        assert_eq!(cache.times_asked(&target), 1);
    }

    /// A chain of exactly the hop limit is answered. Counting the lookup that
    /// answers as a hop would make the limit one shorter than it says, and a
    /// chain at the limit would be fetched again every time although all of it
    /// was cached.
    #[test]
    fn a_chain_of_exactly_the_hop_limit_is_answered() {
        let cache = cache();
        let now = Instant::now();
        for n in 0..MAX_HOPS {
            store(&cache, alias(&hop(n), &hop(n + 1), 300), now);
        }
        store(&cache, address(&hop(MAX_HOPS), 1, 300), now);

        let answer = assemble(
            &cache,
            &question(&hop(0), RecordType::A),
            Generation::INITIAL,
            None,
            None,
            now,
        )
        .expect("every link was cached");
        let records = answer.records;
        assert_eq!(records.len(), MAX_HOPS + 1);
    }

    /// Two aliases at one name is a reply the DNS does not allow. Following one
    /// of them would answer half a question, so the whole chain is a miss.
    #[test]
    fn a_name_with_two_aliases_is_not_followed() {
        let cache = cache();
        let now = Instant::now();
        let both = RecordSet::new(vec![alias(WWW, CDN, 300), alias(WWW, EDGE, 300)])
            .expect("a set of two aliases");
        cache.insert(Generation::INITIAL, both, Kept::UNCHECKED, now);
        store(&cache, address(CDN, 1, 300), now);

        assert!(
            assemble(
                &cache,
                &question(WWW, RecordType::A),
                Generation::INITIAL,
                None,
                None,
                now
            )
            .is_none(),
            "the walk guessed between two aliases"
        );
    }

    /// A chain longer than the hop limit is a miss rather than a long walk.
    #[test]
    fn a_chain_past_the_hop_limit_is_a_miss() {
        let cache = cache();
        let now = Instant::now();

        for n in 0..MAX_HOPS + 4 {
            store(&cache, alias(&hop(n), &hop(n + 1), 300), now);
        }
        store(&cache, address(&hop(MAX_HOPS + 4), 1, 300), now);

        let asked = question(&hop(0), RecordType::A);
        assert!(assemble(&cache, &asked, Generation::INITIAL, None, None, now).is_none());
    }

    /// A generation the cache does not hold is a miss, whatever the names say.
    #[test]
    fn another_generation_does_not_see_these_entries() {
        let cache = cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, address(CDN, 1, 300), now);

        assert!(
            assemble(
                &cache,
                &question(WWW, RecordType::A),
                Generation::new(1),
                None,
                None,
                now
            )
            .is_none()
        );
    }

    mod reach {
        use super::*;
        use crate::delegation::{Delegation, Known, Source};

        fn text(name: &str) -> Name<'static> {
            Name::from_text(name).unwrap()
        }

        fn deny_text(cache: &Cache, name: &str, now: Instant) {
            let wire = {
                let mut wire = Vec::new();
                text(name).write(&mut wire);
                wire
            };
            deny(cache, &wire, None, 300, now);
        }

        fn asking(name: &str) -> Question<'static> {
            Question {
                name: text(name),
                qtype: RecordType::A,
                qclass: Class::IN,
            }
        }

        /// A store that knows a cut at `apex`.
        pub(super) fn cut_at(apex: &str, now: Instant) -> Delegations {
            let store = Delegations::default();
            let server = format!("ns.{apex}");
            let ns = Record::new(
                text(apex),
                Class::IN,
                Ttl::new(3600).unwrap(),
                RData::Ns(text(&server)),
            );
            let glue = Record::new(
                text(&server),
                Class::IN,
                Ttl::new(3600).unwrap(),
                RData::A(Ipv4Addr::new(192, 0, 2, 53)),
            );
            let later = now + Duration::from_secs(3600);
            let delegation = Delegation::new(
                text(apex),
                Known::new(RecordSet::new(vec![ns]).unwrap(), later, Source::Parent),
                vec![Known::new(
                    RecordSet::new(vec![glue]).unwrap(),
                    later,
                    Source::Additional,
                )],
            )
            .unwrap();
            let parent = text(apex).parent().unwrap().into_owned();
            assert!(store.insert(delegation, &parent, now));
            store
        }

        /// NXDOMAIN for a name answers every name below it (RFC 8020), with the SOA that said so.
        #[test]
        fn a_denial_answers_a_longer_name() {
            let (cache, now) = (cache(), Instant::now());
            deny_text(&cache, "foo.example.com", now);

            let answer = assemble_reaching(
                &cache,
                &asking("a.b.foo.example.com"),
                Generation::INITIAL,
                &Delegations::default(),
                None,
                None,
                now,
            )
            .expect("the denial reaches below");

            assert_eq!(answer.rcode, Rcode::NXDOMAIN);
            assert_eq!(answer.authorities.len(), 1);
            assert!(answer.records.is_empty());
        }

        /// A cut the store knows below the denied name stops the reach, because a different zone
        /// answers there. A cut at the name asked stops it too.
        #[test]
        fn a_known_cut_stops_the_reach() {
            let (cache, now) = (cache(), Instant::now());
            deny_text(&cache, "foo.example.com", now);

            let below = cut_at("b.foo.example.com", now);
            let question = asking("a.b.foo.example.com");
            assert_eq!(
                assemble_reaching(
                    &cache,
                    &question,
                    Generation::INITIAL,
                    &below,
                    None,
                    None,
                    now
                ),
                None
            );

            let at = cut_at("a.b.foo.example.com", now);
            assert_eq!(
                assemble_reaching(&cache, &question, Generation::INITIAL, &at, None, None, now),
                None
            );
        }

        /// A DNAME the cache holds between the two names stops the reach, because the name below
        /// it is rewritten rather than denied.
        #[test]
        fn a_dname_stops_the_reach() {
            let (cache, now) = (cache(), Instant::now());
            deny_text(&cache, "foo.example.com", now);
            let mut wire = Vec::new();
            text("example.net").write(&mut wire);
            let dname = Record::new(
                text("b.foo.example.com"),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Dname(text("example.net")),
            );
            store(&cache, dname, now);

            let question = asking("a.b.foo.example.com");
            let store = Delegations::default();
            assert_eq!(
                assemble_reaching(
                    &cache,
                    &question,
                    Generation::INITIAL,
                    &store,
                    None,
                    None,
                    now
                ),
                None
            );
        }

        /// The climb starts at the end of the alias chain, and the alias stays in the answer.
        /// Found by review.
        #[test]
        fn the_reach_starts_at_the_end_of_the_chain() {
            let (cache, now) = (cache(), Instant::now());
            let link = Record::new(
                text("www.example.com"),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Cname(text("gone.missing.other")),
            );
            store(&cache, link.clone(), now);
            deny_text(&cache, "missing.other", now);

            let answer = assemble_reaching(
                &cache,
                &asking("www.example.com"),
                Generation::INITIAL,
                &Delegations::default(),
                None,
                None,
                now,
            )
            .expect("the denial reaches the end of the chain");

            assert_eq!(answer.rcode, Rcode::NXDOMAIN);
            assert_eq!(answer.records, vec![link]);
        }

        /// A cached failure of one type beside a denial of the name does not hide the denial.
        /// Found by review.
        #[test]
        fn a_failure_beside_a_denial_does_not_hide_it() {
            let (cache, now) = (cache(), Instant::now());
            deny_text(&cache, "foo.example.com", now);
            assert!(cache.fail(
                Generation::INITIAL,
                text("foo.example.com"),
                Class::IN,
                RecordType::A,
                Ttl::new(60).unwrap(),
                now,
            ));

            let answer = assemble_reaching(
                &cache,
                &asking("a.foo.example.com"),
                Generation::INITIAL,
                &Delegations::default(),
                None,
                None,
                now,
            );

            assert_eq!(answer.map(|answer| answer.rcode), Some(Rcode::NXDOMAIN));
        }

        /// A cut at the denied name itself stops the reach: a zone was delegated there, so the
        /// name exists whatever the denial says. Found by review.
        #[test]
        fn a_cut_at_the_denied_name_stops_the_reach() {
            let (cache, now) = (cache(), Instant::now());
            deny_text(&cache, "foo.example.com", now);
            let store = cut_at("foo.example.com", now);

            let question = asking("a.foo.example.com");
            assert_eq!(
                assemble_reaching(
                    &cache,
                    &question,
                    Generation::INITIAL,
                    &store,
                    None,
                    None,
                    now
                ),
                None
            );
        }

        /// A NODATA above the name says nothing about the names below it.
        #[test]
        fn a_nodata_reaches_nothing() {
            let (cache, now) = (cache(), Instant::now());
            let mut wire = Vec::new();
            text("foo.example.com").write(&mut wire);
            deny(&cache, &wire, Some(RecordType::A), 300, now);

            let question = asking("a.foo.example.com");
            let store = Delegations::default();
            assert_eq!(
                assemble_reaching(
                    &cache,
                    &question,
                    Generation::INITIAL,
                    &store,
                    None,
                    None,
                    now
                ),
                None
            );
        }
    }

    /// A miss answered from the spans of proven denials (RFC 8198 section 5).
    mod aggressive {
        use super::*;
        use cache::Fill;
        use dns_proto::{Algorithm, Nsec, Rrsig, Soa, TypeBitmap};
        use std::time::SystemTime;
        use tadoru_core::{NegativeAnchor, NegativeAnchors, Via};

        const DAY: u32 = 86_400;

        fn text(name: &str) -> Name<'static> {
            Name::from_text(name).unwrap()
        }

        fn ttl(seconds: u32) -> Ttl {
            Ttl::new(seconds).unwrap()
        }

        /// `record` as a set with one signature by `signer`, whose Labels field is `labels`.
        fn signed(record: Record<'static>, signer: &str, labels: usize) -> RecordSet {
            let rrsig = Rrsig::new(
                record.record_type(),
                Algorithm::ED25519,
                u8::try_from(labels).unwrap(),
                record.ttl.seconds(),
                WALL + DAY,
                WALL - DAY,
                7,
                text(signer),
                vec![1; 64],
            );
            let signature = Record::new(
                record.name.clone(),
                Class::IN,
                record.ttl,
                RData::Rrsig(rrsig),
            );
            RecordSet::new(vec![record])
                .unwrap()
                .with_signatures(vec![signature])
                .unwrap()
        }

        fn nsec(zone: &str, owner: &str, next: &str, types: &[RecordType]) -> RecordSet {
            let mut all = types.to_vec();
            all.extend([RecordType::NSEC, RecordType::RRSIG]);
            let rdata = RData::Nsec(Nsec {
                next_domain_name: text(next),
                type_bit_maps: TypeBitmap::from_types(&all),
            });
            let record = Record::new(text(owner), Class::IN, ttl(300), rdata);
            let labels = record.name.label_count();
            signed(record, zone, labels)
        }

        fn soa(zone: &str) -> RecordSet {
            let rdata = RData::Soa(Soa {
                mname: text(&format!("ns.{zone}")),
                rname: text(&format!("admin.{zone}")),
                serial: dns_proto::Serial::new(1),
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 3600,
            });
            let record = Record::new(text(zone), Class::IN, ttl(3600), rdata);
            let labels = record.name.label_count();
            signed(record, zone, labels)
        }

        /// The spans of `zone` on the ordinary route, with its SOA.
        fn fill(cache: &Cache, zone: &str, sets: &[RecordSet], now: Instant) {
            let apex = text(zone);
            let soa = soa(zone);
            let fill = Fill {
                apex: &apex,
                via: &Via::Upstream,
                sets,
                soa: Some(&soa),
                ttl: ttl(3600),
            };
            cache.fill_spans(Generation::INITIAL, &fill, now, WALL);
        }

        /// `example.com` with one gap from the apex to `z`, which covers every other name and the
        /// wildcard of the apex, and one span from `z` back to the apex.
        fn gapped(now: Instant) -> Cache {
            let cache = cache();
            let sets = [
                nsec(
                    "example.com",
                    "example.com",
                    "z.example.com",
                    &[RecordType::SOA, RecordType::NS],
                ),
                nsec(
                    "example.com",
                    "z.example.com",
                    "example.com",
                    &[RecordType::A],
                ),
            ];
            fill(&cache, "example.com", &sets, now);
            cache
        }

        fn asking(name: &str, qtype: RecordType) -> Question<'static> {
            Question {
                name: text(name),
                qtype,
                qclass: Class::IN,
            }
        }

        fn reading<'a>(negative: &'a NegativeAnchors) -> Aggressive<'a> {
            Aggressive {
                via: &Via::Upstream,
                wall: WALL,
                negative,
                system_time: SystemTime::now(),
            }
        }

        fn read(cache: &Cache, question: &Question<'_>, now: Instant) -> Option<CachedAnswer> {
            let none = NegativeAnchors::default();
            assemble(
                cache,
                question,
                Generation::INITIAL,
                None,
                Some(reading(&none)),
                now,
            )
        }

        fn types(records: &[Record<'_>]) -> Vec<RecordType> {
            records.iter().map(Record::record_type).collect()
        }

        /// A flood of names nobody holds is answered from one span, with its SOA, its NSEC and
        /// their signatures, so a client that set DO can judge the denial itself. Without the
        /// spans each one is a miss.
        #[test]
        fn a_flood_of_random_names_is_answered_from_one_span() {
            let now = Instant::now();
            let cache = gapped(now);
            for n in 0..50 {
                let question = asking(&format!("r{n}x.example.com"), RecordType::A);
                let answer = read(&cache, &question, now).expect("the span covers the name");
                assert_eq!(answer.rcode, Rcode::NXDOMAIN);
                assert_eq!(answer.validation, Validation::Secure);
                assert!(answer.records.is_empty());
                assert_eq!(
                    types(&answer.authorities),
                    [
                        RecordType::SOA,
                        RecordType::NSEC,
                        RecordType::RRSIG,
                        RecordType::RRSIG
                    ]
                );
                assert_eq!(answer.negative(), Some("nxdomain"));
                assert!(!answer.claimed, "a synthesized answer claims no prefetch");
                let plain = assemble(&cache, &question, Generation::INITIAL, None, None, now);
                assert_eq!(plain, None, "no read of the spans without `aggressive`");
            }
            // A read that can claim a prefetch claims none for a synthesized answer.
            let rule = Prefetch::new(10, ttl(10)).unwrap();
            let none = NegativeAnchors::default();
            let question = asking("nx.example.com", RecordType::A);
            let aggressive = Some(reading(&none));
            let answer = assemble(
                &cache,
                &question,
                Generation::INITIAL,
                Some(cache::ClientRead {
                    prefetch: rule,
                    dropped: None,
                }),
                aggressive,
                now,
            );
            assert!(!answer.expect("the span covers the name").claimed);
            // A name the span matches, with neither the type nor CNAME, is NODATA.
            let answer = read(&cache, &asking("z.example.com", RecordType::MX), now).unwrap();
            assert_eq!(answer.rcode, Rcode::NOERROR);
            assert_eq!(answer.negative(), Some("nodata"));
        }

        /// The spans of one route answer nothing on another, and a class other than IN reads no
        /// span.
        #[test]
        fn another_route_or_class_reads_no_span() {
            let now = Instant::now();
            let cache = gapped(now);
            let none = NegativeAnchors::default();
            let forward = Via::Forward(text("example.com"), 0);
            let elsewhere = Aggressive {
                via: &forward,
                ..reading(&none)
            };
            let question = asking("nx.example.com", RecordType::A);
            let answer = assemble(
                &cache,
                &question,
                Generation::INITIAL,
                None,
                Some(elsewhere),
                now,
            );
            assert_eq!(answer, None);
            let chaos = Question {
                qclass: Class::CH,
                ..question
            };
            assert_eq!(read(&cache, &chaos, now), None);
        }

        /// A wildcard answers each name under it from its set in the answer cache, expanded to the
        /// name asked, with the span that proves no closer name exists.
        #[test]
        fn a_wildcard_answers_a_second_name() {
            let now = Instant::now();
            let cache = cache();
            let sets = [
                nsec(
                    "example.com",
                    "example.com",
                    "*.w.example.com",
                    &[RecordType::SOA, RecordType::NS],
                ),
                nsec(
                    "example.com",
                    "*.w.example.com",
                    "z.example.com",
                    &[RecordType::A],
                ),
                nsec(
                    "example.com",
                    "z.example.com",
                    "example.com",
                    &[RecordType::A],
                ),
            ];
            fill(&cache, "example.com", &sets, now);
            let source = Record::new(
                text("*.w.example.com"),
                Class::IN,
                ttl(600),
                RData::A(Ipv4Addr::new(192, 0, 2, 9)),
            );
            let kept = Validation::Secure.kept().unwrap();
            let set = signed(source, "example.com", 3);
            assert!(cache.insert(Generation::INITIAL, set, kept, now));

            for asked in ["q.w.example.com", "r.w.example.com"] {
                let answer = read(&cache, &asking(asked, RecordType::A), now).expect("a wildcard");
                assert_eq!(answer.rcode, Rcode::NOERROR);
                assert_eq!(answer.validation, Validation::Secure);
                assert_eq!(answer.negative(), None);
                assert!(answer.synthesized);
                assert_eq!(types(&answer.records), [RecordType::A, RecordType::RRSIG]);
                assert!(
                    answer
                        .records
                        .iter()
                        .all(|record| record.name == text(asked))
                );
                assert!(answer.records.iter().all(|record| record.ttl == ttl(300)));
                let owners: Vec<_> = answer.authorities.iter().map(|r| r.name.clone()).collect();
                assert_eq!(owners, [text("*.w.example.com"), text("*.w.example.com")]);
            }
            // The type the wildcard lacks is a wildcard NODATA, and the literal source is its own
            // set from the answer cache.
            let nodata = read(&cache, &asking("q.w.example.com", RecordType::TXT), now).unwrap();
            assert_eq!(nodata.negative(), Some("nodata"));
            assert!(nodata.synthesized);
            let literal = read(&cache, &asking("*.w.example.com", RecordType::A), now).unwrap();
            assert_eq!(literal.records[0].name, text("*.w.example.com"));
            assert!(!literal.synthesized, "the source is a stored set");
        }

        /// A wildcard whose set the answer cache does not hold, or holds as Unchecked, answers
        /// nothing, and the query resolves.
        #[test]
        fn a_wildcard_without_a_secure_set_is_a_miss() {
            let now = Instant::now();
            let cache = cache();
            let sets = [
                nsec(
                    "example.com",
                    "example.com",
                    "*.w.example.com",
                    &[RecordType::SOA, RecordType::NS],
                ),
                nsec(
                    "example.com",
                    "*.w.example.com",
                    "z.example.com",
                    &[RecordType::A],
                ),
            ];
            fill(&cache, "example.com", &sets, now);
            let question = asking("q.w.example.com", RecordType::A);
            assert_eq!(read(&cache, &question, now), None);
            let source = Record::new(
                text("*.w.example.com"),
                Class::IN,
                ttl(600),
                RData::A(Ipv4Addr::new(192, 0, 2, 9)),
            );
            let set = signed(source, "example.com", 3);
            assert!(cache.insert(Generation::INITIAL, set, Kept::UNCHECKED, now));
            assert_eq!(read(&cache, &question, now), None);
        }

        /// The chain that led to the name goes with the denial, and the state is the weakest of
        /// its links.
        #[test]
        fn a_chain_ends_in_a_synthesized_denial() {
            let now = Instant::now();
            let cache = gapped(now);
            let link = Record::new(
                text("www.other.net"),
                Class::IN,
                ttl(300),
                RData::Cname(text("nx.example.com")),
            );
            store(&cache, link, now);
            let answer = read(&cache, &asking("www.other.net", RecordType::A), now).unwrap();
            assert_eq!(answer.rcode, Rcode::NXDOMAIN);
            assert_eq!(types(&answer.records), [RecordType::CNAME]);
            assert_eq!(answer.validation, Validation::Unchecked);
        }

        /// A DS set lives in the parent, so the parent's spans answer a DS question at a cut, and
        /// the child's spans are not read for it.
        #[test]
        fn a_ds_question_reads_the_parent() {
            let now = Instant::now();
            let cache = cache();
            let parent = [
                nsec(
                    "example.com",
                    "example.com",
                    "sub.example.com",
                    &[RecordType::SOA, RecordType::NS],
                ),
                nsec(
                    "example.com",
                    "sub.example.com",
                    "example.com",
                    &[RecordType::NS],
                ),
            ];
            fill(&cache, "example.com", &parent, now);
            let child = [nsec(
                "sub.example.com",
                "sub.example.com",
                "sub.example.com",
                &[RecordType::SOA, RecordType::NS],
            )];
            fill(&cache, "sub.example.com", &child, now);

            let answer = read(&cache, &asking("sub.example.com", RecordType::DS), now).unwrap();
            assert_eq!(answer.rcode, Rcode::NOERROR);
            assert_eq!(
                answer.authorities[0].name,
                text("example.com"),
                "the parent's SOA"
            );
            // Any other type at the cut is the child's.
            let answer = read(&cache, &asking("sub.example.com", RecordType::MX), now).unwrap();
            assert_eq!(answer.authorities[0].name, text("sub.example.com"));
        }

        /// A cut the delegation store knows stops the search where the store does not hold the
        /// zone below it, because the parent does not speak for its child. A DNAME above the name
        /// stops it too, because the name is rewritten there.
        #[test]
        fn a_known_cut_or_a_dname_stops_the_search() {
            let now = Instant::now();
            let cache = gapped(now);
            let none = NegativeAnchors::default();
            let below = asking("a.sub.example.com", RecordType::A);
            let reached = |delegations: &Delegations| {
                assemble_reaching(
                    &cache,
                    &below,
                    Generation::INITIAL,
                    delegations,
                    None,
                    Some(reading(&none)),
                    now,
                )
            };
            assert!(reached(&Delegations::default()).is_some(), "no cut known");
            assert_eq!(reached(&super::reach::cut_at("sub.example.com", now)), None);
            let at_cut = asking("sub.example.com", RecordType::A);
            let cut = super::reach::cut_at("sub.example.com", now);
            let answer = assemble_reaching(
                &cache,
                &at_cut,
                Generation::INITIAL,
                &cut,
                None,
                Some(reading(&none)),
                now,
            );
            assert_eq!(answer, None, "a cut at the name");

            let dname = Record::new(
                text("d.example.com"),
                Class::IN,
                ttl(300),
                RData::Dname(text("elsewhere.net")),
            );
            let rewritten = asking("x.d.example.com", RecordType::A);
            assert!(read(&cache, &rewritten, now).is_some());
            store(&cache, dname, now);
            assert_eq!(read(&cache, &rewritten, now), None);
        }

        /// A cut the delegation store knows does not stop the search where the store holds the
        /// zone below it, because the child speaks for its own names and its own apex.
        #[test]
        fn a_cut_whose_zone_is_held_answers_from_the_child() {
            let now = Instant::now();
            let cache = gapped(now);
            let child = [nsec(
                "sub.example.com",
                "sub.example.com",
                "sub.example.com",
                &[RecordType::SOA, RecordType::NS],
            )];
            fill(&cache, "sub.example.com", &child, now);
            let none = NegativeAnchors::default();
            let cut = super::reach::cut_at("sub.example.com", now);
            for asked in ["a.sub.example.com", "sub.example.com"] {
                let answer = assemble_reaching(
                    &cache,
                    &asking(asked, RecordType::A),
                    Generation::INITIAL,
                    &cut,
                    None,
                    Some(reading(&none)),
                    now,
                )
                .expect("the child's span");
                assert_eq!(answer.validation, Validation::Secure);
                assert_eq!(answer.authorities[0].name, text("sub.example.com"));
            }
        }

        /// In the recursive mode, the spans answer before the denial above the name, because they
        /// answer with a proof. Without them, the denial above answers with its SOA alone.
        #[test]
        fn the_spans_answer_before_the_denial_above() {
            let now = Instant::now();
            let cache = gapped(now);
            let mut wire = Vec::new();
            text("foo.example.com").write(&mut wire);
            deny(&cache, &wire, None, 300, now);
            let none = NegativeAnchors::default();
            let below = asking("a.b.foo.example.com", RecordType::A);
            let delegations = Delegations::default();
            let reached = |aggressive| {
                assemble_reaching(
                    &cache,
                    &below,
                    Generation::INITIAL,
                    &delegations,
                    None,
                    aggressive,
                    now,
                )
                .expect("a denial")
            };
            let spans = reached(Some(reading(&none)));
            assert_eq!(spans.rcode, Rcode::NXDOMAIN);
            assert_eq!(spans.validation, Validation::Secure);
            assert!(types(&spans.authorities).contains(&RecordType::NSEC));
            assert!(spans.synthesized);
            let above = reached(None);
            assert_eq!(above.rcode, Rcode::NXDOMAIN);
            assert!(!above.synthesized, "the denial above is a stored entry");
            assert_eq!(above.validation, Validation::Unchecked);
            assert_eq!(types(&above.authorities), [RecordType::SOA]);
        }

        /// Spans that prove no closer name exists but lack the wildcard's span give a wildcard to
        /// complete. Where the answer cache holds no set there, the denial above still answers.
        #[test]
        fn a_wildcard_the_cache_cannot_complete_leaves_the_denial_above() {
            let now = Instant::now();
            let cache = cache();
            let sets = [nsec(
                "example.com",
                "z.example.com",
                "example.com",
                &[RecordType::A],
            )];
            fill(&cache, "example.com", &sets, now);
            let mut wire = Vec::new();
            text("zf.example.com").write(&mut wire);
            deny(&cache, &wire, None, 300, now);
            let none = NegativeAnchors::default();
            let answer = assemble_reaching(
                &cache,
                &asking("a.zf.example.com", RecordType::A),
                Generation::INITIAL,
                &Delegations::default(),
                None,
                Some(reading(&none)),
                now,
            )
            .expect("the denial above");
            assert_eq!(answer.rcode, Rcode::NXDOMAIN);
            assert_eq!(answer.validation, Validation::Unchecked);
            assert_eq!(types(&answer.authorities), [RecordType::SOA]);
        }

        /// The authority section of a cached denial: the SOA where it has one, then the proof
        /// with the signatures of its sets and of the SOA, each with the time left. A bare denial
        /// gives its proof alone, and a bare denial with no proof gives nothing.
        #[test]
        fn proof_of_writes_an_soa_only_where_a_denial_has_one() {
            let zone = soa("example.com");
            let gap = nsec(
                "example.com",
                "example.com",
                "z.example.com",
                &[RecordType::SOA, RecordType::NS],
            );
            let covered = |records: &[Record<'static>]| -> Vec<RecordType> {
                records
                    .iter()
                    .map(|record| match &record.rdata {
                        RData::Rrsig(rrsig) => rrsig.type_covered(),
                        _ => record.record_type(),
                    })
                    .collect()
            };
            let left = ttl(42);
            let evidence =
                tadoru_core::Evidence::new(vec![gap.clone()], zone.signature_records(ttl(3600)))
                    .unwrap();
            let with_soa = tadoru_core::Denial::new(zone.to_records(ttl(3600)).remove(0))
                .with_evidence(evidence)
                .unwrap();
            let written = proof_of(&with_soa, left);
            assert_eq!(
                types(&written),
                [
                    RecordType::SOA,
                    RecordType::NSEC,
                    RecordType::RRSIG,
                    RecordType::RRSIG
                ]
            );
            assert_eq!(
                covered(&written),
                [
                    RecordType::SOA,
                    RecordType::NSEC,
                    RecordType::NSEC,
                    RecordType::SOA
                ]
            );
            assert_eq!(
                written[0],
                zone.to_records(left).remove(0),
                "the SOA itself"
            );
            assert!(written.iter().all(|record| record.ttl == left));

            let sets = tadoru_core::Evidence::new(vec![gap], Vec::new()).unwrap();
            let bare = tadoru_core::Denial::bare().with_evidence(sets).unwrap();
            let written = proof_of(&bare, left);
            assert_eq!(types(&written), [RecordType::NSEC, RecordType::RRSIG]);
            assert_eq!(covered(&written), [RecordType::NSEC, RecordType::NSEC]);
            assert!(written.iter().all(|record| record.ttl == left));

            assert!(proof_of(&tadoru_core::Denial::bare(), left).is_empty());
        }

        /// A proven denial of an ancestor answers a longer name with the ancestor's proof and its
        /// state, so a client that set DO can check the denial itself (RFC 8020 with RFC 4035).
        /// It reads no span, as with `aggressive_nsec` off, because the reach is not RFC 8198.
        #[test]
        fn a_proven_denial_above_answers_with_its_proof() {
            let now = Instant::now();
            let cache = cache();
            let zone = soa("example.com");
            let signatures = zone.signature_records(ttl(3600));
            let record = zone.to_records(ttl(3600)).remove(0);
            let gap = nsec(
                "example.com",
                "example.com",
                "z.example.com",
                &[RecordType::SOA, RecordType::NS],
            );
            let evidence = tadoru_core::Evidence::new(vec![gap], signatures).unwrap();
            let denial = tadoru_core::Denial::new(record)
                .with_evidence(evidence)
                .unwrap();
            let kept = Validation::Secure.kept().unwrap();
            assert!(cache.deny(
                Generation::INITIAL,
                &tadoru_core::NegativeAnswer {
                    name: text("foo.example.com"),
                    class: Class::IN,
                    rtype: None,
                    denial,
                    ttl: ttl(300),
                },
                kept,
                now,
            ));
            let answer = assemble_reaching(
                &cache,
                &asking("a.b.foo.example.com", RecordType::A),
                Generation::INITIAL,
                &Delegations::default(),
                None,
                None,
                now,
            )
            .expect("the denial above");
            assert_eq!(answer.rcode, Rcode::NXDOMAIN);
            assert_eq!(answer.validation, Validation::Secure);
            assert_eq!(
                types(&answer.authorities),
                [
                    RecordType::SOA,
                    RecordType::NSEC,
                    RecordType::RRSIG,
                    RecordType::RRSIG
                ]
            );
            assert!(
                answer
                    .authorities
                    .iter()
                    .all(|record| record.ttl == ttl(300))
            );
            // The records the client gets prove the longer name, not only the ancestor.
            let covers = |record: &Record<'static>| matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::NSEC);
            let span = RecordSet::new(
                answer
                    .authorities
                    .iter()
                    .filter(|record| record.record_type() == RecordType::NSEC)
                    .cloned()
                    .collect(),
            )
            .unwrap()
            .with_signatures(
                answer
                    .authorities
                    .iter()
                    .filter(|r| covers(r))
                    .cloned()
                    .collect(),
            )
            .unwrap();
            let sent = tadoru_core::Evidence::new(vec![span], vec![]).unwrap();
            let longer = text("a.b.foo.example.com");
            assert!(
                crate::denial::plan(
                    crate::denial::Claim::NoName { name: &longer },
                    &sent,
                    &mut crate::signature::CryptoBudget::default(),
                )
                .is_ok()
            );
        }

        /// No name at or below a negative trust anchor that stands synthesizes. An anchor that
        /// ended, or one below the name, stops nothing.
        #[test]
        fn a_negative_anchor_stops_the_synthesis() {
            let now = Instant::now();
            let cache = gapped(now);
            let question = asking("nx.example.com", RecordType::A);
            let later = SystemTime::now() + Duration::from_secs(3600);
            let earlier = SystemTime::now() - Duration::from_secs(3600);
            let with = |suffix: &str, until: SystemTime| {
                let anchors = NegativeAnchors::new(vec![NegativeAnchor::new(
                    text(suffix),
                    until,
                    None,
                    false,
                )]);
                assemble(
                    &cache,
                    &question,
                    Generation::INITIAL,
                    None,
                    Some(reading(&anchors)),
                    now,
                )
            };
            assert_eq!(with("example.com", later), None);
            assert_eq!(with("nx.example.com", later), None, "at the name");
            assert!(
                with("example.com", earlier).is_some(),
                "an anchor that ended"
            );
            assert!(with("a.nx.example.com", later).is_some(), "an anchor below");
        }
    }
}
