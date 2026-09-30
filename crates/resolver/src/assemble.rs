//! Building an answer out of what the cache already holds.
//!
//! A lookup is not one map lookup. An answer behind an alias is a chain: the
//! name has a CNAME, the target has the records, and both are cached under
//! their own names because that is where their records live. Asking only for
//! the type at the name that was queried misses every aliased name, which is
//! most of the popular internet.
//!
//! See `docs/02-forwarder-and-cache/02-l1-cache.md`.

use std::time::Instant;

use ariadne_core::{CacheKey, Generation, Prefetch, Validation, Value};
use cache::{Cache, Freshness};
use dns_proto::{Name, Question, RData, Rcode, Record, RecordType, Ttl};

use crate::delegations::Delegations;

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
    /// [`assemble_stale`] builds (`06-advanced-cache/01-serve-stale.md`).
    pub freshness: Freshness,
    /// The answer that failed validation, where the entry read is the failure entry of one. Every
    /// reader takes this answer as a failure, and a client with CD set reads what it holds
    /// (RFC 4035 section 3.2.2, `07-dnssec-validation/01-chain-of-trust.md`).
    pub held: Option<Box<ariadne_core::BadAnswer>>,
    /// Whether this read claimed the one prefetch of a link's life, so the caller refreshes the
    /// question (`06-advanced-cache/02-prefetch.md`). Only a read given a rule claims.
    pub claimed: bool,
    /// The weakest DNSSEC state of the links the answer is read from, folded the way `freshness`
    /// is (`07-dnssec-validation/01-chain-of-trust.md`). A denial above the chain counts as
    /// `Unchecked` until it carries its own state.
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
/// Where `prefetch` is given, the walk remembers the first link that is due and claims it where the
/// whole answer turns out positive (`06-advanced-cache/02-prefetch.md`). A read on behalf of no
/// client's question passes `None`.
pub fn assemble(
    cache: &Cache,
    question: &Question<'_>,
    generation: Generation,
    prefetch: Option<Prefetch>,
    now: Instant,
) -> Option<CachedAnswer> {
    lookup(
        cache,
        question,
        generation,
        Read::Fresh {
            reach: None,
            prefetch,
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
pub fn assemble_reaching(
    cache: &Cache,
    question: &Question<'_>,
    generation: Generation,
    delegations: &Delegations,
    prefetch: Option<Prefetch>,
    now: Instant,
) -> Option<CachedAnswer> {
    lookup(
        cache,
        question,
        generation,
        Read::Fresh {
            reach: Some(delegations),
            prefetch,
        },
        now,
    )
}

/// The same, where a link of the chain can be stale: past its time to live and inside the stale
/// window (`06-advanced-cache/01-serve-stale.md`).
///
/// It differs from [`assemble`] in three ways. It does not call `Cache::record`, because the fresh
/// lookup of the same query already counted each name once, and a second count is the admission
/// error `02-l1-cache.md` describes. It does not climb to a denial above the name: the reach of
/// RFC 8020 reads a denial the walk proved while it lives, and a stale one covers a subtree nobody
/// asked about. And it reads past a failure, because `Cache::get_or_stale` never answers one. Each
/// link keeps its own time to live: a fresh alias what is left of it, a stale link the stale answer
/// time to live.
pub fn assemble_stale(
    cache: &Cache,
    question: &Question<'_>,
    generation: Generation,
    wall: u32,
    now: Instant,
) -> Option<CachedAnswer> {
    lookup(cache, question, generation, Read::Stale { wall }, now)
}

/// What the prefetch rule sees in the chain a question reaches (`06-advanced-cache/02-prefetch.md`).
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
pub fn due_at(
    cache: &Cache,
    question: &Question<'_>,
    generation: Generation,
    rule: Prefetch,
    now: Instant,
) -> Option<Due> {
    let mut wanted = question.name.clone().into_owned();
    let mut due = Due {
        at: None,
        asked: false,
        expired: false,
    };
    let mut first = true;
    let mut seen: Vec<Name<'static>> = Vec::new();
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
        let key = CacheKey::new(wanted.clone(), question.qclass, generation);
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
    /// above answers a name the chain ends at, which is the recursive mode. Where `prefetch` is
    /// set, the first due link is claimed for a positive answer.
    Fresh {
        reach: Option<&'a Delegations>,
        prefetch: Option<Prefetch>,
    },
    /// Live or stale data, counting nothing. `wall` is the time a signature is judged against, so
    /// the window of a Secure set ends at its earliest Signature Expiration
    /// (`07-dnssec-validation/01-chain-of-trust.md`).
    Stale { wall: u32 },
}

fn lookup(
    cache: &Cache,
    question: &Question<'_>,
    generation: Generation,
    read: Read<'_>,
    now: Instant,
) -> Option<CachedAnswer> {
    let mut records: Vec<Record<'static>> = Vec::new();
    // The proof of each link that a wildcard made, for the authority section. A validator behind
    // this server cannot judge such a link without it (`07-dnssec-validation/01-chain-of-trust.md`).
    let mut proofs: Vec<Record<'static>> = Vec::new();
    let mut wanted = question.name.clone().into_owned();
    let mut freshness = Freshness::Fresh;
    // The weakest state of the links read so far, or `None` before the first.
    let mut validation: Option<Validation> = None;
    // The first link found due, as the key and the type and the expiry that name its entry. Copied
    // for a due link alone, which is rare, so an ordinary hit allocates nothing new.
    let rule = match read {
        Read::Fresh { prefetch, .. } => prefetch,
        Read::Stale { .. } => None,
    };
    let mut due: Option<(CacheKey, RecordType, Instant)> = None;
    let mut note_due = |key: &CacheKey, rtype: RecordType, hit: &cache::Hit| {
        if let Some(rule) = rule
            && due.is_none()
            && hit.set().is_some()
            && rule.due(hit.stored, hit.expires_at.saturating_duration_since(now))
        {
            due = Some((key.clone(), rtype, hit.expires_at));
        }
    };
    let get = |key: &CacheKey, rtype: RecordType| match read {
        Read::Fresh { .. } => cache.get(key, rtype, now),
        Read::Stale { wall } => cache.get_or_stale(key, rtype, now, wall),
    };

    // One more turn than there are hops, so a chain of the full length still
    // gets the lookup that answers it. Counting the terminal lookup as a hop
    // would make the limit one shorter than it says.
    for _ in 0..=MAX_HOPS {
        let key = CacheKey::new(wanted.clone(), question.qclass, generation);

        // Once per name, before either lookup. The admission policy is asking
        // "was this name wanted", and a name is wanted once per query however
        // many types are looked up at it. Counting per lookup would make an
        // uncached name score twice where a cached one scores once, and a
        // newcomer would then beat a resident it should have lost to.
        if let Read::Fresh { .. } = read {
            cache.record(&key);
        }

        // What the cache says about the type that was asked for, at the name
        // the chain has reached. A denial answers here as well as records do:
        // the entry for a name that does not exist stands in for every type.
        if let Some(hit) = get(&key, question.qtype) {
            if hit.freshness == Freshness::Stale {
                freshness = Freshness::Stale;
            }
            let validation = folded(validation, hit.validation);
            note_due(&key, question.qtype, &hit);
            return Some(match hit.value {
                // Claimed only here, where the whole answer is positive. A due alias whose target
                // is a denial keeps its claim for a later answer that is positive.
                Value::Positive(set) => {
                    records.extend(set.to_records(hit.ttl));
                    // The signatures over the set, which travel inside it. The writer takes them
                    // out for a client with DO clear
                    // (`07-dnssec-validation/01-chain-of-trust.md`).
                    records.extend(set.signature_records(hit.ttl));
                    proofs.extend(set.proof_records(hit.ttl));
                    let claimed = due.is_some_and(|(key, rtype, expires_at)| {
                        cache.claim(&key, rtype, expires_at, now)
                    });
                    CachedAnswer {
                        rcode: Rcode::NOERROR,
                        records,
                        authorities: proofs,
                        freshness,
                        held: None,
                        claimed,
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
                    validation,
                },
                Value::NoRecordsOfThisType(denial) => CachedAnswer {
                    rcode: Rcode::NOERROR,
                    records,
                    authorities: [proof_of(&denial, hit.ttl), proofs].concat(),
                    freshness,
                    held: None,
                    claimed: false,
                    validation,
                },
                // Nobody answered last time, and RFC 9520 section 3.2 says to
                // suppress the query that would ask again. The chain that
                // reached here is dropped: a failure is not an answer, and
                // records beside a SERVFAIL would claim more than is known.
                // An answer that failed validation is a failure the same way to
                // every client this reader serves. The one reader of the answer
                // it holds is a query with CD set
                // (`07-dnssec-validation/01-chain-of-trust.md`).
                Value::Failed => CachedAnswer {
                    rcode: Rcode::SERVFAIL,
                    records: Vec::new(),
                    authorities: Vec::new(),
                    freshness,
                    held: None,
                    claimed: false,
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
                    held: Some(Box::new(ariadne_core::BadAnswer {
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
                    validation,
                },
            });
        }

        // Otherwise an alias may carry the question onward. A query **for** an
        // alias was answered above, so anything found here is a link rather
        // than the answer.
        let Some(alias) = get(&key, RecordType::CNAME) else {
            // Nothing at the end of the chain. In the recursive mode, a denial above it can still
            // answer, and the chain that led here goes with it. Found by review: the first version
            // climbed from the name asked rather than from the end of the chain. A stale read does
            // not climb.
            let Read::Fresh {
                reach: Some(delegations),
                ..
            } = read
            else {
                return None;
            };
            let soa = denial_above(cache, &wanted, question, generation, delegations, now)?;
            return Some(CachedAnswer {
                rcode: Rcode::NXDOMAIN,
                records,
                authorities: [vec![soa], proofs].concat(),
                freshness,
                held: None,
                claimed: false,
                validation: folded(validation, Validation::Unchecked),
            });
        };
        if alias.freshness == Freshness::Stale {
            freshness = Freshness::Stale;
        }
        validation = Some(folded(validation, alias.validation));
        note_due(&key, RecordType::CNAME, &alias);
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

/// The SOA of a denial of a name above `name`, where the denial reaches that far.
///
/// RFC 8020 says an NXDOMAIN for a name means no name below it exists either. So a walk that was
/// told `foo.example` does not exist can answer `a.b.foo.example` from that denial rather than
/// asking.
///
/// Two limits come with it, from `05-recursive-resolver/01-iterative-resolution.md`. The denial has
/// to come from the zone that holds the name, with AA set, which is every NXDOMAIN the walk stores:
/// the reader takes none without AA. A forwarded one carries no such proof, so only the recursive
/// mode reads this. And the reach stops at the next cut the store knows, and at a DNAME the cache
/// holds. Below a cut a different zone answers, and the parent never spoke for it. Below a DNAME
/// the name is rewritten rather than denied.
///
/// The cut is tested at each name before anything the cache says there, the name itself included,
/// because a zone's apex exists whatever its parent says. Found by review. The denial is read on
/// its own through [`Cache::denial`], because a cached failure of one type can stand beside it and
/// [`Cache::get`] answers with the failure. Found by review as well.
///
/// A cut the store evicted no longer stops the reach. That matters only below a parent that denied
/// a name it delegated, and keeping every cut the store ever saw is a second table with no bound.
/// A query with the DO bit never reads the cache, so no answer from here lacks a proof a validating
/// client asked for.
fn denial_above(
    cache: &Cache,
    name: &Name<'_>,
    question: &Question<'_>,
    generation: Generation,
    delegations: &Delegations,
    now: Instant,
) -> Option<Record<'static>> {
    if delegations.is_cut(name) {
        return None;
    }
    let mut at: Name<'static> = name.parent()?.into_owned();
    loop {
        if delegations.is_cut(&at) {
            return None;
        }
        let key = CacheKey::new(at.clone(), question.qclass, generation);
        if cache
            .get(&key, RecordType::DNAME, now)
            .is_some_and(|hit| hit.set().is_some())
        {
            return None;
        }
        if let Some(hit) = cache.denial(&key, now)
            && let Value::NameDoesNotExist(denial) = hit.value
        {
            return Some(with_ttl(denial.soa, hit.ttl));
        }
        let up = at.parent()?.into_owned();
        at = up;
    }
}

/// The authority section of a cached denial: its SOA, and the proof it arrived with. Every record
/// carries the lifetime left of the entry, so a downstream cache keeps none of it longer than this
/// one (`07-dnssec-validation/01-chain-of-trust.md`).
fn proof_of(denial: &ariadne_core::Denial, ttl: Ttl) -> Vec<Record<'static>> {
    let mut records = vec![with_ttl(denial.soa.clone(), ttl)];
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
    use ariadne_core::{Kept, RecordSet};
    use cache::TtlLimits;
    use dns_proto::{Class, Name, Ttl};
    use std::net::Ipv4Addr;
    use std::time::Duration;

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
                serial: 1,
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
            &ariadne_core::NegativeAnswer {
                name: name(wire),
                class: Class::IN,
                rtype,
                denial: ariadne_core::Denial::new(soa_record(3_600)),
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
        let insecure = ariadne_core::Validation::Insecure(ariadne_core::Unsigned::Proved);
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
        let secure = ariadne_core::Validation::Secure.kept().unwrap();
        assert!(cache.insert(Generation::INITIAL, signed, secure, now));

        let through = assemble(
            &cache,
            &question(WWW, RecordType::A),
            Generation::INITIAL,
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
            now,
        )
        .expect("the address");
        assert_eq!(direct.validation, ariadne_core::Validation::Secure);
    }

    /// The late counter's walk: a positive, eligible link past its time to live, asked for in its
    /// life, is a miss auto prefetch would have prevented. A live alias whose target expired counts,
    /// and a name nobody asked for does not (`06-advanced-cache/02-prefetch.md`).
    #[test]
    fn due_at_finds_an_expired_link_a_client_asked_for() {
        let rule = Prefetch::new(10, Ttl::new(10).unwrap()).unwrap();
        let cache = stale_cache();
        let now = Instant::now();
        store(&cache, alias(WWW, CDN, 300), now);
        store(&cache, address(CDN, 7, 20), now);
        let asked = question(WWW, RecordType::A);
        assert!(assemble(&cache, &asked, Generation::INITIAL, None, now).is_some());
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

        assert!(assemble(&cache, &asked, Generation::INITIAL, None, later).is_none());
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
        let fresh = assemble(&cache, &asked, Generation::INITIAL, None, now).expect("an answer");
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
            assemble(&cache, &asked, Generation::INITIAL, None, later).expect("the failure");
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
        assert!(assemble(&cache, &asked, Generation::INITIAL, None, now).is_none());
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
        fn cut_at(apex: &str, now: Instant) -> Delegations {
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
                assemble_reaching(&cache, &question, Generation::INITIAL, &below, None, now),
                None
            );

            let at = cut_at("a.b.foo.example.com", now);
            assert_eq!(
                assemble_reaching(&cache, &question, Generation::INITIAL, &at, None, now),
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
                RData::Unknown(
                    dns_proto::UnknownRdata::new(RecordType::DNAME, &wire)
                        .unwrap()
                        .into_owned(),
                ),
            );
            store(&cache, dname, now);

            let question = asking("a.b.foo.example.com");
            let store = Delegations::default();
            assert_eq!(
                assemble_reaching(&cache, &question, Generation::INITIAL, &store, None, now),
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
                assemble_reaching(&cache, &question, Generation::INITIAL, &store, None, now),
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
                assemble_reaching(&cache, &question, Generation::INITIAL, &store, None, now),
                None
            );
        }
    }
}
