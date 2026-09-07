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

use ariadne_core::{CacheKey, Generation, Value};
use cache::Cache;
use dns_proto::{Question, RData, Rcode, Record, RecordType, Ttl};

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
}

impl CachedAnswer {
    /// Which kind of negative answer this is, for the metric that counts them
    /// apart. `None` when the cache answered with records.
    pub fn negative(&self) -> Option<&'static str> {
        match (
            self.rcode,
            self.records.is_empty(),
            self.authorities.is_empty(),
        ) {
            (Rcode::NXDOMAIN, _, _) => Some("nxdomain"),
            (Rcode::SERVFAIL, _, _) => Some("failed"),
            // NOERROR with an SOA and nothing of the type asked for. The SOA is
            // what makes it a denial rather than an answer.
            (Rcode::NOERROR, _, false) => Some("nodata"),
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
pub fn assemble(
    cache: &Cache,
    question: &Question<'_>,
    generation: Generation,
    now: Instant,
) -> Option<CachedAnswer> {
    let mut records: Vec<Record<'static>> = Vec::new();
    let mut wanted = question.name.clone().into_owned();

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
        cache.record(&key);

        // What the cache says about the type that was asked for, at the name
        // the chain has reached. A denial answers here as well as records do:
        // the entry for a name that does not exist stands in for every type.
        if let Some(hit) = cache.get(&key, question.qtype, now) {
            return Some(match hit.value {
                Value::Positive(set) => {
                    records.extend(set.to_records(hit.ttl));
                    CachedAnswer {
                        rcode: Rcode::NOERROR,
                        records,
                        authorities: Vec::new(),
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
                    authorities: vec![with_ttl(denial.soa, hit.ttl)],
                },
                Value::NoRecordsOfThisType(denial) => CachedAnswer {
                    rcode: Rcode::NOERROR,
                    records,
                    authorities: vec![with_ttl(denial.soa, hit.ttl)],
                },
                // Nobody answered last time, and RFC 9520 section 3.2 says to
                // suppress the query that would ask again. The chain that
                // reached here is dropped: a failure is not an answer, and
                // records beside a SERVFAIL would claim more than is known.
                Value::Failed => CachedAnswer {
                    rcode: Rcode::SERVFAIL,
                    records: Vec::new(),
                    authorities: Vec::new(),
                },
            });
        }

        // Otherwise an alias may carry the question onward. A query **for** an
        // alias was answered above, so anything found here is a link rather
        // than the answer.
        let alias = cache.get(&key, RecordType::CNAME, now)?;
        // One alias or none. A name with two of them is a reply the DNS does
        // not allow, and following one of two would answer half a question.
        let links = alias
            .set()
            .filter(|set| set.count() == 1)?
            .to_records(alias.ttl);
        let Some(RData::Cname(target)) = links.first().map(|link| &link.rdata) else {
            return None;
        };
        let target = target.clone().into_owned();

        // An early exit and not the guarantee. The hop limit above is what
        // bounds the walk; this ends it at the moment it is provably a loop,
        // which costs a walk of a list at most sixteen names long.
        if target == wanted || records.iter().any(|record| record.name == target) {
            return None;
        }

        records.extend(links);
        wanted = target;
    }

    None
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
    use ariadne_core::RecordSet;
    use cache::TtlLimits;
    use dns_proto::{Class, Name, Ttl};
    use std::net::Ipv4Addr;
    use std::time::Duration;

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
        Cache::new(TtlLimits::default(), Cache::DEFAULT_BYTES)
    }

    fn store(cache: &Cache, record: Record<'static>, now: Instant) {
        let set = RecordSet::new(vec![record]).expect("a set");
        cache.insert(Generation::INITIAL, set, now);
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
            now,
        ));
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
        cache.insert(Generation::INITIAL, both, now);
        store(&cache, address(CDN, 1, 300), now);

        assert!(
            assemble(
                &cache,
                &question(WWW, RecordType::A),
                Generation::INITIAL,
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
        assert!(assemble(&cache, &asked, Generation::INITIAL, now).is_none());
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
                now
            )
            .is_none()
        );
    }
}
