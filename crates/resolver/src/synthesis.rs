//! Denials made from the spans of proofs that held, with no query (RFC 8198 section 5).
//!
//! `cache::Spans` keeps the NSEC and NSEC3 records of each proven denial, by zone. A later name
//! that one of those records denies can be answered from them. This module reads the spans of one
//! zone and runs the rules of [`crate::denial`] on them, the same rules a reply meets. See
//! `docs/07-dnssec-validation/03-denial-of-existence.md`.

use std::time::Instant;

use ariadne_core::{Denial, Evidence, Generation, RecordSet, Via};
use cache::{Cache, Fill, Span, ZoneSpans};
use dns_proto::{Name, RData, Rcode, RecordType, Ttl};

use crate::chase::Verdict;
use crate::denial::{self, Claim, Proof, Unproven};
use crate::nsec3::{self, Link};
use crate::signature::{CryptoBudget, CryptoLimits};

/// The SHA-1 calls one lookup of the NSEC3 spans can charge, apart from the budget of any
/// resolution. A zone of zero iterations hashes 64 names in it, which is more than a real name
/// needs. A zone of 64 iterations or more cannot hash one name.
const LOOKUP_HASHES: u32 = 64;

/// Keep the spans of each denial of `verdict` that a proof checked, for names that go by `via`.
/// `arrived` is when the reply came, so each span counts down from there. A denial with no sets,
/// or with no lifetime, keeps nothing. A Bogus verdict keeps nothing, as `Cache::deny` keeps
/// nothing of it. Its failure entry holds the answer whole, and a proof that held inside it still
/// came in a reply this server refused.
pub fn learn(
    cache: &Cache,
    generation: Generation,
    verdict: &Verdict,
    via: &Via,
    arrived: Instant,
) {
    if verdict.validation.kept().is_none() {
        return;
    }
    for judged in &verdict.sets {
        let (Some(spans), Some(ttl)) = (&judged.spans, judged.ttl) else {
            continue;
        };
        let fill = Fill {
            apex: &spans.apex,
            via,
            sets: &spans.sets,
            soa: spans.soa.as_ref(),
            ttl,
        };
        cache.fill_spans(generation, &fill, arrived, spans.wall);
    }
}

/// A denial made from spans. Its validation is Secure, because each span passed a signature check
/// under a chain of trust before the store took it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Synthesized {
    /// NXDOMAIN, or NOERROR for NODATA.
    pub rcode: Rcode,
    /// The zone's SOA, and the spans the proof used, each with its signatures. This is
    /// `ariadne_core::Denial`, the denial an answer carries, and not `step::Denial`.
    pub denial: Denial,
    /// The least time left among the spans used and the SOA. Every record of the denial carries
    /// it, so a downstream cache keeps none of them longer than the proof lives here.
    pub ttl: Ttl,
}

/// The denial of `qtype` at `name` that the spans of the zone at `apex` prove, or why they do not.
///
/// The spans a proof can need are read first. For NSEC they are the one at or before the name, and
/// the one at or before the source of synthesis that it gives. A zone with no NSEC span is read for
/// NSEC3, by [`nsec3_evidence`]. Then [`denial::plan`] judges the spans as it judges a reply, as
/// NXDOMAIN and as NODATA. Evidence that proves both claims contradicts itself, so it proves
/// nothing. An opt-out cover proves nothing absent (RFC 8198 section 5.2).
///
/// A zone with no SOA answers nothing, because a negative answer carries one (RFC 2308 section 6).
/// The SOA must be one record.
///
/// The NSEC3 hashes of one lookup charge a budget of [`LOOKUP_HASHES`], not the budget of a
/// resolution. A lookup past it answers `Budget`, and the query resolves.
///
/// The error says why no denial was made, and it is only a diagnosis. A caller asks upstream after
/// any error, and it never gives the error to `denial::validation`, which maps it to Bogus.
pub fn synthesize(
    spans: &ZoneSpans<'_>,
    apex: &Name<'static>,
    name: &Name<'_>,
    qtype: RecordType,
) -> Result<Synthesized, Unproven> {
    let mut budget = CryptoBudget::uncounted(CryptoLimits {
        hashes: LOOKUP_HASHES,
        ..CryptoLimits::default()
    });
    synthesize_within(spans, apex, name, qtype, &mut budget)
}

/// [`synthesize`], with the hashes of the lookup charged to `budget`.
fn synthesize_within(
    spans: &ZoneSpans<'_>,
    apex: &Name<'static>,
    name: &Name<'_>,
    qtype: RecordType,
    budget: &mut CryptoBudget,
) -> Result<Synthesized, Unproven> {
    if !name.is_subdomain_of(apex) {
        return Err(Unproven::Missing);
    }
    let soa = spans.soa().ok_or(Unproven::Missing)?;
    if soa.set.count() != 1 {
        return Err(Unproven::Missing);
    }
    // The plans hash through the memo of the same budget, so a name the read hashed costs nothing
    // again.
    let evidence = match nsec_evidence(spans, name) {
        Some(evidence) => evidence,
        None => nsec3_evidence(spans, apex, name, budget)?,
    };
    let no_name = denial::plan(Claim::NoName { name }, &evidence, budget);
    let no_data = denial::plan(Claim::NoData { name, qtype }, &evidence, budget);
    let (rcode, plan) = match (no_name, no_data) {
        (Ok(_), Ok(_)) => return Err(Unproven::Contradicted),
        (Ok(plan), Err(_)) => (Rcode::NXDOMAIN, plan),
        (Err(_), no_data) => (Rcode::NOERROR, no_data?),
    };
    if plan.zone() != apex {
        return Err(Unproven::Missing);
    }
    let used: Vec<RecordSet> = plan.uses().iter().map(|set| (*set).clone()).collect();
    let ttl = match plan.recalled()? {
        // The SOA span lives no longer than the SOA MINIMUM, so its time left keeps the rule of
        // RFC 9077 section 3.
        Proof::Proven { ttl } => ttl.min(soa.left),
        // An opt-out cover proves nothing absent (RFC 8198 section 5.2).
        Proof::OptOut { .. } => return Err(Unproven::Missing),
    };
    let used = used.into_iter().map(|set| set.with_ttl(ttl)).collect();
    let evidence = Evidence::new(used, soa.set.signature_records(ttl)).ok_or(Unproven::Missing)?;
    let record = soa
        .set
        .to_records(ttl)
        .into_iter()
        .next()
        .ok_or(Unproven::Missing)?;
    let denial = Denial::new(record)
        .with_evidence(evidence)
        .ok_or(Unproven::Missing)?;
    Ok(Synthesized { rcode, denial, ttl })
}

/// The NSEC spans a proof about `name` can use: the span at or before the name, and the span at
/// or before the source of synthesis of the encloser the first one gives. `None` where the zone
/// holds no NSEC span that lives.
fn nsec_evidence(spans: &ZoneSpans<'_>, name: &Name<'_>) -> Option<Evidence> {
    let at = spans.nsec_at_or_before(name)?;
    let mut sets = vec![with_time_left(at)];
    if let Some(RData::Nsec(nsec)) = at.set.rdata().first()
        && at.set.name() != name
        && let Some(source) = denial::wildcard_of(&denial::encloser_of(
            name,
            at.set.name(),
            &nsec.next_domain_name,
        ))
        && let Some(wildcard) = spans.nsec_at_or_before(&source)
        && !std::ptr::eq(wildcard.set, at.set)
    {
        sets.push(with_time_left(wildcard));
    }
    Evidence::new(sets, Vec::new())
}

/// The NSEC3 spans a proof about `name` can use, found by the top-down search of
/// `nsec3::Chain::closest_encloser`, over the store rather than over a reply.
///
/// Each ancestor from the apex down is hashed, and the span at or before its hash is read. A match
/// is a candidate, and the search goes on. A cover stops it, and the source of synthesis of the
/// last candidate is hashed as well. Every span that matches or covers a hash goes into the
/// evidence once, and the plans choose.
///
/// The name is the last ancestor, so a search with no cover hashed it. A search that stopped above
/// the name does not hash it. A cover of an ancestor proves the name absent, so no span matches the
/// name. The NODATA plan still asks for that hash, and where the bound stops it, NXDOMAIN answers.
///
/// Every hash is charged to `budget` and kept in its memo. `Missing` where the zone holds no NSEC3
/// span, and `Budget` where the lookup reaches its bound.
fn nsec3_evidence(
    spans: &ZoneSpans<'_>,
    apex: &Name<'static>,
    name: &Name<'_>,
    budget: &mut CryptoBudget,
) -> Result<Evidence, Unproven> {
    let (iterations, salt) = spans.nsec3_parameters().ok_or(Unproven::Missing)?;
    let mut read = Nsec3Read {
        spans,
        apex,
        salt,
        iterations,
        kept: Vec::new(),
    };
    let mut candidate = None;
    for ancestor in nsec3::top_down(name, apex)? {
        match read.hashed(&ancestor, budget)? {
            Found::Match => candidate = Some(ancestor),
            Found::Cover => {
                if let Some(source) = candidate.as_ref().and_then(denial::wildcard_of) {
                    read.hashed(&source, budget)?;
                }
                break;
            }
            Found::Neither => {}
        }
    }
    let sets = read.kept.into_iter().map(with_time_left).collect();
    Evidence::new(sets, Vec::new()).ok_or(Unproven::Missing)
}

/// What the span at or before a hash is to that hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    Match,
    Cover,
    /// The span neither matches nor covers the hash. The store holds only the spans that proofs
    /// used, so a hash can fall in a gap. A span that is no link of the zone's chain is `Neither`
    /// too. `cache::Spans` refuses such a span when it fills, and the read does not count on that.
    Neither,
}

/// One lookup of the NSEC3 spans of a zone: the parameters it hashes with, and the spans it kept.
struct Nsec3Read<'r, 'z> {
    spans: &'r ZoneSpans<'z>,
    apex: &'r Name<'static>,
    salt: &'z [u8],
    iterations: u16,
    kept: Vec<Span<'z>>,
}

impl Nsec3Read<'_, '_> {
    /// Hash `asked`, read the span at or before the hash, and keep that span where it matches or
    /// covers.
    fn hashed(&mut self, asked: &Name<'_>, budget: &mut CryptoBudget) -> Result<Found, Unproven> {
        let hash = nsec3::charged_hash(asked, self.salt, self.iterations, budget)?;
        let Some(span) = self.spans.nsec3_at_or_before(&hash) else {
            return Ok(Found::Neither);
        };
        let found = match Link::of(span.set, self.apex) {
            Some(link) if link.matches(&hash) => Found::Match,
            Some(link) if link.covers(&hash) => Found::Cover,
            _ => return Ok(Found::Neither),
        };
        if !self
            .kept
            .iter()
            .any(|kept| std::ptr::eq(kept.set, span.set))
        {
            self.kept.push(span);
        }
        Ok(found)
    }
}

/// The set of a span, with the time it has left as its TTL, which [`denial::Plan::recalled`] reads.
fn with_time_left(span: Span<'_>) -> RecordSet {
    span.set.clone().with_ttl(span.left)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use ariadne_core::CryptoLimit;
    use cache::{StaleLimits, TtlLimits};
    use dns_proto::{Algorithm, Class, Nsec, Record, Rrsig, Soa, TypeBitmap};

    use super::*;

    /// The wall clock the signatures are judged against.
    const WALL: u32 = 1_790_000_000;
    const DAY: u32 = 86_400;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn ttl(seconds: u32) -> Ttl {
        Ttl::new(seconds).unwrap()
    }

    fn signed(record: Record<'static>) -> RecordSet {
        signed_by(record, "example.com")
    }

    fn signed_by(record: Record<'static>, signer: &str) -> RecordSet {
        let labels = u8::try_from(record.name.label_count()).unwrap();
        let rrsig = Rrsig::new(
            record.record_type(),
            Algorithm::ED25519,
            labels,
            record.ttl.seconds(),
            WALL + DAY,
            WALL - DAY,
            7,
            name(signer),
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

    fn nsec(owner: &str, next: &str, types: &[RecordType], seconds: u32) -> RecordSet {
        let mut all = types.to_vec();
        all.extend([RecordType::NSEC, RecordType::RRSIG]);
        let rdata = RData::Nsec(Nsec {
            next_domain_name: name(next),
            type_bit_maps: TypeBitmap::from_types(&all),
        });
        signed(Record::new(name(owner), Class::IN, ttl(seconds), rdata))
    }

    fn soa(seconds: u32) -> RecordSet {
        soa_of("example.com", seconds)
    }

    fn soa_of(apex: &str, seconds: u32) -> RecordSet {
        let rdata = RData::Soa(Soa {
            mname: name(&format!("ns.{apex}")),
            rname: name(&format!("admin.{apex}")),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: seconds,
        });
        let record = Record::new(name(apex), Class::IN, ttl(seconds), rdata);
        signed_by(record, apex)
    }

    /// The zone of the tests of `denial`: an apex, an address, an empty non-terminal `c` above
    /// `b.c`, a DNAME, an unsigned delegation `sub`, a wildcard under the empty non-terminal `w`,
    /// and `z`. The span that covers `*.example.com` lives 120 seconds and the rest 300.
    fn zone() -> Vec<RecordSet> {
        use RecordType as T;
        vec![
            nsec("example.com", "a.example.com", &[T::SOA, T::NS], 120),
            nsec("a.example.com", "b.c.example.com", &[T::A], 300),
            nsec("b.c.example.com", "dname.example.com", &[T::A], 300),
            nsec("dname.example.com", "sub.example.com", &[T::DNAME], 300),
            nsec("sub.example.com", "*.w.example.com", &[T::NS], 300),
            nsec("*.w.example.com", "z.example.com", &[T::TXT], 300),
            nsec("z.example.com", "example.com", &[T::A, T::MX], 300),
        ]
    }

    fn cache() -> Cache {
        Cache::new(TtlLimits::default(), StaleLimits::OFF, Cache::DEFAULT_BYTES)
    }

    fn fill(cache: &Cache, sets: &[RecordSet], soa: Option<&RecordSet>, now: Instant) {
        fill_in(cache, "example.com", sets, soa, now);
    }

    fn fill_in(
        cache: &Cache,
        apex: &str,
        sets: &[RecordSet],
        soa: Option<&RecordSet>,
        now: Instant,
    ) {
        let apex = name(apex);
        let fill = Fill {
            apex: &apex,
            via: &Via::Upstream,
            sets,
            soa,
            ttl: ttl(3600),
        };
        cache.fill_spans(Generation::INITIAL, &fill, now, WALL);
    }

    fn synthesized(
        cache: &Cache,
        asked: &str,
        qtype: RecordType,
        now: Instant,
    ) -> Result<Synthesized, Unproven> {
        synthesized_in(cache, "example.com", asked, qtype, now)
    }

    fn synthesized_in(
        cache: &Cache,
        apex: &str,
        asked: &str,
        qtype: RecordType,
        now: Instant,
    ) -> Result<Synthesized, Unproven> {
        let apex = name(apex);
        let asked = name(asked);
        cache
            .read_spans(
                &apex,
                &Via::Upstream,
                Generation::INITIAL,
                now,
                WALL,
                |spans| synthesize(&spans, &apex, &asked, qtype),
            )
            .expect("the zone is held")
    }

    /// The owners of the spans a denial carries, in its order.
    fn owners(synthesized: &Synthesized) -> Vec<String> {
        let sets = synthesized.denial.evidence().sets();
        sets.iter().map(|set| set.name().to_string()).collect()
    }

    fn filled(now: Instant) -> Cache {
        let cache = cache();
        fill(&cache, &zone(), Some(&soa(3600)), now);
        cache
    }

    /// NXDOMAIN takes the cover of the name and the cover of its source of synthesis, and it lives
    /// as long as the shorter of the two. The SOA and its signature go with it.
    #[test]
    fn a_covered_name_is_nxdomain() {
        let now = Instant::now();
        let cache = filled(now);
        let found = synthesized(&cache, "nope.example.com", RecordType::A, now).unwrap();
        assert_eq!(found.rcode, Rcode::NXDOMAIN);
        assert_eq!(owners(&found), ["dname.example.com.", "example.com."]);
        assert_eq!(found.ttl, ttl(120), "the wildcard cover lives 120 seconds");
        assert_eq!(found.denial.soa.record_type(), RecordType::SOA);
        assert_eq!(found.denial.soa.ttl, ttl(120));
        assert_eq!(found.denial.evidence().soa_signatures().len(), 1);
        let every = found.denial.evidence().to_records();
        assert!(every.iter().all(|record| record.ttl == ttl(120)));
        assert_eq!(
            every.len(),
            5,
            "two spans and their signatures, and the SOA signature"
        );
    }

    /// NODATA takes the one span that matches the name, and a type the span holds is no denial.
    #[test]
    fn a_matched_name_is_nodata_for_a_type_it_lacks() {
        let now = Instant::now();
        let cache = filled(now);
        let found = synthesized(&cache, "a.example.com", RecordType::MX, now).unwrap();
        assert_eq!(found.rcode, Rcode::NOERROR);
        assert_eq!(owners(&found), ["a.example.com."]);
        assert_eq!(found.ttl, ttl(300));
        assert_eq!(
            synthesized(&cache, "a.example.com", RecordType::A, now),
            Err(Unproven::Contradicted)
        );
    }

    /// An empty non-terminal exists, so it is NODATA and never NXDOMAIN.
    #[test]
    fn an_empty_non_terminal_is_nodata() {
        let now = Instant::now();
        let cache = filled(now);
        let found = synthesized(&cache, "c.example.com", RecordType::A, now).unwrap();
        assert_eq!(found.rcode, Rcode::NOERROR);
        assert_eq!(owners(&found), ["a.example.com."]);
    }

    /// A name a wildcard answers is NODATA where the wildcard lacks the type. Where it holds the
    /// type, the answer is the wildcard's records, which spans cannot give.
    #[test]
    fn a_wildcard_gives_nodata_or_nothing() {
        let now = Instant::now();
        let cache = filled(now);
        let found = synthesized(&cache, "q.w.example.com", RecordType::A, now).unwrap();
        assert_eq!(found.rcode, Rcode::NOERROR);
        assert_eq!(owners(&found), ["*.w.example.com."]);
        assert_eq!(
            synthesized(&cache, "q.w.example.com", RecordType::TXT, now),
            Err(Unproven::Contradicted)
        );
    }

    /// Below a DNAME the name is rewritten, and below a cut another zone answers. The spans of the
    /// parent prove neither (RFC 6840 section 4.1).
    #[test]
    fn nothing_below_a_dname_or_a_cut() {
        let now = Instant::now();
        let cache = filled(now);
        for asked in ["x.dname.example.com", "x.sub.example.com"] {
            assert_eq!(
                synthesized(&cache, asked, RecordType::A, now),
                Err(Unproven::AncestorDelegation),
                "{asked}"
            );
        }
    }

    /// A proof needs every span it names. Without the span that covers `*.example.com`, a covered
    /// name proves nothing. Without an SOA, nothing answers at all.
    #[test]
    fn a_missing_span_or_soa_proves_nothing() {
        let now = Instant::now();
        let cache = cache();
        fill(&cache, &zone()[1..], Some(&soa(3600)), now);
        assert_eq!(
            synthesized(&cache, "nope.example.com", RecordType::A, now),
            Err(Unproven::Missing)
        );
        let bare = self::cache();
        fill(&bare, &zone(), None, now);
        assert_eq!(
            synthesized(&bare, "a.example.com", RecordType::MX, now),
            Err(Unproven::Missing)
        );
    }

    /// The SOA ends the denial where it ends first. Its MINIMUM of 60 seconds caps its own span, so
    /// a denial made two seconds later lives 58.
    #[test]
    fn the_soa_bounds_the_lifetime() {
        let now = Instant::now();
        let cache = cache();
        fill(&cache, &zone(), None, now);
        fill(&cache, &[], Some(&soa(60)), now);
        let later = now + Duration::from_secs(2);
        let found = synthesized(&cache, "a.example.com", RecordType::MX, later).unwrap();
        assert_eq!(found.ttl, ttl(58));
    }

    /// The store keeps what a fill gives it, and a span that another zone signed can reach the
    /// zone's store. Its proof is the other zone's, so the zone's spans do not answer with it.
    #[test]
    fn a_span_another_zone_signed_proves_nothing() {
        let now = Instant::now();
        let cache = cache();
        let mut types = vec![RecordType::SOA, RecordType::NS];
        types.extend([RecordType::NSEC, RecordType::RRSIG]);
        let rdata = RData::Nsec(Nsec {
            next_domain_name: name("sub.example.com"),
            type_bit_maps: TypeBitmap::from_types(&types),
        });
        let record = Record::new(name("sub.example.com"), Class::IN, ttl(300), rdata);
        let child = signed_by(record, "sub.example.com");
        fill(&cache, &[child], Some(&soa(3600)), now);
        assert_eq!(
            synthesized(&cache, "m.sub.example.com", RecordType::A, now),
            Err(Unproven::Missing)
        );
    }

    /// A name outside the zone is never answered by its spans.
    #[test]
    fn a_name_outside_the_zone_proves_nothing() {
        let now = Instant::now();
        let cache = filled(now);
        assert_eq!(
            synthesized(&cache, "example.net", RecordType::A, now),
            Err(Unproven::Missing)
        );
    }

    /// The apex is a name like any other: NODATA for a type its span lacks, and nothing for the SOA.
    #[test]
    fn the_apex_is_nodata_for_a_type_it_lacks() {
        let now = Instant::now();
        let cache = filled(now);
        let found = synthesized(&cache, "example.com", RecordType::MX, now).unwrap();
        assert_eq!(found.rcode, Rcode::NOERROR);
        assert_eq!(owners(&found), ["example.com."]);
        assert_eq!(
            synthesized(&cache, "example.com", RecordType::SOA, now),
            Err(Unproven::Contradicted)
        );
    }

    /// At an unsigned delegation the parent's span proves that no DS exists, and nothing else.
    #[test]
    fn a_delegation_is_nodata_for_ds_alone() {
        let now = Instant::now();
        let cache = filled(now);
        let found = synthesized(&cache, "sub.example.com", RecordType::DS, now).unwrap();
        assert_eq!(found.rcode, Rcode::NOERROR);
        assert_eq!(owners(&found), ["sub.example.com."]);
        assert!(synthesized(&cache, "sub.example.com", RecordType::A, now).is_err());
    }

    /// ANY at a name that exists has records, so no span denies it. ANY at a name that does not
    /// exist is NXDOMAIN, the same as any other type.
    #[test]
    fn any_is_denied_only_where_the_name_is() {
        let now = Instant::now();
        let cache = filled(now);
        assert!(synthesized(&cache, "a.example.com", RecordType::ANY, now).is_err());
        let found = synthesized(&cache, "nope.example.com", RecordType::ANY, now).unwrap();
        assert_eq!(found.rcode, Rcode::NXDOMAIN);
    }

    /// The last span of the chain wraps to the apex, and it covers a name after the last owner.
    #[test]
    fn the_last_span_covers_past_the_end() {
        let now = Instant::now();
        let cache = filled(now);
        let found = synthesized(&cache, "zz.example.com", RecordType::A, now).unwrap();
        assert_eq!(found.rcode, Rcode::NXDOMAIN);
        assert_eq!(owners(&found), ["z.example.com.", "example.com."]);
    }

    /// The chain of RFC 5155 appendix A with `flags` and `iterations`, signed for [`WALL`], in the
    /// store with the SOA of `example`. Its salt is AABBCCDD, and its hashes are the ones of 12
    /// iterations.
    fn rfc_5155(flags: u8, iterations: u16, now: Instant) -> Cache {
        rfc_5155_signed_by(flags, iterations, "example", now)
    }

    fn rfc_5155_signed_by(flags: u8, iterations: u16, signer: &str, now: Instant) -> Cache {
        let sets: Vec<RecordSet> = crate::denial::tests_zone(flags, iterations)
            .sets()
            .iter()
            .map(|set| signed_by(set.to_records(ttl(300)).remove(0), signer))
            .collect();
        let cache = cache();
        let soa = soa_of("example", 3600);
        fill_in(&cache, "example", &sets, Some(&soa), now);
        cache
    }

    fn nsec3_synthesized(
        cache: &Cache,
        asked: &str,
        qtype: RecordType,
        now: Instant,
    ) -> Result<Synthesized, Unproven> {
        synthesized_in(cache, "example", asked, qtype, now)
    }

    /// NXDOMAIN from NSEC3 takes the three spans of RFC 5155 section 7.2.2: the closest encloser,
    /// the cover of the next closer name, and the cover of the source of synthesis. `q.example`
    /// costs three hashes of 13 SHA-1 calls, inside the 64 of a lookup.
    #[test]
    fn a_covered_name_is_nxdomain_from_nsec3() {
        let now = Instant::now();
        let cache = rfc_5155(0, 12, now);
        let found = nsec3_synthesized(&cache, "q.example", RecordType::A, now).unwrap();
        assert_eq!(found.rcode, Rcode::NXDOMAIN);
        let sets = found.denial.evidence().sets();
        assert_eq!(sets.len(), 3, "{:?}", owners(&found));
        assert!(sets.iter().all(|set| set.rtype() == RecordType::NSEC3));
        assert_eq!(
            owners(&found)[0],
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example."
        );
        assert_eq!(found.ttl, ttl(300));
    }

    /// NODATA from NSEC3 takes the one span that matches the name. A type the span holds is no
    /// denial.
    #[test]
    fn a_matched_name_is_nodata_from_nsec3() {
        let now = Instant::now();
        let cache = rfc_5155(0, 12, now);
        let found = nsec3_synthesized(&cache, "ns1.example", RecordType::MX, now).unwrap();
        assert_eq!(found.rcode, Rcode::NOERROR);
        assert_eq!(
            owners(&found),
            ["2t7b4g4vsa5smi47k61mv5bv1a22bojr.example."]
        );
        assert_eq!(
            nsec3_synthesized(&cache, "ns1.example", RecordType::A, now),
            Err(Unproven::Contradicted)
        );
    }

    /// A name under `*.w.example` is wildcard NODATA for a type the wildcard lacks: the encloser
    /// `w.example`, the cover of `z.w.example`, and the match of the wildcard. Four hashes of 13
    /// calls, so a name one label deeper passes the 64 of a lookup.
    #[test]
    fn a_wildcard_gives_nodata_from_nsec3() {
        let now = Instant::now();
        let cache = rfc_5155(0, 12, now);
        let found = nsec3_synthesized(&cache, "z.w.example", RecordType::AAAA, now).unwrap();
        assert_eq!(found.rcode, Rcode::NOERROR);
        let owners = owners(&found);
        assert_eq!(owners.len(), 3, "{owners:?}");
        assert!(owners.contains(&"k8udemvp1j2f7eg6jebps17vp3n8i58h.example.".to_string()));
        assert!(owners.contains(&"r53bq7cc2uvmubfu5ocmm6pers9tk9en.example.".to_string()));
        assert_eq!(
            nsec3_synthesized(&cache, "z.w.example", RecordType::MX, now),
            Err(Unproven::Contradicted)
        );
    }

    /// An opt-out cover proves nothing absent (RFC 8198 section 5.2), so a covered name answers
    /// nothing. An opt-out match still proves the types of the name it matches.
    #[test]
    fn an_opt_out_cover_answers_nothing_and_a_match_answers_nodata() {
        let now = Instant::now();
        let cache = rfc_5155(1, 12, now);
        assert_eq!(
            nsec3_synthesized(&cache, "q.example", RecordType::A, now),
            Err(Unproven::Missing)
        );
        let found = nsec3_synthesized(&cache, "ns1.example", RecordType::MX, now).unwrap();
        assert_eq!(found.rcode, Rcode::NOERROR);
    }

    /// The plans read the hashes the read of the spans charged, so each name costs one charge.
    /// `q.example` hashes the apex, the name and `*.example`: 3 hashes of 13 calls.
    #[test]
    fn a_name_the_read_hashed_costs_the_plans_nothing() {
        let now = Instant::now();
        let cache = rfc_5155(0, 12, now);
        let (apex, asked) = (name("example"), name("q.example"));
        let mut budget = CryptoBudget::default();
        let found = cache.read_spans(
            &apex,
            &Via::Upstream,
            Generation::INITIAL,
            now,
            WALL,
            |spans| synthesize_within(&spans, &apex, &asked, RecordType::A, &mut budget),
        );
        assert_eq!(found.unwrap().unwrap().rcode, Rcode::NXDOMAIN);
        assert_eq!(budget.hashes(), 3 * 13);
    }

    /// A cover above the name stops the search, and the read does not hash the name.
    /// `b.c.ai.example` costs four hashes of 13 calls: `example`, `ai.example`, the cover of
    /// `c.ai.example`, and `*.ai.example`. The bound stops the hash the NODATA plan asks for, so
    /// NXDOMAIN answers. A search that went on past the cover passes the bound.
    #[test]
    fn a_cover_above_the_name_stops_the_search() {
        let now = Instant::now();
        let cache = rfc_5155(0, 12, now);
        let found = nsec3_synthesized(&cache, "b.c.ai.example", RecordType::A, now).unwrap();
        assert_eq!(found.rcode, Rcode::NXDOMAIN);
        assert_eq!(found.denial.evidence().sets().len(), 3);
    }

    /// Below a cut the child zone answers. The parent's match of `a.example` has NS and no SOA,
    /// so it proves nothing below it (RFC 6840 section 4.1).
    #[test]
    fn nothing_below_a_cut_from_nsec3() {
        let now = Instant::now();
        let cache = rfc_5155(0, 12, now);
        assert_eq!(
            nsec3_synthesized(&cache, "x.a.example", RecordType::A, now),
            Err(Unproven::AncestorDelegation)
        );
    }

    /// NSEC3 spans that another zone signed prove nothing for the zone whose store holds them.
    #[test]
    fn nsec3_spans_another_zone_signed_prove_nothing() {
        let now = Instant::now();
        let cache = rfc_5155_signed_by(0, 12, "a.example", now);
        for asked in ["q.example", "ns1.example"] {
            assert_eq!(
                nsec3_synthesized(&cache, asked, RecordType::MX, now),
                Err(Unproven::Missing),
                "{asked}"
            );
        }
    }

    /// A lookup charges at most 64 SHA-1 calls. `a.c.x.w.example` needs six hashes of 13, and the
    /// fifth passes the bound, so the lookup answers `Budget` and the query resolves.
    #[test]
    fn a_lookup_stops_at_64_calls() {
        let now = Instant::now();
        let cache = rfc_5155(0, 12, now);
        assert_eq!(
            nsec3_synthesized(&cache, "a.c.x.w.example", RecordType::A, now),
            Err(Unproven::Budget(CryptoLimit::Hashes))
        );
    }

    /// A zone of 150 iterations costs 151 calls for one hash, so its spans never synthesize.
    #[test]
    fn a_zone_of_150_iterations_never_synthesizes() {
        let now = Instant::now();
        let cache = rfc_5155(0, 150, now);
        for asked in ["q.example", "ns1.example", "example"] {
            assert_eq!(
                nsec3_synthesized(&cache, asked, RecordType::MX, now),
                Err(Unproven::Budget(CryptoLimit::Hashes)),
                "{asked}"
            );
        }
    }

    /// A span whose signature names fewer labels than its owner came from a wildcard. A denial
    /// record is never expanded (RFC 4035 section 5.3.4), so the span proves nothing.
    #[test]
    fn an_expanded_span_proves_nothing() {
        let now = Instant::now();
        let cache = cache();
        let rdata = RData::Nsec(Nsec {
            next_domain_name: name("b.c.example.com"),
            type_bit_maps: TypeBitmap::from_types(&[RecordType::A, RecordType::NSEC]),
        });
        let record = Record::new(name("a.example.com"), Class::IN, ttl(300), rdata);
        let short = Rrsig::new(
            RecordType::NSEC,
            Algorithm::ED25519,
            2,
            300,
            WALL + DAY,
            WALL - DAY,
            7,
            name("example.com"),
            vec![1; 64],
        );
        let signature = Record::new(
            record.name.clone(),
            Class::IN,
            ttl(300),
            RData::Rrsig(short),
        );
        let set = RecordSet::new(vec![record]).unwrap();
        let set = set.with_signatures(vec![signature]).unwrap();
        fill(&cache, &[set], Some(&soa(3600)), now);
        assert_eq!(
            synthesized(&cache, "a.example.com", RecordType::MX, now),
            Err(Unproven::Missing)
        );
    }

    /// A negative answer carries one SOA record. A set of two is not one the zone can serve.
    #[test]
    fn an_soa_of_two_records_proves_nothing() {
        let now = Instant::now();
        let cache = cache();
        let one = soa(3600).to_records(ttl(3600)).remove(0);
        let mut two = one.clone();
        if let RData::Soa(soa) = &mut two.rdata {
            soa.serial = 2;
        }
        let pair = RecordSet::new(vec![one, two]).unwrap();
        let pair = pair
            .with_signatures(soa(3600).signature_records(ttl(3600)))
            .unwrap();
        fill(&cache, &zone(), Some(&pair), now);
        assert_eq!(
            synthesized(&cache, "a.example.com", RecordType::MX, now),
            Err(Unproven::Missing)
        );
    }

    /// `learn` keeps the sets of a denial that a proof checked. One Bogus set in the same verdict
    /// keeps them out, because the reply they came in is held whole by its failure entry.
    #[test]
    fn a_bogus_verdict_keeps_no_span() {
        use std::sync::Arc;

        use ariadne_core::{Fault, Validation};

        use crate::chase::{DenialSets, Judged};

        let judged = |validation: Validation, spans: Option<Arc<DenialSets>>| Judged {
            owner: name("nope.example.com"),
            class: Class::IN,
            rtype: None,
            validation,
            ttl: Some(ttl(3600)),
            negative: None,
            proof: Evidence::default(),
            spans,
        };
        let spans = Arc::new(DenialSets {
            apex: name("example.com"),
            sets: zone(),
            soa: Some(soa(3600)),
            wall: WALL,
        });
        let held = |cache: &Cache, now: Instant| {
            cache.read_spans(
                &name("example.com"),
                &Via::Upstream,
                Generation::INITIAL,
                now,
                WALL,
                |_| (),
            )
        };
        let now = Instant::now();

        let proven = Verdict::of(vec![judged(Validation::Secure, Some(Arc::clone(&spans)))]);
        let store = cache();
        learn(&store, Generation::INITIAL, &proven, &Via::Upstream, now);
        assert_eq!(held(&store, now), Some(()), "a proven denial");

        let bogus = Verdict::of(vec![
            judged(Validation::Secure, Some(spans)),
            judged(Validation::Bogus(Fault::Signature), None),
        ]);
        let store = cache();
        learn(&store, Generation::INITIAL, &bogus, &Via::Upstream, now);
        assert_eq!(held(&store, now), None, "a Bogus verdict");
    }
}
