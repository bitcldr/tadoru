//! A bare denial of the walk: a denial whose server sent no SOA (task 13 of
//! `11-console-parity/05-resolver-and-forwarders.md`). The walk keeps the proof of the zone asked,
//! and it says whether its server sent the denial bare, which its reply cannot say.

use super::*;

/// A root that refers every name to `example` at `ip(2)`, with the DS set `ds` beside the referral.
async fn referring(ds: Vec<Record<'static>>, keys: Vec<Record<'static>>) -> FakeServer {
    FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, keys.clone()),
            _ => {
                let mut message = referral(query, "example", &[("ns1.example", Some(ip(2)))]);
                message.authorities.extend(ds.clone());
                message
            }
        })
    }))
    .await
}

/// An NXDOMAIN with AA set, `authorities` in its authority section, and `answers` in its answer
/// section.
fn denying(
    query: &Message<'_>,
    answers: Vec<Record<'static>>,
    authorities: Vec<Record<'static>>,
) -> Message<'static> {
    let mut message = reply(query, true);
    message.set_rcode(Rcode::NXDOMAIN);
    message.answers = answers;
    message.authorities = authorities;
    message
}

fn question(qname: &str) -> Question<'static> {
    Question {
        name: name(qname),
        qtype: RecordType::A,
        qclass: Class::IN,
    }
}

/// A signed zone that denies `nx.example` with its NSEC alone, with no SOA. The walk keeps the
/// proof of the zone asked, so the denial is Secure, with the lifetime of the NSEC, and the reply
/// carries the NSEC and its signature. What the cache keeps is a bare denial with that proof.
/// Break: keep no evidence for a denial with no SOA in `Step::read` (review BT-P-002): the denial
/// is Bogus, for want of a proof.
#[tokio::test]
async fn a_signed_bare_denial_keeps_its_proof() {
    let root_zone = crate::chase::testing::Signed::around_now(".");
    let example = crate::chase::testing::Signed::around_now("example");
    let root = referring(root_zone.sign(vec![example.ds()]), root_zone.key_set()).await;
    let keys = example.key_set();
    // The apex holds the next name `www.example`, so this covers `nx.example` and the wildcard
    // `*.example`, which sorts before it.
    let proof = example.sign(vec![Record::new(
        name("example"),
        Class::IN,
        ttl(30),
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name("www.example"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::SOA,
                RecordType::NS,
                RecordType::DNSKEY,
                RecordType::NSEC,
                RecordType::RRSIG,
            ]),
        }),
    )]);
    let zone = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname == "example" => answer(query, keys.clone()),
            (qname, RecordType::SOA) if qname == "example" => {
                answer(query, example.sign(vec![soa("example")]))
            }
            _ => denying(query, Vec::new(), proof.clone()),
        })
    }))
    .await;
    let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
    namespace.iteration = namespace
        .iteration
        .with_validator(validator(root_zone.anchor()));

    let walked = walked(&namespace, "nx.example").await;
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    let types: Vec<RecordType> = walked
        .reply
        .authorities
        .iter()
        .map(Record::record_type)
        .collect();
    assert_eq!(types, [RecordType::NSEC, RecordType::RRSIG]);
    let verdict = walked.verdict.clone().expect("the walk validates");
    assert_eq!(verdict.validation, tadoru_core::Validation::Secure);
    let denied = verdict
        .sets
        .iter()
        .find(|judged| judged.owner == name("nx.example") && judged.rtype.is_none())
        .expect("the denial is judged");
    assert!(
        denied.ttl.is_some_and(|ttl| ttl.seconds() <= 30),
        "{:?}",
        denied.ttl
    );
    let kept = walked.cacheable(&question("nx.example"));
    let denial = kept.denial.expect("a bare denial");
    assert!(denial.denial.soa.is_none());
    assert_eq!(denial.denial.evidence().sets().len(), 1);
}

/// A denial whose reply held an SOA that the reader refused, or a record that it left out, comes
/// out of the walk with no SOA and nothing in its answer section. The walk says it was not sent
/// bare, so what the cache keeps of it holds no denial. A denial sent bare is kept. Validation is
/// off, so the shape alone decides. Break: mark each denial with no SOA bare in `Step::read`
/// (review BT-P-001): each refused row keeps a bare denial.
#[tokio::test]
async fn a_denial_that_was_not_sent_bare_keeps_nothing() {
    let mut chaos = soa("example");
    chaos.class = Class::CH;
    let mut chaos_address = a("nx.example", ip(9));
    chaos_address.class = Class::CH;
    let rows: Vec<(&str, Vec<Record<'static>>, Vec<Record<'static>>, bool)> = vec![
        ("sent bare", Vec::new(), Vec::new(), true),
        (
            "an SOA of another zone",
            Vec::new(),
            vec![soa("other")],
            false,
        ),
        ("an SOA of another class", Vec::new(), vec![chaos], false),
        (
            "an address of another class",
            vec![chaos_address],
            Vec::new(),
            false,
        ),
        (
            "the servers of its zone",
            Vec::new(),
            vec![ns("example", "ns1.example")],
            true,
        ),
    ];
    for (row, answers, authorities, kept) in rows {
        let root = referring(Vec::new(), Vec::new()).await;
        let zone = FakeServer::serve(Box::new(move |query| {
            Some(denying(query, answers.clone(), authorities.clone()))
        }))
        .await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
        let walked = walked(&namespace, "nx.example").await;
        assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN, "{row}");
        assert!(
            walked
                .reply
                .authorities
                .iter()
                .all(|record| record.record_type() != RecordType::SOA),
            "{row}: the reply drops it"
        );
        let denial = walked.cacheable(&question("nx.example")).denial;
        assert_eq!(denial.is_some(), kept, "{row}: {denial:?}");
    }
}

/// The hash of `example` with no salt and no iterations, which an NSEC3 chain of one record owns.
const EXAMPLE_HASH: &str = "3msev9usmd4br9s97v51r2tdvmr9iqo1";

/// The one NSEC3 of `example`, at the hash of the apex, with no salt and no iterations, whose
/// next hash is its own. It matches the apex and covers every other hash, so it proves any name of
/// the zone absent, and a name that spells the hash too (RFC 5155 section 7.2.8).
fn singleton_nsec3(
    example: &crate::chase::testing::Signed,
    ttl_seconds: u32,
) -> Vec<Record<'static>> {
    let hash = dns_proto::Nsec3::hash_from_base32hex(EXAMPLE_HASH.as_bytes()).unwrap();
    example.sign(vec![Record::new(
        name(&format!("{EXAMPLE_HASH}.example")),
        Class::IN,
        ttl(ttl_seconds),
        RData::Nsec3(
            dns_proto::Nsec3::new(
                dns_proto::Nsec3Hash::SHA1,
                0,
                0,
                Vec::new(),
                hash,
                dns_proto::TypeBitmap::from_types(&[
                    RecordType::SOA,
                    RecordType::NS,
                    RecordType::DNSKEY,
                    RecordType::NSEC3PARAM,
                    RecordType::RRSIG,
                ]),
            )
            .unwrap(),
        ),
    )])
}

/// A name that spells the hash of an NSEC3 is denied with that NSEC3 at the name, signed, and no
/// SOA. The proof holds, so the walk keeps the denial Secure with the life of the NSEC, and what
/// the cache keeps is a bare denial with its proof (review BT-C-001). Break: read the NSEC3 at the
/// name as a record that says the name exists in `cacheable::is_bare` (nothing is kept).
#[tokio::test]
async fn a_bare_denial_with_an_nsec3_at_its_name_is_kept() {
    let expected = crate::nsec3::nsec3_hash(&name("example"), &[], 0).unwrap();
    assert_eq!(
        dns_proto::Nsec3::hash_from_base32hex(EXAMPLE_HASH.as_bytes()).unwrap(),
        expected.to_vec(),
        "the hash this test names"
    );
    let root_zone = crate::chase::testing::Signed::around_now(".");
    let example = crate::chase::testing::Signed::around_now("example");
    let root = referring(root_zone.sign(vec![example.ds()]), root_zone.key_set()).await;
    let keys = example.key_set();
    let proof = singleton_nsec3(&example, 30);
    let zone = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname == "example" => answer(query, keys.clone()),
            _ => denying(query, Vec::new(), proof.clone()),
        })
    }))
    .await;
    let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
    namespace.iteration = namespace
        .iteration
        .with_validator(validator(root_zone.anchor()));
    let owner = format!("{EXAMPLE_HASH}.example");
    let walked = walked(&namespace, &owner).await;
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    let verdict = walked.verdict.clone().expect("the walk validates");
    assert_eq!(verdict.validation, tadoru_core::Validation::Secure);
    let denied = verdict
        .sets
        .iter()
        .find(|judged| judged.owner == name(&owner) && judged.rtype.is_none())
        .expect("the denial is judged");
    assert!(
        denied.ttl.is_some_and(|ttl| ttl.seconds() <= 30),
        "{:?}",
        denied.ttl
    );
    let denial = walked
        .cacheable(&question(&owner))
        .denial
        .expect("a bare denial");
    assert!(denial.denial.soa.is_none());
    assert_eq!(denial.denial.evidence().sets().len(), 1);
}

/// The walk from the root judges a denial with the zone asked as its speaker. So an unproved bare
/// denial of an unsigned zone is Insecure, because the root proves that `example` has no DS set,
/// and the cache keeps it. The question for the SOA of the name, and its SERVFAIL where the answer
/// has no SOA either, is the forward's and the stub's alone (review BT-A-003).
#[tokio::test]
async fn an_unproved_bare_denial_of_an_unsigned_zone_is_kept_in_the_walk() {
    let root_zone = crate::chase::testing::Signed::around_now(".");
    // The NSEC of `example` in the root, which proves that it holds no DS set.
    let no_ds = root_zone.sign(vec![Record::new(
        name("example"),
        Class::IN,
        ttl(300),
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name("zz"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::NS,
                RecordType::NSEC,
                RecordType::RRSIG,
            ]),
        }),
    )]);
    let root = referring(no_ds, root_zone.key_set()).await;
    let zone = FakeServer::serve(Box::new(|query| {
        Some(denying(query, Vec::new(), Vec::new()))
    }))
    .await;
    let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
    namespace.iteration = namespace
        .iteration
        .with_validator(validator(root_zone.anchor()));
    let walked = walked(&namespace, "nx.example").await;
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    let verdict = walked.verdict.clone().expect("the walk validates");
    assert!(
        matches!(verdict.validation, tadoru_core::Validation::Insecure(_)),
        "{:?}",
        verdict.validation
    );
    assert_eq!(zone.queries(), 1, "no question for the SOA of the name");
    let denial = walked
        .cacheable(&question("nx.example"))
        .denial
        .expect("a bare denial");
    assert!(denial.denial.soa.is_none());
}
