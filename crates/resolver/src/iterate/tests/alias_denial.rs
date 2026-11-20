//! A signed alias that its server left open, end to end: the answer is Secure, and a denial of the
//! target after the restart is the target's, in the reply and in what the cache keeps. The case of
//! `outlook.cloud.microsoft`, and the plan pass of the restart.

use super::alias::store;
use super::alias_trust::{Said, World, cache, key, nsec};
use super::*;
use tadoru_core::Validation;

/// The shape `outlook.cloud.microsoft` has: a signed zone whose server sends a signed alias inside
/// the zone alone. The walk asks for the target, and the answer is Secure. Break: drop the restart
/// after an alias with no SOA in `Step::read`: Bogus for want of a proof that the target holds
/// nothing.
#[tokio::test]
async fn a_signed_alias_the_server_does_not_chase_is_secure() {
    let world = World::new();
    let link = world
        .example
        .sign(vec![cname("www.example", "web.example")]);
    let (_servers, namespace) = world
        .serve(
            vec![vec![("www.example", Said::answer(link)), world.web()]],
            None,
        )
        .await;

    let walked = walked(&namespace, "www.example").await;

    assert_eq!(walked.reply.rcode(), Rcode::NOERROR);
    let verdict = walked.verdict.expect("the walk validates");
    assert_eq!(verdict.validation, Validation::Secure);
    let types: Vec<RecordType> = walked
        .reply
        .answers
        .iter()
        .map(Record::record_type)
        .filter(|rtype| *rtype != RecordType::RRSIG)
        .collect();
    assert_eq!(types, [RecordType::CNAME, RecordType::A]);
}

/// A denial of the target after a restart is the target's: an NXDOMAIN or a NODATA, proved,
/// Secure, with the alias in the answer. What the walk hands to the cache is a denial of the
/// target, of every type for the NXDOMAIN and of the type asked for the NODATA, and the cache then
/// holds it under the target and no denial under the alias. Break: name the denial after the name
/// asked.
#[tokio::test]
async fn a_denial_after_the_restart_belongs_to_the_target() {
    let world = World::new();
    let link = world
        .example
        .sign(vec![cname("www.example", "web.example")]);
    let mut nxdomain = world.example.sign(vec![soa("example")]);
    // The apex's NSEC covers `*.example` and `web.example`, which sort before `www.example`.
    nxdomain.extend(world.example.sign(vec![nsec(
        "example",
        "www.example",
        &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
    )]));
    let mut nodata = world.example.sign(vec![soa("example")]);
    nodata.extend(
        world
            .example
            .sign(vec![nsec("web.example", "www.example", &[RecordType::TXT])]),
    );
    for (row, authorities, rcode, rtype) in [
        ("nxdomain", nxdomain, Rcode::NXDOMAIN, None),
        ("nodata", nodata, Rcode::NOERROR, Some(RecordType::A)),
    ] {
        let denial = Said {
            answers: Vec::new(),
            authorities,
            rcode,
        };
        let cache = cache();
        let (_servers, namespace) = world
            .serve(
                vec![vec![
                    ("www.example", Said::answer(link.clone())),
                    ("web.example", denial),
                ]],
                None,
            )
            .await;
        let walked = walked(&namespace, "www.example").await;
        assert_eq!(walked.reply.rcode(), rcode, "{row}");
        assert_eq!(
            walked
                .verdict
                .as_ref()
                .expect("the walk validates")
                .validation,
            Validation::Secure,
            "{row}"
        );
        assert_eq!(
            walked
                .reply
                .answers
                .iter()
                .filter(|record| record.record_type() == RecordType::CNAME)
                .count(),
            1,
            "{row}"
        );
        let handed = walked
            .cacheable(&Question {
                name: name("www.example"),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
            .denial
            .expect("a denial for the cache");
        assert_eq!(handed.name, name("web.example"), "{row}");
        assert_eq!(handed.rtype, rtype, "{row}");
        assert!(handed.denial.soa.is_some(), "{row}");

        store(&cache, &walked, "www.example");
        let now = std::time::Instant::now();
        assert!(cache.denial(&key("www.example"), now).is_none(), "{row}");
        let held = match rtype {
            None => cache.denial(&key("web.example"), now),
            Some(rtype) => cache.get(&key("web.example"), rtype, now),
        }
        .expect("the target holds the denial");
        let denies = match rtype {
            None => matches!(held.value, tadoru_core::Value::NameDoesNotExist(_)),
            Some(_) => matches!(held.value, tadoru_core::Value::NoRecordsOfThisType(_)),
        };
        assert!(denies, "{row}: {:?}", held.value);
        assert!(
            cache
                .get(&key("www.example"), RecordType::A, now)
                .is_none_or(|hit| !matches!(
                    hit.value,
                    tadoru_core::Value::NoRecordsOfThisType(_)
                        | tadoru_core::Value::NameDoesNotExist(_)
                )),
            "{row}: no denial under the alias"
        );
    }
}
