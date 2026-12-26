//! The proof of an alias that a wildcard made stays with the walk, whichever way the walk goes on:
//! a restart at the target, or a name too long. The walk keeps it though its reply drops the
//! authority section of each step.

use dns_proto::{Algorithm, Nsec, Rrsig, TypeBitmap};

use super::*;

/// A signature over `covered` at `owner` with `labels`, by `zone`.
fn rrsig(owner: &str, covered: RecordType, labels: u8, zone: &str) -> Record<'static> {
    let rrsig = Rrsig::new(
        covered,
        Algorithm::ED25519,
        labels,
        300,
        2,
        1,
        7,
        name(zone),
        vec![1; 64],
    );
    Record::new(name(owner), Class::IN, ttl(300), RData::Rrsig(rrsig))
}

/// The reply of a server of `zone` for `x.w.` `zone`: an alias to `target` that the wildcard
/// `*.w.` `zone` made, and the NSEC record that shows the name is not there.
fn wildcard_alias(query: &Message<'_>, zone: &str, target: &str) -> Message<'static> {
    let owner = format!("x.w.{zone}");
    let labels = u8::try_from(name(zone).label_count() + 1).expect("a count");
    let mut reply = answer(
        query,
        vec![
            cname(&owner, target),
            rrsig(&owner, RecordType::CNAME, labels, zone),
        ],
    );
    let wildcard = format!("*.w.{zone}");
    let denies = Nsec {
        next_domain_name: name(&format!("zz.{zone}")),
        type_bit_maps: TypeBitmap::from_types(&[RecordType::CNAME]),
    };
    reply.authorities.push(Record::new(
        name(&wildcard),
        Class::IN,
        ttl(300),
        RData::Nsec(denies),
    ));
    reply
        .authorities
        .push(rrsig(&wildcard, RecordType::NSEC, labels, zone));
    reply
}

/// The owners of the NSEC records that `walked` holds for its aliases, apart from the reply.
fn denial_owners(walked: &Walked) -> Vec<String> {
    let hops = walked.hops.as_ref().expect("the proofs");
    let added = hops.additions(&[]).expect("one set");
    added
        .records
        .iter()
        .filter(|record| record.record_type() == RecordType::NSEC)
        .map(|record| record.name.to_string())
        .collect()
}

/// A walk that restarts two times, each time behind a wildcard alias, holds the proof of each one.
#[tokio::test]
async fn each_restart_of_the_walk_keeps_the_proof_of_its_alias() {
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.rsplit('.').next() {
            Some("net") => referral(query, "example.net", &[("ns.example.net", Some(ip(4)))]),
            Some("org") => referral(query, "example.org", &[("ns.example.org", Some(ip(5)))]),
            _ => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
        })
    }))
    .await;
    let com = FakeServer::serve(Box::new(|query| {
        Some(wildcard_alias(query, "example.com", "x.w.example.net"))
    }))
    .await;
    let net = FakeServer::serve(Box::new(|query| {
        Some(wildcard_alias(query, "example.net", "www.example.org"))
    }))
    .await;
    let org = FakeServer::serve(Box::new(|query| {
        Some(answer(query, vec![a("www.example.org", ip(9))]))
    }))
    .await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(3), &com), (ip(4), &net), (ip(5), &org)],
        Limits::default(),
    );

    let walked = walked(&namespace, "x.w.example.com").await;

    assert_eq!(walked.reply.answers.len(), 5, "{:?}", walked.reply.answers);
    assert_eq!(
        denial_owners(&walked),
        ["*.w.example.com.", "*.w.example.net."]
    );
    let added = walked
        .hops
        .expect("the proofs")
        .additions(&[])
        .expect("one set");
    assert!(!added.judged, "nothing was validated");
    assert_eq!(
        added.records.len(),
        4,
        "two NSEC sets with their signatures"
    );
}

/// A step whose DNAME makes a name too long ends the walk, and the wildcard alias before the DNAME
/// keeps its proof.
#[tokio::test]
async fn a_name_too_long_keeps_the_proof_of_the_alias_before_it() {
    let label = "a".repeat(63);
    let inside = format!("{label}.{label}.{label}.sub.example.com");
    let target = format!("{label}.example.net");
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns.example.com", Some(ip(3)))],
        ))
    }))
    .await;
    let com = FakeServer::serve(Box::new(move |query| {
        let mut reply = wildcard_alias(query, "example.com", &inside);
        reply.answers.push(dname("sub.example.com", &target));
        reply.set_rcode(Rcode::YXDOMAIN);
        Some(reply)
    }))
    .await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &com)], Limits::default());

    let walked = walked(&namespace, "x.w.example.com").await;

    assert_eq!(walked.reply.rcode(), Rcode::YXDOMAIN);
    assert_eq!(denial_owners(&walked), ["*.w.example.com."]);
    assert!(walked.hops.is_some());
}
