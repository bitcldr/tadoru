//! The tests of the private items of `reply`.

use super::*;

/// The codes go out in the fixed order, each once. A code 33 is the same one only where
/// its text is the same, because each names one negative trust anchor.
#[test]
fn the_codes_go_out_in_one_order_each_once() {
    let code = |value| ExtendedError::new(InfoCode::new(value));
    let anchor = |suffix: &'static str| {
        ExtendedError::new(InfoCode::NEGATIVE_TRUST_ANCHOR).with_text(suffix)
    };
    let mut extended = vec![
        code(15),
        code(3).with_text("first"),
        anchor("b.example."),
        code(6),
        anchor("a.example."),
        anchor("b.example."),
        code(3).with_text("second"),
        code(15),
    ];
    in_wire_order(&mut extended);
    let written: Vec<(u16, &str)> = extended
        .iter()
        .map(|error| (error.code().value(), error.text()))
        .collect();
    assert_eq!(
        written,
        [
            (6, ""),
            (3, "first"),
            (33, "b.example."),
            (33, "a.example."),
            (15, ""),
        ]
    );
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    let ttl = dns_proto::Ttl::new(60).expect("a TTL");
    Record::new(name(owner), Class::IN, ttl, rdata)
}

/// The signature of `zone` over the set of `owner` and `covered`.
fn signature(owner: &str, covered: RecordType, zone: &str) -> Record<'static> {
    let algorithm = dns_proto::Algorithm::ED25519;
    let made = dns_proto::Rrsig::new(covered, algorithm, 3, 60, 2, 1, 7, name(zone), vec![1; 64]);
    record(owner, RData::Rrsig(made))
}

/// `records` as they stay where a clash is at `alias`, and `None` where the alias is not there.
fn cut_at(
    records: &[Record<'static>],
    alias: &str,
    covered: RecordType,
) -> Option<Vec<Record<'static>>> {
    let clash = Clash {
        zone: name("up.test"),
        alias: name(alias),
        covered,
        two_zones: true,
    };
    let mut kept = records.to_vec();
    cut_behind(&mut kept, &clash).then_some(kept)
}

/// The set of `record` with a signature by each of `zones`.
fn signed(set: Record<'static>, covered: RecordType, zones: &[&str]) -> Vec<Record<'static>> {
    let owner = set.name.to_string();
    let mut records = vec![set];
    records.extend(zones.iter().map(|zone| signature(&owner, covered, zone)));
    records
}

/// The NSEC record at `owner` that a zone cut has in the zone above it.
fn denial(owner: &str, next: &str) -> Record<'static> {
    let nsec = dns_proto::Nsec {
        next_domain_name: name(next),
        type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::NS]),
    };
    record(owner, RData::Nsec(nsec))
}

/// The reply to a client with DO for a Secure `answer`, whose first alias has the proof `proof`, and
/// whether it has AD.
fn reply_of(
    records: Vec<Record<'static>>,
    proof: &[Record<'static>],
    authorities: Vec<Record<'static>>,
) -> (Answer<'static>, bool) {
    let service = crate::DnsService::new();
    let policy = service.inner.policy.load_full();
    let owner = records[0].name.clone();
    let question = Question {
        name: owner.clone(),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let set = tadoru_core::RecordSet::new(proof[..1].to_vec()).unwrap();
    let set = set.with_signatures(proof[1..].to_vec()).unwrap();
    let mut hops = HopProofs::default();
    hops.push(tadoru_core::hops::HopProof {
        owner,
        class: Class::IN,
        covered: RecordType::CNAME,
        judged: true,
        sets: tadoru_core::Evidence::new(vec![set], Vec::new()).unwrap(),
        read: Instant::now(),
    });
    let mut answer = Answer::authoritative(records);
    answer.authorities = authorities;
    answer.hops = Some(Box::new(hops));
    answer.verdict = Some(resolver::Verdict {
        validation: tadoru_core::Validation::Secure,
        sets: Vec::new(),
    });
    let asked = Asked {
        dnssec_ok: true,
        checking_disabled: false,
        authentic_data: true,
    };
    let clock = crate::stop::Clock::new();
    written(answer, Some(&question), asked, &policy, &clock)
}

/// What stands before the alias of a clash stays, with the alias and each signature over it, also
/// one that stands behind another set. Nothing else behind the alias does. With no such alias, no
/// cut is made, and the caller answers SERVFAIL.
#[test]
fn an_answer_ends_right_behind_the_alias_of_a_clash() {
    use RecordType as T;
    let mut records = signed(
        record("x.d.test", RData::Cname(name("y.up.test"))),
        T::CNAME,
        &["d.test"],
    );
    records.extend(signed(
        record("y.up.test", RData::Cname(name("z.up.test"))),
        T::CNAME,
        &["up.test"],
    ));
    records.extend(signed(
        record("z.up.test", RData::A(std::net::Ipv4Addr::LOCALHOST)),
        T::A,
        &["up.test"],
    ));
    let foreign = signature("y.up.test", T::CNAME, "other.test");
    records.push(foreign.clone());
    let mut stays = records[..4].to_vec();
    stays.push(foreign);
    assert_eq!(cut_at(&records, "y.up.test", T::CNAME), Some(stays));
    let stays = records[..2].to_vec();
    assert_eq!(cut_at(&records, "x.d.test", T::CNAME), Some(stays));
    assert_eq!(cut_at(&records, "z.up.test", T::CNAME), None);
    assert_eq!(cut_at(&records, "y.up.test", T::DNAME), None);
}

/// A chain goes through an alias that a wildcard of `up.test` made to a zone below it, and each zone
/// holds another NSEC record at the cut. The reply ends behind the alias with the proof of the
/// alias. A foreign signature on each set, first or last, changes neither, whether its name is
/// outside or between the zone and the cut. An empty NOERROR with AD would deny the name.
#[test]
fn a_foreign_signature_leaves_the_reply_of_an_alias_as_it_is() {
    use RecordType as T;
    let reply = |cut: &str, over_alias: &[&str], up: &[&str], child: &[&str]| {
        let alias = record("x.up.test", RData::Cname(name(cut)));
        let records = signed(alias, T::CNAME, over_alias);
        let proof = signed(denial(cut, "z.up.test"), T::NSEC, up);
        let end = signed(denial(cut, &format!("a.{cut}")), T::NSEC, child);
        let (answer, authentic) = reply_of(records.clone(), &proof, end);
        assert_eq!(answer.rcode, Rcode::NOERROR, "{up:?} {child:?}");
        assert_eq!(answer.records, records, "{up:?} {child:?}");
        assert_eq!(answer.authorities, proof, "{up:?} {child:?}");
        assert!(authentic, "{up:?} {child:?}");
    };
    let (up, cut, foreign) = ("up.test", "c.up.test", "foreign.test");
    reply(cut, &[up], &[up], &[cut]);
    for first in [[foreign, up], [up, foreign]] {
        reply(cut, &first, &first, &[cut]);
        for child in [["other.test", cut], [cut, "other.test"]] {
            reply(cut, &first, &first, &child);
        }
    }
    let (cut, between) = ("c.w.up.test", "w.up.test");
    for first in [[between, up], [up, between]] {
        reply(cut, &[up], &first, &[cut]);
    }
}

/// Two aliases of wildcards of one zone lead to a zone below it. The proof of the second is in the
/// authority section alone, as the reply of a forward gives it. The clash takes that section away,
/// so the second alias goes too: each alias that stays has its proof.
#[test]
fn no_alias_stays_without_its_proof() {
    use RecordType as T;
    let (up, cut) = ("up.test", "c.b.up.test");
    let alias = |owner: &str, target: &str| {
        signed(record(owner, RData::Cname(name(target))), T::CNAME, &[up])
    };
    let first = alias("d.up.test", "a.b.up.test");
    let mut records = first.clone();
    records.extend(alias("a.b.up.test", cut));
    let proof = signed(denial(cut, "z.up.test"), T::NSEC, &[up]);
    let mut end = signed(denial("*.b.up.test", cut), T::NSEC, &[up]);
    end.extend(signed(denial(cut, "a.c.b.up.test"), T::NSEC, &[cut]));
    let (answer, authentic) = reply_of(records, &proof, end);
    assert_eq!((answer.rcode, authentic), (Rcode::NOERROR, true));
    assert_eq!(answer.records, first);
    assert_eq!(answer.authorities, proof);
}
