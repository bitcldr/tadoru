//! A signed zone behind the other steps of the pipeline: a chain from a stub that ends in it, a
//! proof that it cannot give, a delegation of a client that gets recursion, the rules in front of a
//! zone, and a signed request. `tests/signed_answers.rs` holds the answers themselves.

use super::*;
use crate::tests::stub_route::{aliasing, stub, unprotected, with_stubs};
use dns_proto::{Algorithm, Dnskey, DnskeyFlags, Serial};
use metrics_exporter_prometheus::PrometheusBuilder;
use zone::sign::{
    Base, Covered, Draft, Judged, Limit, NoSignature, Reuse, SignatureDays, SigningRules, ZoneKey,
};

const HOME: &str = "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\n\
                    ns IN A 192.0.2.1\nnas IN A 192.0.2.10\nto-nas IN CNAME nas\n\
                    to-none IN CNAME none\n\
                    sub IN NS ns.sub\nns.sub IN A 192.0.2.2\n";

/// A key whose signature is always the same octets.
struct Key(Dnskey<'static>);

impl ZoneKey for Key {
    fn dnskey(&self) -> &Dnskey<'static> {
        &self.0
    }

    fn signs(&self, _: Covered) -> bool {
        true
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, NoSignature> {
        Ok(vec![2; 64])
    }

    fn made(&self, _: &[u8], _: &[u8]) -> bool {
        true
    }
}

/// The zone `home.test`, signed.
pub(super) fn home() -> zone::Zone {
    home_of(HOME)
}

/// The zone `home.test` of `text`, signed.
fn home_of(text: &str) -> zone::Zone {
    signed_at("home.test", text)
}

/// The zone `apex` of `text`, signed.
pub(super) fn signed_at(apex: &str, text: &str) -> zone::Zone {
    let id = zone::ZoneId::new(&apex.replace('.', "-")).expect("an id");
    let apex = Name::from_text(apex).expect("a name");
    let source = Arc::new(zone::Zone::read(id, apex, text).expect("a zone"));
    let keys = [Key(Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ED25519,
        vec![1; 32],
    ))];
    let rules = SigningRules {
        days: SignatureDays::new(30).expect("days"),
        denial: zone::signed_file::Denial::Nsec,
    };
    let limit = Limit {
        signatures: usize::MAX,
        octets: usize::MAX,
        stop: &|| false,
    };
    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
    let draft = Draft::of(source, Reuse::Nothing, rules, &keys, now, &limit).expect("a draft");
    match draft
        .judge(Base::default(), &keys, &limit)
        .expect("a judgement")
    {
        Judged::Changed(changed) => changed
            .finish(Serial::new(5), &keys, &limit)
            .expect("a version")
            .into_zone(),
        Judged::Same(_) => panic!("there is no version before"),
    }
}

pub(super) fn only(zone: zone::Zone) -> Arc<zone::Zones> {
    Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones"))
}

fn types(records: &[Record<'_>]) -> Vec<RecordType> {
    records.iter().map(Record::record_type).collect()
}

/// `reply` is a SERVFAIL with no record in a section, no Extended DNS Error and AA clear.
pub(super) fn assert_bare(reply: &Message<'_>, what: &str) {
    assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{what}");
    assert!(!reply.flags.authoritative(), "{what}");
    let sections = [&reply.answers, &reply.authorities, &reply.additionals];
    assert_eq!(sections.map(Vec::len), [0; 3], "{what}");
    let edns = reply.edns.as_ref().expect("an OPT record");
    assert_eq!(edns.options().count(), 0, "{what}");
}

const NAS: &[u8] = b"\x03nas\x04home\x04test\x00";
const NONE: &[u8] = b"\x04none\x04home\x04test\x00";
const TO_NONE: &[u8] = b"\x07to-none\x04home\x04test\x00";
const SUB: &[u8] = b"\x03www\x03sub\x04home\x04test\x00";
const WWW: &[u8] = b"\x03www\x04corp\x07example\x00";

/// A chain that leaves a stub into a signed zone ends in an answer with its signature, or in a denial
/// with its proof. AA stays clear, because the name of the question is under the stub.
#[tokio::test]
async fn a_chain_from_a_stub_ends_in_the_signed_answer_of_the_zone() {
    use RecordType as T;
    let cases = [
        (
            "nas.home.test",
            Rcode::NOERROR,
            vec![T::CNAME, T::A, T::RRSIG],
            vec![],
        ),
        (
            "to-nas.home.test",
            Rcode::NOERROR,
            vec![T::CNAME, T::CNAME, T::RRSIG, T::A, T::RRSIG],
            vec![],
        ),
        (
            "none.home.test",
            Rcode::NXDOMAIN,
            vec![T::CNAME],
            vec![T::SOA, T::RRSIG, T::NSEC, T::RRSIG, T::NSEC, T::RRSIG],
        ),
    ];
    for (target, rcode, answers, authorities) in cases {
        let (server, _) = aliasing(target).await;
        let service = DnsService::new().built_with(Settings {
            stub_rules: vec![unprotected("corp.example")],
            ..with_stubs(server, vec![stub("corp.example")], only(home()))
        });
        let reply = answer_from(&service, &query_with_dnssec(WWW, T::A)).await;
        assert_eq!(reply.rcode(), rcode, "{target}");
        assert_eq!(types(&reply.answers), answers, "{target}");
        assert_eq!(types(&reply.authorities), authorities, "{target}");
        assert!(!reply.flags.authoritative(), "{target}");
        assert!(!reply.flags.authentic_data(), "{target}");
    }
}

/// A zone that cannot prove an answer gives a bare SERVFAIL: to a direct question, behind an alias of
/// its own, and behind an alias of a stub, whose alias is not sent and whose AA state is not taken.
/// Nothing holds the failure, so the zone answers as soon as it can.
#[tokio::test]
async fn an_answer_with_no_proof_is_bare_behind_every_alias() {
    let (server, asked) = aliasing("none.home.test").await;
    let broken = zone::testing::without_chain(home());
    let settings = |zone| Settings {
        stub_rules: vec![unprotected("corp.example")],
        ..with_stubs(server, vec![stub("corp.example")], only(zone))
    };
    let service = DnsService::new().built_with(settings(broken));
    for (qname, what) in [
        (NONE, "asked directly"),
        (TO_NONE, "an alias"),
        (WWW, "a stub"),
    ] {
        for _ in 0..2 {
            let query = query_with_dnssec(qname, RecordType::A);
            assert_bare(&answer_from(&service, &query).await, what);
        }
        // With DO clear no proof is needed.
        let query = query_with_edns(qname, RecordType::A, 1232);
        assert_eq!(
            answer_from(&service, &query).await.rcode(),
            Rcode::NXDOMAIN,
            "{what}"
        );
    }
    assert!(asked.load(Ordering::SeqCst) > 0);
    // The zone gets its chain back, and the next question is not held off.
    service.reload(Revision::new(2), settings(home()));
    for qname in [NONE, TO_NONE, WWW] {
        let reply = answer_from(&service, &query_with_dnssec(qname, RecordType::A)).await;
        assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
        assert!(!reply.answers.is_empty() || qname == NONE);
    }
}

/// The two joins of a chain keep the bare failure as it is, also where the aliases came from a zone of
/// this server, whose chain has AA set.
#[test]
fn a_join_puts_nothing_in_front_of_an_answer_with_no_proof() {
    let unproven = || Answer {
        unproven: true,
        ..Answer::code(Rcode::SERVFAIL)
    };
    let alias = Answer::authoritative(vec![a_record("www.example")]);
    let joined = joined_chain(alias.clone(), unproven());
    assert_eq!((joined.records.len(), joined.authoritative), (0, false));
    let ended = ended_in_zone(unproven(), None, None, true, Source::Recursed);
    assert_eq!((ended.records.len(), ended.authoritative), (0, false));
    assert!(!joined.failed && !ended.failed);
    // Another failure keeps the aliases, which are true.
    let joined = joined_chain(alias, Answer::code(Rcode::SERVFAIL));
    assert_eq!((joined.records.len(), joined.authoritative), (1, true));
}

/// A chase that ends in such a failure holds nothing, so the next query of the alias tries again. The
/// control is the same answer marked as a failure of the network. Break: mark the failure so.
#[tokio::test]
async fn a_proof_that_fails_at_the_end_of_a_chase_is_not_held() {
    let zones = only(zone::testing::without_chain(home()));
    let service = serving(
        Arc::clone(&zones),
        vec![fake_upstream([192, 0, 2, 1]).await],
    );
    let policy = service.inner.policy.load_full();
    let forwarder = Arc::clone(policy.forwarder.as_ref().expect("the ordinary route"));
    let query = query_with_dnssec(NONE, RecordType::A);
    let request = Message::parse(&query).expect("a query");
    let target = Name::from_text("none.home.test").expect("a name");
    let zone = zones.covering(&target).expect("the zone");
    let mut hops = None;
    let turn = service.signed_answer(
        &request,
        zone,
        &target,
        &mut Vec::new(),
        &mut hops,
        true,
        None,
        &policy,
    );
    let Some(crate::signed::Turn::Answer(answer)) = turn else {
        panic!("a signed zone answers");
    };
    assert!(answer.unproven);
    let network = Answer {
        failed: true,
        ..answer.clone()
    };
    for (at, ended, held) in [
        ("one.example", &answer, false),
        ("two.example", &network, true),
    ] {
        let question = Question {
            name: Name::from_text(at).expect("a name"),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let clock = crate::stop::Clock::new();
        let seen = service.inner.flushes.seen();
        service.hold_failed_chase(&forwarder, &question, &policy, (ended, &clock), seen, None);
        let hold = service.held_chase(&forwarder, &question, &policy, None);
        assert_eq!(hold.is_some(), held, "{at}");
    }
}

/// Each failure counts by its reason. The log gets one line a minute at most, and that line names the
/// question only where the query log can hold names.
#[test]
fn a_proof_that_fails_counts_and_warns_once() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    for store_names in [true, false] {
        let mut settings = settings();
        settings.zones = only(zone::testing::without_chain(home()));
        settings.privacy.store_names = store_names;
        let service = DnsService::new().built_with(settings);
        let recorder = PrometheusBuilder::new().build_recorder();
        let (kept, _guard) = crate::capture::logging(tracing::Level::WARN);
        metrics::with_local_recorder(&recorder, || {
            for _ in 0..3 {
                let query = query_with_dnssec(NONE, RecordType::A);
                let reply = runtime.block_on(answer_from(&service, &query));
                assert_bare(&reply, "a direct question");
            }
        });
        let page = recorder.handle().render();
        let line = "dns_zone_proof_failed_total{reason=\"not-signed\"} 3";
        assert!(page.lines().any(|held| held == line), "{page}");
        let text = kept.text();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(
            text.contains("a signed zone cannot prove an answer"),
            "{text}"
        );
        assert!(text.contains("zone=home-test"), "{text}");
        assert_eq!(text.contains("none.home.test"), store_names, "{text}");
    }
    // A reload turns the names off while the resolution waits. The line that it writes then has none.
    let mut settings = settings();
    settings.zones = only(zone::testing::without_chain(home()));
    settings.privacy.store_names = true;
    let service = DnsService::new().built_with(settings.clone());
    let started = service.inner.policy.load_full();
    settings.privacy.store_names = false;
    service.reload(Revision::new(2), settings);
    let query = query_with_dnssec(NONE, RecordType::A);
    let request = Message::parse(&query).expect("a query");
    let target = request.questions[0].name.clone();
    let zone = started.settings.zones.covering(&target).expect("the zone");
    let (kept, _guard) = crate::capture::logging(tracing::Level::WARN);
    let mut aliases = Vec::new();
    let mut hops = None;
    let turn = service.signed_answer(
        &request,
        zone,
        &target,
        &mut aliases,
        &mut hops,
        true,
        None,
        &started,
    );
    let Some(crate::signed::Turn::Answer(answer)) = turn else {
        panic!("a failure");
    };
    assert!(answer.unproven);
    let text = kept.text();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("zone=home-test"), "{text}");
    assert!(!text.contains("none.home.test"), "{text}");
}

/// A client that asks for recursion and gets it takes the route of the name below the cut, with no
/// record of the signed zone. Every other client gets the referral with its proof.
#[tokio::test]
async fn a_delegation_of_a_signed_zone_is_answered_to_a_client_with_recursion() {
    let (upstream, asked) = aliasing("away.example").await;
    let service = serving(only(home()), vec![Upstream::udp([upstream])]);
    let query = query_with_dnssec(SUB, RecordType::CNAME);
    let reply = answer_from(&service, &query).await;
    assert_eq!(types(&reply.answers), [RecordType::CNAME]);
    assert!(reply.authorities.is_empty());
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    let mut query = query;
    query[2] &= !0x01;
    let reply = answer_from(&service, &query).await;
    assert!(reply.answers.is_empty());
    let wanted = [RecordType::NS, RecordType::NSEC, RecordType::RRSIG];
    assert_eq!(types(&reply.authorities), wanted);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// A client outside `query_from` gets the refusal with no record of the signed zone, and a stopped
/// zone its SERVFAIL with no proof.
#[tokio::test]
async fn the_rules_in_front_of_a_signed_zone_stay() {
    let service = DnsService::new().built_with(Settings {
        zones: only(home()),
        zone_query_from: vec![dns_proto::IpNet::parse("198.51.100.0/24").expect("a range")],
        ..settings()
    });
    let query = query_with_dnssec(NAS, RecordType::A);
    let reply = answer_from(&service, &query).await;
    assert_eq!(reply.rcode(), Rcode::REFUSED);
    assert!(reply.answers.is_empty() && reply.authorities.is_empty());

    let stopped = home().stopped_from("a fault of this test".into());
    let service = serving(only(stopped), Vec::new());
    let reply = answer_from(&service, &query).await;
    assert_eq!(reply.rcode(), Rcode::SERVFAIL);
    assert!(reply.answers.is_empty() && reply.authorities.is_empty());
}

/// A blocked name of a signed zone gets the answer of the block, with no signature and no proof. The
/// second blocking test reads the aliases of a signed answer past its signatures.
#[tokio::test]
async fn a_blocked_name_of_a_signed_zone_gets_the_block() {
    let service = blocking(&["nas.home.test"], &[], &[], &[]);
    let settings = Settings {
        zones: only(home()),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    for qname in [NAS, b"\x06to-nas\x04home\x04test\x00"] {
        let reply = answer_from(&service, &query_with_dnssec(qname, RecordType::A)).await;
        assert_eq!(types(&reply.answers), [RecordType::A]);
        assert_eq!(
            reply.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::UNSPECIFIED)
        );
        assert!(reply.authorities.is_empty());
    }
}

/// A request signed by TSIG gets the signed answer whole over TCP. Over UDP, where it does not fit,
/// it gets the question alone with TC.
#[tokio::test]
async fn a_signed_request_gets_the_whole_answer_or_tc() {
    let base = tsig::signing().0;
    let settings = Settings {
        zones: only(home()),
        ..settings_of(&base)
    };
    let service = base.built_with(settings);
    let key = tsig::key(tsig::KEY, tadoru_core::TsigAlgorithm::HmacSha256);
    for transport in [Transport::Tcp, Transport::Udp] {
        let mut query = query_with_dnssec(NONE, RecordType::A);
        // The size that the OPT record offers.
        let size = query.len() - 8;
        query[size..size + 2].copy_from_slice(&512u16.to_be_bytes());
        let asked = tadoru_core::tsig::TsigAsked::sign(&mut query, Arc::clone(&key), tsig::now())
            .expect("a signature");
        let mut out = Vec::new();
        let outcome = service.handle(&query, context(transport), &mut out).await;
        assert_eq!(outcome, Response::Answered);
        let reply = asked
            .check_reply(&out, tsig::now())
            .expect("a signed reply");
        let reply = Message::parse(&reply).expect("a reply");
        let whole = transport == Transport::Tcp;
        assert_eq!(reply.flags.truncated(), !whole);
        assert_eq!(reply.authorities.len(), if whole { 6 } else { 0 });
    }
}

/// A query for EDNS EXPIRE gets it from a signed answer and from a signed denial, and not from a
/// referral, as from a zone with no signature.
#[tokio::test]
async fn a_signed_answer_carries_expire_where_the_query_asked() {
    let service = serving(only(home()), Vec::new());
    for (qname, expires) in [(NAS, true), (NONE, true), (SUB, false)] {
        let mut query = query_with_dnssec(qname, RecordType::A);
        query[2] &= !0x01;
        // The option 9 with no data (RFC 7314 section 2), after the length of the OPT record.
        let length = query.len() - 1;
        query[length] = 4;
        query.extend_from_slice(&[0, 9, 0, 0]);
        let reply = answer_from(&service, &query).await;
        let edns = reply.edns.as_ref().expect("an OPT record");
        let carried: Vec<_> = edns.options().collect();
        let wanted: &[(u16, &[u8])] = match expires {
            true => &[(9, &[0, 9, 58, 128])],
            false => &[],
        };
        assert_eq!(carried, wanted, "{qname:?}");
        assert!(!reply.answers.is_empty() || !reply.authorities.is_empty());
    }
}

/// A record of `owner` with the lifetime of a minute.
/// A wildcard alias of a signed zone that leaves to an upstream takes its proof with it: the
/// authority section holds it beside the data of the upstream, and AD stays clear.
#[tokio::test]
async fn a_wildcard_alias_that_leaves_keeps_its_proof() {
    use RecordType as T;
    let zone = home_of(&format!("{HOME}*.away IN CNAME host.away.example.\n"));
    let address = RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80));
    let upstream = crate::tests::answering_once(vec![lasting("host.away.example", address)]).await;
    let service = serving(only(zone), vec![upstream]);
    let asked = b"\x01x\x04away\x04home\x04test\x00";
    let reply = answer_from(&service, &query_with_dnssec(asked, T::A)).await;
    assert_eq!(types(&reply.answers), [T::CNAME, T::RRSIG, T::A]);
    assert_eq!(types(&reply.authorities), [T::NSEC, T::RRSIG]);
    assert!(!reply.flags.authentic_data());
}

fn lasting(owner: &str, rdata: RData<'static>) -> Record<'static> {
    let ttl = Ttl::new(60).expect("a TTL");
    Record::new(
        Name::from_text(owner).expect("a name"),
        Class::IN,
        ttl,
        rdata,
    )
}

fn denial(owner: &str, next: &str) -> Record<'static> {
    let next_domain_name = Name::from_text(next).expect("a name");
    let type_bit_maps = dns_proto::TypeBitmap::from_types(&[RecordType::A]);
    lasting(
        owner,
        RData::Nsec(dns_proto::Nsec {
            next_domain_name,
            type_bit_maps,
        }),
    )
}

/// An answer with a Secure verdict, an alias of `x.home.test` and the proof of that alias.
fn with_hop(judged: bool, authorities: Vec<Record<'static>>) -> Answer<'static> {
    let target = Name::from_text("nas.home.test").expect("a name");
    let mut hops = tadoru_core::hops::HopProofs::default();
    let set = tadoru_core::RecordSet::new(vec![denial("a.home.test", "z.home.test")]);
    hops.push(tadoru_core::hops::HopProof {
        owner: Name::from_text("x.home.test").expect("a name"),
        class: Class::IN,
        covered: RecordType::CNAME,
        judged,
        sets: tadoru_core::Evidence::new(vec![set.expect("a set")], Vec::new()).expect("evidence"),
        read: std::time::Instant::now(),
    });
    let mut answer = Answer::authoritative(vec![
        lasting("x.home.test", RData::Cname(target)),
        lasting("nas.home.test", RData::A(std::net::Ipv4Addr::LOCALHOST)),
    ]);
    answer.authorities = authorities;
    answer.verdict = Some(resolver::Verdict {
        validation: tadoru_core::Validation::Secure,
        sets: Vec::new(),
    });
    answer.hops = Some(Box::new(hops));
    answer
}

/// The records of the reply of an upstream for `asked`, an alias that a wildcard of `zone` made to
/// `target`: the alias with its signature, and the NSEC record that shows `asked` is not there.
fn wildcard_alias(asked: &str, target: &str, zone: &str) -> Vec<Record<'static>> {
    let name = |text: &str| Name::from_text(text).expect("a name");
    let labels = |owner: &str| u8::try_from(name(owner).label_count()).expect("a count");
    let signature = |owner: &str, covered: RecordType, count: u8| {
        let rrsig = dns_proto::Rrsig::new(
            covered,
            dns_proto::Algorithm::ED25519,
            count,
            60,
            2,
            1,
            7,
            name(zone),
            vec![1; 64],
        );
        lasting(owner, RData::Rrsig(rrsig))
    };
    // The alias has one label more than `*` stands for, and the NSEC record is at `*`.
    let closest = labels(asked) - 1;
    let wildcard = format!("*.{}", name(asked).rightmost(usize::from(closest)));
    vec![
        lasting(asked, RData::Cname(name(target))),
        signature(asked, RecordType::CNAME, closest),
        denial(&wildcard, &format!("zz.{zone}")),
        signature(&wildcard, RecordType::NSEC, closest),
    ]
}

/// The owners of the NSEC records of `reply`.
fn denial_owners(reply: &Message<'_>) -> Vec<String> {
    reply
        .authorities
        .iter()
        .filter(|record| record.record_type() == RecordType::NSEC)
        .map(|record| record.name.to_string())
        .collect()
}

/// An alias of a wildcard of an upstream keeps its proof where the chain goes on to a zone here or to
/// another route, and each proof of the chain stays. A client with DO clear gets none, and AD stays
/// clear.
#[tokio::test]
async fn an_alias_of_an_upstream_wildcard_keeps_its_proof_across_routes() {
    use RecordType as T;
    let first = wildcard_alias("x.w.up.test", "y.w.other.test", "up.test");
    let second = wildcard_alias("y.w.other.test", "z.w.third.test", "other.test");
    let mut third = wildcard_alias("z.w.third.test", "t.third.test", "third.test");
    third.insert(
        2,
        lasting(
            "t.third.test",
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
        ),
    );
    let mut forwards = Vec::new();
    for (suffix, asked, records) in [
        ("up.test", "x.w.up.test.", first),
        ("other.test", "y.w.other.test.", second),
        ("third.test", "z.w.third.test.", third),
    ] {
        let mut table = std::collections::HashMap::new();
        table.insert((asked.to_owned(), T::A), records);
        let (upstream, _) = crate::tests::scripted_denying(table, Vec::new()).await;
        forwards.push(crate::tests::forward_to(suffix, upstream));
    }
    let service = crate::tests::forwarding_suffixes(only(home()), forwards, Vec::new());
    let asked = b"\x01x\x01w\x02up\x04test\x00";
    for _ in 0..2 {
        let reply = answer_from(&service, &query_with_dnssec(asked, T::A)).await;
        assert_eq!(
            types(&reply.answers),
            [
                T::CNAME,
                T::RRSIG,
                T::CNAME,
                T::RRSIG,
                T::CNAME,
                T::RRSIG,
                T::A
            ],
            "{:?}",
            reply.rcode()
        );
        // The end of the chain holds its authority section, and the proofs of the aliases before
        // it come behind, in the order of the chain.
        assert_eq!(
            denial_owners(&reply),
            ["*.w.third.test.", "*.w.up.test.", "*.w.other.test."]
        );
        assert!(!reply.flags.authentic_data());
        let reply = answer_from(&service, &query_for(asked, T::A)).await;
        assert!(denial_owners(&reply).is_empty());
    }
}

/// The walk of a stub keeps the proof of its alias where the chain leaves for a zone here, and a
/// reply from the cache holds it too.
// The walk reaches its server through a hook that a build without debug assertions does not hold.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_alias_of_a_stub_wildcard_keeps_its_proof_into_a_zone_here() {
    use RecordType as T;
    // The walk of the stub follows the first alias itself, and the second one leaves the stub.
    let first = wildcard_alias("x.w.up.test", "y.v.up.test", "up.test");
    let second = wildcard_alias("y.v.up.test", "nas.home.test", "up.test");
    let (server, _) = crate::tests::stub_route::answering(move |query, reply| {
        let records = match query.questions[0].name.to_string().starts_with("x.") {
            true => &first,
            false => &second,
        };
        reply.answers = records[..2].to_vec();
        reply.authorities = records[2..].to_vec();
    })
    .await;
    let service = DnsService::new().built_with(crate::tests::stub_route::with_stubs(
        server,
        vec![crate::tests::stub_route::stub("up.test")],
        only(home()),
    ));
    let asked = b"\x01x\x01w\x02up\x04test\x00";
    for _ in 0..2 {
        let reply = answer_from(&service, &query_with_dnssec(asked, T::A)).await;
        assert_eq!(
            types(&reply.answers),
            [T::CNAME, T::RRSIG, T::CNAME, T::RRSIG, T::A, T::RRSIG],
            "{:?}",
            reply.rcode()
        );
        assert_eq!(denial_owners(&reply), ["*.w.up.test.", "*.v.up.test."]);
        assert!(!reply.flags.authentic_data());
        let reply = answer_from(&service, &query_for(asked, T::A)).await;
        assert!(denial_owners(&reply).is_empty());
    }
}

/// A chain of a stub that leaves for a name that nobody answers is SERVFAIL, and no proof of the
/// stub stays in it.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_failed_crossing_of_a_stub_holds_no_proof() {
    use RecordType as T;
    let records = wildcard_alias("x.w.up.test", "www.example.net", "up.test");
    let (server, _) = crate::tests::stub_route::answering(move |_, reply| {
        reply.answers = records[..2].to_vec();
        reply.authorities = records[2..].to_vec();
    })
    .await;
    let service = DnsService::new().built_with(crate::tests::stub_route::with_stubs(
        server,
        vec![crate::tests::stub_route::stub("up.test")],
        Arc::default(),
    ));
    let asked = b"\x01x\x01w\x02up\x04test\x00";
    let reply = answer_from(&service, &query_with_dnssec(asked, T::A)).await;
    assert_eq!(reply.rcode(), Rcode::SERVFAIL);
    assert!(reply.authorities.is_empty(), "{:?}", reply.authorities);
    assert!(!reply.flags.authentic_data());
    let edns = reply.edns.as_ref().expect("an OPT record");
    let codes: Vec<u16> = (edns.extended_errors())
        .map(|error| error.expect("an error").code().value())
        .collect();
    assert_eq!(codes, [22]);
}

/// A chain that a stub cuts at a stub inside it, which has no servers yet, holds nothing of the
/// authority section of the first stub.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_cut_at_a_stub_with_no_servers_holds_no_authority_section() {
    use RecordType as T;
    let mut records = wildcard_alias("x.w.up.test", "a.child.up.test", "up.test");
    records.insert(
        2,
        lasting(
            "a.child.up.test",
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
        ),
    );
    let (server, _) = crate::tests::stub_route::answering(move |_, reply| {
        reply.answers = records[..3].to_vec();
        reply.authorities = records[3..].to_vec();
    })
    .await;
    let child = zone::StubZone::new(
        zone::ZoneId::new("child-up-test").expect("an id"),
        Name::from_text("child.up.test").expect("a name"),
        true,
        zone::StubSource::Learned {
            primaries: vec![server],
        },
    )
    .expect("a stub zone");
    let service = DnsService::new().built_with(crate::tests::stub_route::with_stubs(
        server,
        vec![crate::tests::stub_route::stub("up.test"), child],
        Arc::default(),
    ));
    let asked = b"\x01x\x01w\x02up\x04test\x00";
    let reply = answer_from(&service, &query_with_dnssec(asked, T::A)).await;
    assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{:?}", reply.answers);
    assert!(reply.authorities.is_empty(), "{:?}", reply.authorities);
}

/// The proofs of the aliases behind the end of a chain come in the order of the chain, where a zone
/// here stands in its middle, after an upstream or a stub.
#[tokio::test]
async fn the_proofs_of_a_chain_keep_its_order_across_a_zone_here() {
    use RecordType as T;
    let zone = home_of(&format!("{HOME}*.w IN CNAME x.w.up.test.\n"));
    let first = wildcard_alias("x.w.up.test", "y.w.other.test", "up.test");
    let mut second = wildcard_alias("y.w.other.test", "t.other.test", "other.test");
    second.insert(
        2,
        lasting(
            "t.other.test",
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
        ),
    );
    let mut forwards = Vec::new();
    for (suffix, asked, records) in [
        ("up.test", "x.w.up.test.", first),
        ("other.test", "y.w.other.test.", second),
    ] {
        let mut table = std::collections::HashMap::new();
        table.insert((asked.to_owned(), T::A), records);
        let (upstream, _) = crate::tests::scripted_denying(table, Vec::new()).await;
        forwards.push(crate::tests::forward_to(suffix, upstream));
    }
    let service = crate::tests::forwarding_suffixes(only(zone), forwards, Vec::new());
    let asked = b"\x01x\x01w\x04home\x04test\x00";
    let reply = answer_from(&service, &query_with_dnssec(asked, T::A)).await;
    let owners = denial_owners(&reply);
    assert_eq!(owners.len(), 3, "{owners:?} {:?}", reply.answers);
    assert_eq!(owners[0], "*.w.other.test.");
    assert!(owners[1].ends_with("home.test."), "{owners:?}");
    assert_eq!(owners[2], "*.w.up.test.");
}

/// A chain of a stub goes on into a zone here: the proof of the alias of the stub stands before the
/// proof of the alias of the zone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_proof_of_a_stub_stands_before_that_of_a_zone_behind_it() {
    use RecordType as T;
    let zone = home_of(&format!("{HOME}*.w IN CNAME nas\n"));
    let records = wildcard_alias("x.w.up.test", "y.w.home.test", "up.test");
    let (server, _) = crate::tests::stub_route::answering(move |_, reply| {
        reply.answers = records[..2].to_vec();
        reply.authorities = records[2..].to_vec();
    })
    .await;
    let service = DnsService::new().built_with(crate::tests::stub_route::with_stubs(
        server,
        vec![crate::tests::stub_route::stub("up.test")],
        only(zone),
    ));
    let asked = b"\x01x\x01w\x02up\x04test\x00";
    let reply = answer_from(&service, &query_with_dnssec(asked, T::A)).await;
    let owners = denial_owners(&reply);
    assert_eq!(owners.len(), 2, "{owners:?} {:?}", reply.answers);
    assert_eq!(owners[0], "*.w.up.test.");
    assert!(owners[1].ends_with("home.test."), "{owners:?}");
}

/// The proof of a wildcard alias of a stub stays where the name that it leaves for is blocked, and
/// no query for that name goes out.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_alias_into_a_blocked_name_keeps_its_proof() {
    use RecordType as T;
    // A name of a list, and the canary name of Firefox, which a rule of its own answers with
    // NXDOMAIN.
    for target in ["ads.other.test", "use-application-dns.net"] {
        let records = wildcard_alias("x.w.up.test", target, "up.test");
        let (server, _) = crate::tests::stub_route::answering(move |_, reply| {
            reply.answers = records[..2].to_vec();
            reply.authorities = records[2..].to_vec();
        })
        .await;
        let (upstream, heard) =
            crate::tests::scripted_denying(std::collections::HashMap::new(), Vec::new()).await;
        let service = crate::tests::blocking(&["ads.other.test"], &[], &[], &[]);
        let base = crate::tests::settings_of(&service);
        let stubs = vec![crate::tests::stub_route::stub("up.test")];
        let settings = crate::Settings {
            blocking: base.blocking,
            groups: base.groups,
            forwarding: crate::Forwarding::to(vec![crate::Upstream::udp([upstream])]),
            ..crate::tests::stub_route::with_stubs(server, stubs, only(home()))
        };
        let service = service.built_with(settings);
        let asked = b"\x01x\x01w\x02up\x04test\x00";
        let reply = answer_from(&service, &query_with_dnssec(asked, T::A)).await;
        assert!(
            heard.lock().unwrap().is_empty(),
            "the blocked name went out"
        );
        assert_eq!(
            reply.answers[0].record_type(),
            T::CNAME,
            "{:?}",
            reply.rcode()
        );
        assert_eq!(denial_owners(&reply), ["*.w.up.test."]);
        if target == "use-application-dns.net" {
            assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
            assert_eq!(types(&reply.answers), [T::CNAME, T::RRSIG]);
            assert_eq!(types(&reply.authorities), [T::NSEC, T::RRSIG]);
        }
    }
}

/// Where a zone changes between two hops, the reply would hold two versions of one NSEC set, so it
/// is SERVFAIL. A client with DO clear gets the chain, which holds no proof.
#[tokio::test]
async fn two_versions_of_the_proof_of_an_alias_are_no_answer() {
    use RecordType as T;
    let first = wildcard_alias("x.w.up.test", "y.w.up.test", "up.test");
    let mut second = wildcard_alias("y.w.up.test", "t.y.w.up.test", "up.test");
    second[2] = denial("*.w.up.test", "zzz.up.test");
    second.insert(
        2,
        lasting(
            "t.y.w.up.test",
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
        ),
    );
    let mut table = std::collections::HashMap::new();
    table.insert(("x.w.up.test.".to_owned(), T::A), first);
    let (one, _) = crate::tests::scripted_denying(table, Vec::new()).await;
    let mut table = std::collections::HashMap::new();
    table.insert(("y.w.up.test.".to_owned(), T::A), second);
    let (other, _) = crate::tests::scripted_denying(table, Vec::new()).await;
    let forwards = vec![
        crate::tests::forward_to("x.w.up.test", one),
        crate::tests::forward_to("y.w.up.test", other),
    ];
    let service = crate::tests::forwarding_suffixes(only(home()), forwards, Vec::new());
    let asked = b"\x01x\x01w\x02up\x04test\x00";
    let reply = answer_from(&service, &query_with_dnssec(asked, T::A)).await;
    assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{:?}", reply.authorities);
    let reply = answer_from(&service, &query_for(asked, T::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(types(&reply.answers), [T::CNAME, T::CNAME, T::A]);
}

/// The proof of an alias counts its time to live from when its reply was read, so each wait of the
/// answer comes off. Where the authority section holds the same record with another signature, the
/// signature that validation checked goes out in its place.
#[test]
fn the_proof_of_an_alias_loses_its_wait_and_keeps_its_checked_signature() {
    let service = DnsService::new();
    let policy = service.inner.policy.load_full();
    let question = Question {
        name: Name::from_text("x.home.test").expect("a name"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let reply = |answer| {
        let asked = crate::reply::Asked {
            dnssec_ok: true,
            checking_disabled: false,
            authentic_data: true,
        };
        let clock = crate::stop::Clock::new();
        crate::reply::written(answer, Some(&question), asked, &policy, &clock)
    };
    let mut waited = with_hop(true, Vec::new());
    let read = Instant::now().checked_sub(Duration::from_secs(20));
    let read = read.expect("an earlier moment");
    waited.hops.as_mut().expect("the proofs").read_by(read);
    let (answer, ad) = reply(waited);
    assert!((39..=40).contains(&answer.authorities[0].ttl.seconds()));
    assert!(ad);

    let owner = "a.home.test";
    let signature = |byte: u8| {
        let rrsig = dns_proto::Rrsig::new(
            RecordType::NSEC,
            dns_proto::Algorithm::ED25519,
            3,
            60,
            2,
            1,
            7,
            Name::from_text("home.test").expect("a name"),
            vec![byte; 64],
        );
        lasting(owner, RData::Rrsig(rrsig))
    };
    let mut other = vec![denial(owner, "z.home.test"), signature(9)];
    for record in &mut other {
        record.ttl = Ttl::new(7).expect("a TTL");
    }
    let mut negative = with_hop(true, other);
    negative.records.truncate(1);
    negative.rcode = Rcode::NXDOMAIN;
    let set = tadoru_core::RecordSet::new(vec![denial(owner, "z.home.test")]).expect("a set");
    let set = set.with_signatures(vec![signature(1)]).expect("signatures");
    let mut hops = tadoru_core::hops::HopProofs::default();
    hops.push(tadoru_core::hops::HopProof {
        owner: Name::from_text("x.home.test").expect("a name"),
        class: Class::IN,
        covered: RecordType::CNAME,
        judged: true,
        sets: tadoru_core::Evidence::new(vec![set], Vec::new()).expect("evidence"),
        read: Instant::now(),
    });
    negative.hops = Some(Box::new(hops));
    let (answer, _) = reply(negative);
    assert_eq!(
        answer.authorities,
        [denial(owner, "z.home.test"), signature(1)]
    );
    assert_eq!(answer.authorities[1].ttl.seconds(), 60);
}

/// The choice of the chase takes the place of the proof of its step, so the proofs keep the order
/// of the chain: a Secure alias before an Insecure one. A Secure alias for which the chase chose
/// none keeps none.
#[test]
fn the_choice_of_the_chase_keeps_the_order_of_the_chain() {
    let name = |text: &str| Name::from_text(text).expect("a name");
    let proof_of = |sets: &str| {
        let set = tadoru_core::RecordSet::new(vec![denial(sets, "z.home.test")]).expect("a set");
        tadoru_core::Evidence::new(vec![set], Vec::new()).expect("evidence")
    };
    let mut steps = tadoru_core::hops::HopProofs::default();
    for (owner, sets) in [
        ("x.home.test", "xstep.home.test"),
        ("y.home.test", "ystep.home.test"),
        ("z.home.test", "zstep.home.test"),
    ] {
        steps.push(tadoru_core::hops::HopProof {
            owner: name(owner),
            class: Class::IN,
            covered: RecordType::CNAME,
            judged: false,
            sets: proof_of(sets),
            read: Instant::now(),
        });
    }
    let secure = |owner: &str, proof| resolver::Judged {
        owner: name(owner),
        class: Class::IN,
        rtype: Some(RecordType::CNAME),
        validation: tadoru_core::Validation::Secure,
        ttl: None,
        negative: None,
        proof,
        spans: None,
        by: None,
    };
    let verdict = resolver::Verdict::of(vec![
        secure("x.home.test", proof_of("xchosen.home.test")),
        secure("z.home.test", tadoru_core::Evidence::default()),
    ]);
    let query = Message::query(
        0,
        dns_proto::Opcode::QUERY,
        dns_proto::Question {
            name: name("x.home.test"),
            qtype: RecordType::A,
            qclass: Class::IN,
        },
    );
    let mut reply = Message::response_to(&query, 0).into_owned();
    reply.answers = wildcard_alias("x.home.test", "y.home.test", "home.test")[..2].to_vec();
    let hops =
        crate::answer::walked_hops(Some(Box::new(steps)), &reply, Some(&verdict), true, None)
            .expect("the proofs");
    let owners: Vec<String> = (hops.additions(&[]).expect("no clash").records)
        .iter()
        .map(|record| record.name.to_string())
        .collect();
    assert_eq!(owners, ["xchosen.home.test.", "ystep.home.test."]);
}

/// A set that the validator found Secure takes the proof that the validator chose, and none where
/// it chose none: the proof that nobody judged stays out of the cache.
#[test]
fn a_secure_set_takes_no_proof_that_nobody_judged() {
    let name = |text: &str| Name::from_text(text).expect("a name");
    let alias = wildcard_alias("x.home.test", "y.home.test", "home.test")[..2].to_vec();
    let set = tadoru_core::RecordSet::new(alias[..1].to_vec()).expect("a set");
    let unjudged = tadoru_core::RecordSet::new(vec![denial("a.home.test", "z.home.test")]);
    let mut proofs = tadoru_core::hops::HopProofs::default();
    proofs.push(tadoru_core::hops::HopProof {
        owner: name("x.home.test"),
        class: Class::IN,
        covered: RecordType::CNAME,
        judged: false,
        sets: tadoru_core::Evidence::new(vec![unjudged.expect("a set")], Vec::new())
            .expect("evidence"),
        read: Instant::now(),
    });
    for validation in [
        tadoru_core::Validation::Secure,
        tadoru_core::Validation::Insecure(tadoru_core::Unsigned::OptOut),
    ] {
        let mut answer = Answer::authoritative(alias.clone());
        answer.verdict = Some(resolver::Verdict::of(vec![resolver::Judged {
            owner: name("x.home.test"),
            class: Class::IN,
            rtype: Some(RecordType::CNAME),
            validation,
            ttl: None,
            negative: None,
            proof: tadoru_core::Evidence::default(),
            spans: None,
            by: None,
        }]));
        let kept = answer
            .kept(set.name(), set.class(), Some(set.rtype()), false)
            .expect("kept");
        let stored = answer.proved(&set, kept, Some(&proofs));
        assert_eq!(
            stored.0.proof().is_none(),
            validation == tadoru_core::Validation::Secure,
            "{validation:?}"
        );
    }
}

/// A join of two parts of a chain holds the proofs of both.
#[test]
fn a_join_holds_the_proofs_of_both_parts() {
    let mut chased = with_hop(true, Vec::new());
    let mut other = tadoru_core::hops::HopProofs::default();
    let set = tadoru_core::RecordSet::new(vec![denial("b.other.test", "c.other.test")]);
    other.push(tadoru_core::hops::HopProof {
        owner: Name::from_text("y.other.test").expect("a name"),
        class: Class::IN,
        covered: RecordType::CNAME,
        judged: true,
        sets: tadoru_core::Evidence::new(vec![set.expect("a set")], Vec::new()).expect("evidence"),
        read: std::time::Instant::now(),
    });
    chased.hops = Some(Box::new(other));
    let plain = || Answer::authoritative(Vec::new());
    let count = |joined: Answer<'static>| {
        let hops = joined.hops.expect("the proofs");
        hops.additions(&[]).expect("no clash").records.len()
    };
    let both = crate::chase::joined_chain(with_hop(true, Vec::new()), chased.clone());
    assert_eq!(count(both), 2);
    assert_eq!(count(crate::chase::joined_chain(plain(), chased)), 1);
    let held = crate::chase::joined_chain(with_hop(true, Vec::new()), plain());
    assert_eq!(count(held), 1);
}

/// The reply gets the proof of an alias that it holds, only for a client with DO. AD says each record
/// is authentic, so a proof that nobody judged clears it. Where the answer holds another version of
/// the set, the reply is SERVFAIL. A SERVFAIL gets no proof.
#[test]
fn the_reply_takes_the_proof_of_an_alias() {
    let service = DnsService::new();
    let policy = service.inner.policy.load_full();
    let question = Question {
        name: Name::from_text("x.home.test").expect("a name"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let reply = |answer, dnssec_ok| {
        let asked = crate::reply::Asked {
            dnssec_ok,
            checking_disabled: false,
            authentic_data: true,
        };
        let clock = crate::stop::Clock::new();
        crate::reply::written(answer, Some(&question), asked, &policy, &clock)
    };
    for (judged, authentic) in [(true, true), (false, false)] {
        let (answer, ad) = reply(with_hop(judged, Vec::new()), true);
        assert_eq!(types(&answer.authorities), [RecordType::NSEC], "{judged}");
        assert_eq!(ad, authentic, "{judged}");
    }
    let (answer, _) = reply(with_hop(true, Vec::new()), false);
    assert!(answer.authorities.is_empty());

    let mut gone = with_hop(false, Vec::new());
    gone.records.clear();
    let (answer, _) = reply(gone, true);
    assert!(answer.authorities.is_empty());

    let mut failed = with_hop(true, Vec::new());
    failed.rcode = Rcode::SERVFAIL;
    let (answer, ad) = reply(failed, true);
    assert_eq!((answer.authorities.len(), ad), (0, false));

    let other = denial("a.home.test", "b.home.test");
    let soa = with_hop(true, vec![other]);
    let mut negative = soa;
    negative.records.truncate(1);
    negative.rcode = Rcode::NXDOMAIN;
    let (answer, ad) = reply(negative, true);
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert!(!answer.authoritative && !ad);
    assert!(answer.records.is_empty() && answer.authorities.is_empty());
    assert!(matches!(
        answer.note.as_deref(),
        Some(crate::answer::Note::TwoVersions(_))
    ));
}

/// The signature of a set in the additional section goes where its set goes: a rule that blocks the
/// address of a name takes its signature too.
#[test]
fn a_blocked_address_takes_its_signature_with_it() {
    let service = crate::tests::blocking(&["ai.home.test"], &[], &[], &[]);
    let policy = service.inner.policy.load_full();
    let address = |name: &'static str| lasting(name, RData::A(std::net::Ipv4Addr::LOCALHOST));
    let signature = |name: &'static str| {
        lasting(
            name,
            RData::Rrsig(dns_proto::Rrsig::new(
                RecordType::A,
                Algorithm::ED25519,
                3,
                60,
                2,
                1,
                7,
                Name::from_text("home.test").expect("a name"),
                vec![1; 64],
            )),
        )
    };
    let kept = vec![address("nas.home.test"), signature("nas.home.test")];
    let mut answer = Answer::authoritative(Vec::new());
    answer.additionals = vec![address("ai.home.test"), signature("ai.home.test")];
    answer.additionals.extend(kept.clone());
    let group = policy.settings.group_of(tadoru_core::ClientId::FALLBACK);
    let held = service.inner.sources.load_full();
    let answer = crate::policy::without_blocked_additionals(answer, group, &policy, &held);
    assert_eq!(answer.additionals, kept);
}

/// A pattern that names a type blocks the address of a name, and its signature goes with it.
#[test]
fn a_blocked_type_takes_its_signature_with_it() {
    let service = DnsService::new();
    let policy = service.inner.policy.load_full();
    let kids = tadoru_core::GroupName::new("kids").expect("a name");
    let mut only = crate::tests::rule(r"^ai\.home\.test$", blocklist::Action::Block);
    only.qtype = Some(vec![RecordType::A]);
    let group = Group {
        patterns: crate::tests::patterns_of(&[only], &kids),
        name: kids,
        ..Group::default()
    };
    let address = lasting("ai.home.test", RData::A(std::net::Ipv4Addr::LOCALHOST));
    let signature = lasting(
        "ai.home.test",
        RData::Rrsig(dns_proto::Rrsig::new(
            RecordType::A,
            Algorithm::ED25519,
            3,
            60,
            2,
            1,
            7,
            Name::from_text("home.test").expect("a name"),
            vec![1; 64],
        )),
    );
    let mut answer = Answer::authoritative(Vec::new());
    answer.additionals = vec![address, signature];
    let held = service.inner.sources.load_full();
    let answer = crate::policy::without_blocked_additionals(answer, &group, &policy, &held);
    assert!(answer.additionals.is_empty(), "{:?}", answer.additionals);
}

/// Two versions of one set count as each other proof that fails.
#[test]
fn two_versions_of_one_set_count_as_a_proof_that_fails() {
    let service = serving(only(home()), Vec::new());
    let policy = service.inner.policy.load_full();
    let question = Question {
        name: Name::from_text("x.home.test").expect("a name"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let recorder = PrometheusBuilder::new().build_recorder();
    metrics::with_local_recorder(&recorder, || {
        // A clash between replies of upstreams names a signer that is no zone here.
        let other = Name::from_text("up.home.test").expect("a name");
        service.two_versions(&other, &question, &policy);
        let apex = Name::from_text("home.test").expect("a name");
        service.two_versions(&apex, &question, &policy);
    });
    let page = recorder.handle().render();
    let line = "dns_zone_proof_failed_total{reason=\"two-versions\"} 1";
    assert!(page.lines().any(|held| held == line), "{page}");
}
