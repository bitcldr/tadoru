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
    let id = zone::ZoneId::new("home-test").expect("an id");
    let apex = Name::from_text("home.test").expect("a name");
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
        let apex = Name::from_text("home.test").expect("a name");
        service.two_versions(&apex, &question, &policy);
    });
    let page = recorder.handle().render();
    let line = "dns_zone_proof_failed_total{reason=\"two-versions\"} 1";
    assert!(page.lines().any(|held| held == line), "{page}");
}
