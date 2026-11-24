use super::*;

/// A signed root and a signed `example` behind one upstream, with the SOA set of `example`
/// as `soa` gives it. The service forwards there and validates.
async fn probed(
    soa: impl FnOnce(&resolver::testing::Signed) -> Vec<Record<'static>>,
) -> (Upstream, Arc<resolver::Validator>) {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut table = std::collections::HashMap::new();
    table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
    table.insert(
        ("example.".to_string(), RecordType::DS),
        root.sign(vec![example.ds()]),
    );
    table.insert(
        ("example.".to_string(), RecordType::DNSKEY),
        example.key_set(),
    );
    table.insert(("example.".to_string(), RecordType::SOA), soa(&example));
    let (upstream, _) = scripted_upstream(table).await;
    (upstream, validating(root.anchor()))
}

fn soa() -> Record<'static> {
    Record::new(
        Name::from_text("example").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: Name::from_text("ns.example").unwrap(),
            rname: Name::from_text("admin.example").unwrap(),
            serial: dns_proto::Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        }),
    )
}

fn signed(example: &resolver::testing::Signed) -> Vec<Record<'static>> {
    example.sign(vec![soa()])
}

/// A signed SOA set whose record the signature does not cover.
fn tampered(example: &resolver::testing::Signed) -> Vec<Record<'static>> {
    let mut signed = example.sign(vec![soa()]);
    if let RData::Soa(soa) = &mut signed[0].rdata {
        soa.serial = dns_proto::Serial::new(2);
    }
    signed
}

fn service(upstream: Upstream, validator: Arc<resolver::Validator>) -> DnsService {
    DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        dnssec: Some(validator),
        ..settings()
    })
}

fn example() -> Name<'static> {
    Name::from_text("example").unwrap()
}

/// A chain that validates again is Fixed, and a broken one is Broken.
#[tokio::test]
async fn a_probe_reads_the_state_of_the_chain() {
    let (upstream, validator) = probed(signed).await;
    assert_eq!(
        service(upstream, validator).probe(&example()).await,
        Probed::Fixed
    );
    let (upstream, validator) = probed(tampered).await;
    assert_eq!(
        service(upstream, validator).probe(&example()).await,
        Probed::Broken
    );
}

/// The entry the probe asks about does not decide it. Under an entry for `example`, a
/// broken chain is still Broken, and the list stays as it was.
#[tokio::test]
async fn a_probe_ignores_the_negative_anchors() {
    let (upstream, validator) = probed(tampered).await;
    let entries = Arc::new(tadoru_core::NegativeAnchors::new(vec![
        tadoru_core::NegativeAnchor::new(
            example(),
            std::time::SystemTime::now() + Duration::from_secs(3_600),
            None,
            true,
        ),
    ]));
    validator.negative.store(Arc::clone(&entries));
    let service = service(upstream, Arc::clone(&validator));
    assert_eq!(service.probe(&example()).await, Probed::Broken);
    assert_eq!(*validator.negative.load_full(), *entries);
}

/// A Bogus link that an earlier probe stored does not decide the next one. The probe drops
/// the links at and below the suffix first.
#[tokio::test]
async fn a_probe_does_not_read_the_failure_of_the_last_one() {
    let root = resolver::testing::Signed::around_now(".");
    let example_zone = resolver::testing::Signed::around_now("example");
    let broken = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let upstream = {
        let broken = Arc::clone(&broken);
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let keys = root.key_set();
        let ds = root.sign(vec![example_zone.ds()]);
        let wrong = resolver::testing::Signed::around_now("example").key_set();
        let right = example_zone.key_set();
        let soa = signed(&example_zone);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                if crate::not_a_query(&buffer[..len]) {
                    continue;
                }
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                let question = &query.questions[0];
                let name = question.name.to_string().to_lowercase();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.answers = match (name.as_str(), question.qtype) {
                    (".", RecordType::DNSKEY) => keys.clone(),
                    ("example.", RecordType::DS) => ds.clone(),
                    // Keys that the DS matches none of, until the test repairs them.
                    ("example.", RecordType::DNSKEY) if broken.load(Ordering::SeqCst) => {
                        wrong.clone()
                    }
                    ("example.", RecordType::DNSKEY) => right.clone(),
                    ("example.", RecordType::SOA) => soa.clone(),
                    _ => Vec::new(),
                };
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        Upstream::udp([local])
    };
    let service = service(upstream, validating(root.anchor()));
    assert_eq!(service.probe(&example()).await, Probed::Broken);
    broken.store(false, Ordering::SeqCst);
    assert_eq!(service.probe(&example()).await, Probed::Fixed);
}

/// Under a forward with `dnssec = "insecure"`, the probe validates with the validator of
/// the ordinary route. An entry below such a forward lifts on a proof, never on the policy.
#[tokio::test]
async fn an_insecure_forward_is_probed_with_the_ordinary_validator() {
    let (upstream, validator) = probed(tampered).await;
    let socket = socket_at(&upstream.addresses()[0]);
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            example(),
            tadoru_core::Forwarder::Plain(socket),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            true,
        )]),
        dnssec: Some(validator),
        ..settings()
    });
    assert_eq!(service.probe(&example()).await, Probed::Broken);
}

/// With no validator on the route, nothing is asked.
#[tokio::test]
async fn a_route_that_does_not_validate_is_skipped() {
    let (upstream, _) = probed(signed).await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        ..settings()
    });
    assert_eq!(service.probe(&example()).await, Probed::Skipped);
}

/// Each probe is counted once, under the word of its outcome. An upstream that gives no
/// reply is `failed`, and a service with no upstream is `skipped`.
#[test]
fn each_outcome_is_counted_under_its_word() {
    let tally = super::browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let (upstream, validator) = probed(signed).await;
            let fixed = service(upstream, validator).probe(&example()).await;
            assert_eq!(fixed, Probed::Fixed);
            let (upstream, validator) = probed(tampered).await;
            let broken = service(upstream, validator).probe(&example()).await;
            assert_eq!(broken, Probed::Broken);
            // Nothing listens there. The client carries a short timeout, or the probe
            // waits the default on a host that drops the reply that the port is closed.
            let silent = Upstream::udp(["127.0.0.1:1".parse().expect("an address")]);
            let (_, validator) = probed(signed).await;
            let failed = DnsService::new()
                .built_with(Settings {
                    forwarding: Forwarding {
                        resolution: Resolution::new(
                            resolver::UpstreamClient::new()
                                .with_timeout(Duration::from_millis(100)),
                            resolver::RetryPolicy {
                                deadline: Duration::from_millis(300),
                                max_retries: 0,
                                ..resolver::RetryPolicy::default()
                            },
                        ),
                        ..Forwarding::to(vec![silent])
                    },
                    dnssec: Some(validator),
                    ..settings()
                })
                .probe(&example())
                .await;
            assert_eq!(failed, Probed::Failed);
            assert_eq!(DnsService::new().probe(&example()).await, Probed::Skipped);
        });
    });
    for word in ["fixed", "broken", "failed", "skipped"] {
        let count = tally.of(telemetry::NTA_PROBES, Some(("outcome", word)));
        assert_eq!(count, 1, "{word}");
    }
}

/// One Bogus reply keeps the entry, whatever the others say. An Indeterminate reply keeps
/// it too, and so does no reply at all. A server with no reply beside one that validates
/// does not keep it. No state at all means that nothing was asked.
#[test]
fn the_outcome_needs_every_reply() {
    use tadoru_core::{Fault, Undecided, Unsigned, Validation};
    let bogus = Some(Validation::Bogus(Fault::RrsigsMissing));
    let insecure = Some(Validation::Insecure(Unsigned::Proved));
    let secure = Some(Validation::Secure);
    let undecided = Some(Validation::Indeterminate(Undecided::Clock));
    assert_eq!(Probed::of(&[secure, insecure]), Probed::Fixed);
    assert_eq!(Probed::of(&[secure, bogus]), Probed::Broken);
    assert_eq!(Probed::of(&[None, bogus]), Probed::Broken);
    assert_eq!(Probed::of(&[secure, None]), Probed::Fixed);
    assert_eq!(Probed::of(&[None, None]), Probed::Failed);
    assert_eq!(Probed::of(&[secure, undecided]), Probed::Failed);
    assert_eq!(Probed::of(&[]), Probed::Skipped);
}
