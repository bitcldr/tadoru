use super::*;
use resolver::testing::{Peer, Signed};

/// The four encrypted transports of a `[[forward]]`, which the test server of `resolver`
/// speaks, with the path of its URL for DoH on HTTP/2 and on HTTP/3.
fn every_encryption() -> [tadoru_core::Encryption; 4] {
    [
        tadoru_core::Encryption::Tls,
        tadoru_core::Encryption::https(Peer::PATH).expect("the path of the peer"),
        tadoru_core::Encryption::Quic,
        tadoru_core::Encryption::http3(Peer::PATH).expect("the path of the peer"),
    ]
}

type Asked = Arc<Mutex<Vec<(String, RecordType)>>>;

/// A signed root and a signed `example` below it. The ordinary upstream list, over UDP,
/// holds the keys of the root and the DS set of `example`. A validating `[[forward]]` for
/// `example` goes to a peer over `over`, which holds the keys of `example` and
/// `www.example` as `www` gives it. Gives the service, the questions of the ordinary route
/// and of the peer, and the peer, which a test holds so that it keeps serving.
async fn forwarded_over(
    over: tadoru_core::Encryption,
    www: impl FnOnce(&Signed) -> Vec<Record<'static>>,
) -> (DnsService, Asked, Asked, Peer) {
    let root = Signed::around_now(".");
    let example = Signed::around_now("example");
    let mut above = std::collections::HashMap::new();
    above.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
    above.insert(
        ("example.".to_string(), RecordType::DS),
        root.sign(vec![example.ds()]),
    );
    let (ordinary, ordinary_asked) = scripted_upstream(above).await;

    let mut table = std::collections::HashMap::new();
    table.insert(
        ("example.".to_string(), RecordType::DNSKEY),
        example.key_set(),
    );
    table.insert(("www.example.".to_string(), RecordType::A), www(&example));
    let peer_asked: Asked = Arc::default();
    let log = Arc::clone(&peer_asked);
    let answer = move |query: &[u8]| {
        scripted_reply(&table, &[], &log, query).expect("a query this test wrote")
    };
    let peer = match over {
        tadoru_core::Encryption::Tls => Peer::over_tls(answer).await,
        tadoru_core::Encryption::Https { .. } => Peer::over_https(answer).await,
        tadoru_core::Encryption::Quic => Peer::over_quic(answer).await,
        tadoru_core::Encryption::Http3 { .. } => Peer::over_http3(answer).await,
    };

    let entry = tadoru_core::EncryptedForwarder::new(
        over,
        tadoru_core::PeerName::parse(Peer::NAME).expect("the name of the peer"),
        Some(peer.socket.port()),
        vec![peer.socket.ip()],
    )
    .expect("an entry this test wrote");
    let forward = tadoru_core::Forward::new(
        name_of("example"),
        tadoru_core::Forwarder::Encrypted(entry),
        Vec::new(),
        tadoru_core::Dnssec::Validate,
        true,
    );
    // The connections of the encrypted forwarders trust the root of the peer alone, as
    // the binary builds them from the trust store.
    let client = resolver::UpstreamClient::new()
        .with_timeout(Duration::from_secs(5))
        .with_encrypted(resolver::Encrypted::new(
            &resolver::TlsClients::new(peer.roots.clone()).expect("the root of the peer"),
        ));
    let policy = resolver::RetryPolicy {
        deadline: Duration::from_secs(10),
        ..resolver::RetryPolicy::default()
    };
    let settings = Settings {
        forwarding: Forwarding {
            resolution: resolver::Resolution::new(client, policy),
            ..Forwarding::to(vec![ordinary])
        },
        forwards: tadoru_core::Forwards::of(vec![forward]),
        dnssec: Some(validating(root.anchor())),
        ..settings()
    };
    let service = DnsService::new().built_with(settings);
    (service, ordinary_asked, peer_asked, peer)
}

/// The questions of `asked`, sorted, as owner and type.
fn heard(asked: &Asked) -> Vec<(String, RecordType)> {
    let mut heard = asked.lock().unwrap().clone();
    heard.sort();
    heard
}

/// A signed name answers with AD set over DoT, DoH, DoQ and DoH3. The forward asks its peer
/// for the name and for the keys of `example`, and the DS set above it goes to the
/// ordinary route, as `Policy::chain_route` splits them.
#[tokio::test]
async fn a_signed_name_behind_an_encrypted_forward_answers_with_ad() {
    for over in every_encryption() {
        let (service, ordinary, asked, _peer) = forwarded_over(over.clone(), |example| {
            example.sign(vec![a_record("www.example")])
        })
        .await;
        let query = query_with_dnssec_ok(b"\x03www\x07example\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        let scheme = over.scheme();
        assert_eq!(
            message.rcode(),
            Rcode::NOERROR,
            "over {scheme}: {message:?}"
        );
        assert!(message.flags.authentic_data(), "over {scheme}: AD");
        let addresses: Vec<&RData<'_>> = message
            .answers
            .iter()
            .filter(|record| record.record_type() == RecordType::A)
            .map(|record| &record.rdata)
            .collect();
        assert_eq!(
            addresses,
            [&RData::A([192, 0, 2, 7].into())],
            "over {scheme}"
        );
        assert_eq!(
            heard(&asked),
            [
                ("example.".to_string(), RecordType::DNSKEY),
                ("www.example.".to_string(), RecordType::A),
            ],
            "over {scheme}: the peer"
        );
        assert_eq!(
            heard(&ordinary),
            [
                (".".to_string(), RecordType::DNSKEY),
                ("example.".to_string(), RecordType::DS),
            ],
            "over {scheme}: the ordinary route"
        );
    }
}

/// A record changed after it was signed is Bogus, so the client gets SERVFAIL with
/// Extended DNS Error 6 (DNSSEC Bogus) and no address, over DoT, DoH, DoQ and DoH3.
#[tokio::test]
async fn a_changed_record_behind_an_encrypted_forward_is_servfail() {
    for over in every_encryption() {
        let (service, _, asked, _peer) = forwarded_over(over.clone(), |example| {
            let mut signed = example.sign(vec![a_record("www.example")]);
            signed[0] = Record {
                rdata: RData::A([192, 0, 2, 99].into()),
                ..signed[0].clone()
            };
            signed
        })
        .await;
        let query = query_with_dnssec_ok(b"\x03www\x07example\x00", RecordType::A);
        let message = answer_from(&service, &query).await;
        let scheme = over.scheme();
        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "over {scheme}: {message:?}"
        );
        assert!(message.answers.is_empty(), "over {scheme}: {message:?}");
        assert!(!message.flags.authentic_data(), "over {scheme}: AD");
        assert_eq!(
            super::extended_errors::codes(&message),
            [6],
            "over {scheme}: DNSSEC Bogus"
        );
        assert!(
            heard(&asked).contains(&("www.example.".to_string(), RecordType::A)),
            "over {scheme}: the peer was asked"
        );
    }
}
