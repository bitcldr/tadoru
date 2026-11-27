//! Upstream doubles and their replies: the case of a reply, a chain with no end, a record out of
//! shape.

use super::*;

/// The warn lines that a forwarded query writes, with the policy's `store_names` as given, when
/// the upstream writes the question back in lower case. The label has 26 letters and `example`
/// has seven, so a random case that comes out all lower case is one chance in 2^33.
async fn log_of_a_forward_answered_in_another_case(store_names: bool) -> String {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 0, 2, 1].into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            // The question goes back in lower case, whatever case it came in.
            let span =
                dns_proto::Header::LEN..dns_proto::Header::LEN + query.questions[0].name.wire_len();
            out[span].make_ascii_lowercase();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let resolution = resolver::Resolution::new(
        resolver::UpstreamClient::new()
            .with_case_marks(Arc::default())
            .with_timeout(Duration::from_millis(300)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(400),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![Upstream::udp([at])])
        },
        privacy: query_log::Privacy {
            store_names,
            ..query_log::Privacy::STORE_ALL
        },
        ..settings()
    });
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    let query = query_for(
        b"\x1aabcdefghijklmnopqrstuvwxyz\x07example\x00",
        RecordType::A,
    );
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    drop(guard);
    kept.text()
}

/// With `store_names` off, a forwarded query whose reply came back in another case writes the
/// warning and no name. Break: pass `true`
/// to `Request::from_query` in `ask_elsewhere`.
#[tokio::test]
async fn a_reply_in_another_case_names_no_question_when_the_policy_stores_no_names() {
    let log = log_of_a_forward_answered_in_another_case(false).await;
    assert!(log.contains("changed the case of the question"), "{log}");
    assert!(
        !log.to_ascii_lowercase()
            .contains("abcdefghijklmnopqrstuvwxyz"),
        "{log}"
    );
}

/// With `store_names` on, the same warning names the question. Break: pass `false`.
#[tokio::test]
async fn a_reply_in_another_case_names_the_question_when_the_policy_stores_names() {
    let log = log_of_a_forward_answered_in_another_case(true).await;
    assert!(log.contains("changed the case of the question"), "{log}");
    assert!(
        log.contains("name=abcdefghijklmnopqrstuvwxyz.example"),
        "{log}"
    );
}

/// The lines at `warn` that the second blocking test writes as it refuses the answer
/// `records`, with `store_names` as given. The group holds a rule that can block, so the chain
/// is walked. The test is called as the resolver path calls it, because the forwarder itself
/// takes such an answer from no upstream, and a cached one is the way a client meets it.
fn log_of_a_refused_chain(records: Vec<Record<'static>>, store_names: bool) -> String {
    let service = DnsService::new().built_with(Settings {
        privacy: query_log::Privacy {
            store_names,
            ..query_log::Privacy::STORE_ALL
        },
        ..settings()
    });
    let group = Group {
        entries: Arc::new(rules_of(&["tracker.adtech.test"], &[]).0),
        ..Group::default()
    };
    let question = Question {
        name: name_of("metrics.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let mut answer = Answer::code(Rcode::NOERROR);
    answer.records = records;
    let policy = service.inner.policy.load();
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    let refused = service.cloaked(
        &question,
        answer,
        &group,
        &policy,
        &blocklist::Sources::empty(),
        false,
    );
    drop(guard);
    assert_eq!(refused.rcode, Rcode::SERVFAIL, "the answer is refused");
    kept.text()
}

/// The three answers that have no one chain, each with the reason its line gives.
fn chains_with_no_end() -> [(&'static str, Vec<Record<'static>>); 3] {
    let long: Vec<Record<'static>> =
        std::iter::once(alias("metrics.example.com", "h1.example.net"))
            .chain((1..=MAX_CHAIN + 1).map(|n| {
                alias(
                    &format!("h{n}.example.net"),
                    &format!("h{}.example.net", n + 1),
                )
            }))
            .collect();
    [
        ("alias chain is longer", long),
        (
            "two aliases of one name",
            vec![
                alias("metrics.example.com", "a.example.net"),
                alias("metrics.example.com", "b.example.net"),
            ],
        ),
        (
            "alias owns other data",
            vec![
                alias("metrics.example.com", "a.example.net"),
                address_of("metrics.example.com", [192, 0, 2, 7]),
            ],
        ),
    ]
}

/// Each of the three lines about an alias chain takes the target `resolution`, and each keeps
/// its guard: the name of the question is in the line only with `store_names` on. Break: drop
/// the `target` of one line, or write the name for `false`.
#[test]
fn a_chain_with_no_end_logs_under_the_target_resolution_and_guards_the_name() {
    for (reason, records) in chains_with_no_end() {
        for names in [true, false] {
            let log = log_of_a_refused_chain(records.clone(), names);
            assert!(log.contains(reason), "{reason}: {log}");
            assert!(log.contains(" resolution: "), "{reason}: {log}");
            assert_eq!(
                log.contains("metrics.example.com"),
                names,
                "{reason} with store_names {names}: {log}"
            );
        }
    }
}

/// A record from upstream that does not read as its type reaches the client as it came, beside
/// the record of the same set that reads, and the reply is no failure. Every payload of HINFO,
/// APL, CAA, TLSA, SSHFP, HTTPS and URI passed this way before they had variants. The HTTPS
/// set is the exception: the rebinding check cannot read its hints, so it leaves the answer.
#[tokio::test]
async fn a_record_out_of_shape_from_upstream_leaves_the_rest_of_the_answer() {
    const TYPED: [RecordType; 7] = [
        RecordType::HINFO,
        RecordType::APL,
        RecordType::CAA,
        RecordType::TLSA,
        RecordType::SSHFP,
        RecordType::HTTPS,
        RecordType::URI,
    ];
    let hash = [0xAB; 32];
    let cases: [(RecordType, Vec<u8>, Vec<u8>); 7] = [
        (
            RecordType::HINFO,
            b"\x03ARM\x05Linux".to_vec(),
            b"\x03ARM".to_vec(),
        ),
        (
            RecordType::APL,
            vec![0, 1, 24, 3, 192, 0, 2],
            vec![0, 1, 24, 3, 192],
        ),
        (
            RecordType::CAA,
            b"\x00\x05issueca.example.net".to_vec(),
            b"\x00\x09issue".to_vec(),
        ),
        (
            RecordType::TLSA,
            [&[3, 1, 1][..], &hash].concat(),
            vec![3, 1],
        ),
        (RecordType::SSHFP, [&[4, 2][..], &hash].concat(), vec![4]),
        // A priority and no weight.
        (
            RecordType::URI,
            b"\x00\x0a\x00\x01https://example.com/".to_vec(),
            vec![0, 10, 0],
        ),
        // An `alpn` value that claims nine bytes and holds three. Keys out of order would not
        // do, because they read as a variant and only a zone refuses them.
        (
            RecordType::HTTPS,
            vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2'],
            vec![0, 1, 0, 0, 1, 0, 9, 2, b'h', b'2'],
        ),
    ];
    for (rtype, good, bad) in cases {
        let service = service().with_upstreams(vec![raw_upstream(&good, &bad).await]);
        let query = query_for(b"\x03www\x07example\x03com\x00", rtype);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "{rtype}: {message:?}");
        let mut payloads = Vec::new();
        for record in &message.answers {
            assert_eq!(record.rdata.record_type(), rtype);
            let mut data = Vec::new();
            record.rdata.write(&mut data);
            // The record that reads is its variant, and the one out of shape is opaque.
            let opaque = matches!(record.rdata, RData::Unknown(_));
            if data == good {
                assert_eq!(opaque, !TYPED.contains(&rtype), "{rtype}: {record:?}");
            } else {
                assert!(opaque, "{rtype}: {record:?}");
            }
            payloads.push(data);
        }
        payloads.sort();
        // The rebinding check, on by default, cannot read the hints of an HTTPS record out of
        // shape, so that set leaves the answer whole, as a client would reject it whole.
        let mut expected = match rtype {
            RecordType::HTTPS => Vec::new(),
            _ => vec![good, bad],
        };
        expected.sort();
        assert_eq!(
            payloads, expected,
            "{rtype}: the bytes came back as they went"
        );
        // The cache did not keep the set either, so the next question does not get it.
        if rtype == RecordType::HTTPS {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            let again = Message::parse(&out).unwrap();
            assert!(again.answers.is_empty(), "{again:?}");
        }
    }
}

/// An HTTPS record from upstream whose `ipv4hint` points into this network makes the answer a
/// SERVFAIL, as an A record there does, and one with public hints is served.
#[tokio::test]
async fn a_hint_into_this_network_drops_the_answer() {
    // Priority 1, target `.`, then `alpn=h2` and an `ipv4hint` of one address.
    let hinted = |address: [u8; 4]| {
        [
            &[0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2', 0, 4, 0, 4][..],
            &address,
        ]
        .concat()
    };
    let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::HTTPS);
    let ask = |upstream| async {
        let service = service().with_upstreams(vec![upstream]);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        Message::parse(&out).unwrap().into_owned()
    };
    let refused = ask(raw_upstream(&hinted([192, 0, 2, 1]), &hinted([192, 168, 1, 1])).await).await;
    assert_eq!(refused.rcode(), Rcode::SERVFAIL, "{refused:?}");
    assert!(refused.answers.is_empty());
    let served = ask(raw_upstream(&hinted([192, 0, 2, 1]), &hinted([198, 51, 100, 1])).await).await;
    assert_eq!(served.rcode(), Rcode::NOERROR, "{served:?}");
    assert_eq!(served.answers.len(), 2);
}

/// An upstream that answers each query with two records of the asked type, `good` and `bad`,
/// each payload as it is. A record built here cannot hold a payload that does not read as its
/// type, so each goes out with a private type, and the type is written over afterwards.
async fn raw_upstream(good: &[u8], bad: &[u8]) -> Upstream {
    const PRIVATE: u16 = 65_280;
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let payloads = [(PRIVATE, good.to_vec()), (PRIVATE + 1, bad.to_vec())];
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let asked = query.questions[0].qtype;
            let mut reply = Message::response_to(&query, 1232).into_owned();
            for (private, payload) in &payloads {
                let data = dns_proto::UnknownRdata::new(RecordType::new(*private), payload);
                reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::Unknown(data.unwrap().into_owned()),
                });
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            for (private, _) in &payloads {
                let header = [private.to_be_bytes(), Class::IN.value().to_be_bytes()].concat();
                let at = out.windows(4).position(|bytes| bytes == header).unwrap();
                out[at..at + 2].copy_from_slice(&asked.value().to_be_bytes());
            }
            let _ = socket.send_to(&out, from).await;
        }
    });
    Upstream::udp([local])
}
