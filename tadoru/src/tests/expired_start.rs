//! A start from an expired `stub.zone` answers through the settings that the binary builds.

use super::*;
use crate::learned::Start;
use crate::learned::testing::{corp, learned_at, name, revision};
use dns_proto::{Class, Message, Rcode, RecordType};
use std::net::SocketAddr;
use std::time::SystemTime;

/// A start from a `stub.zone` past its expire answers SERVFAIL with code 22 under the stub, at
/// once and asking no server, through the settings that the binary builds for the revision.
#[tokio::test]
async fn a_start_from_an_expired_file_answers_servfail_22() {
    let primaries: [SocketAddr; 1] = ["192.0.2.53:53".parse().unwrap()];
    let dir = tempfile::tempdir().unwrap();
    let expired = learned_at(
        SystemTime::now() - Duration::from_secs(2 * 86_400),
        &primaries,
    );
    config::learned_stubs::write(dir.path(), &corp(), &expired).unwrap();
    let held = Arc::new(pipeline::LearnedStubs::default());
    let start = Start::new(dir.path().to_path_buf(), Arc::clone(&held));
    let service = pipeline::DnsService::new().with_learned_stubs(Arc::clone(&held));
    let live = config::Live::starting();
    let snapshot = revision(1, &[("corp", "corp.example", &primaries, true)]);
    live.publish_after(snapshot, |snapshot| {
        start.commit(&snapshot.stubs);
        service.reload(
            tadoru_core::Revision::new(1),
            crate::build_settings(snapshot, &crate::Walking::default()),
        );
    });
    let question = dns_proto::Question {
        name: name("www.corp.example"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let mut query = Message::query(0x1234, dns_proto::Opcode::QUERY, question);
    query.edns = Some(dns_proto::Edns::new(1232));
    query.flags = query.flags.with_recursion_desired(true);
    let mut bytes = Vec::new();
    query.write(&mut bytes).unwrap();
    let context = pipeline::QueryContext {
        client: pipeline::PeerAddress::new(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 5353)))
            .expect("not mapped"),
        arrived_on: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 53)),
        transport: pipeline::Transport::Udp,
        max_udp_payload: 1232,
        received_at: std::time::Instant::now(),
        client_address: None,
        relays: pipeline::Relays::Ip {
            proxy_header: false,
            http: None,
        },
        gate: None,
    };
    let asked = std::time::Instant::now();
    let mut out = Vec::new();
    service.handle(&bytes, context, &mut out).await;
    let answer = Message::parse(&out).unwrap();
    assert_eq!(answer.rcode(), Rcode::SERVFAIL);
    let codes: Vec<dns_proto::InfoCode> = answer
        .edns
        .as_ref()
        .map(|edns| {
            edns.extended_errors()
                .filter_map(Result::ok)
                .map(|error| error.code())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(codes, [dns_proto::InfoCode::NO_REACHABLE_AUTHORITY]);
    assert!(
        asked.elapsed() < Duration::from_millis(500),
        "a server was asked"
    );
}
