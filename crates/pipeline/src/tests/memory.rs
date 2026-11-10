//! The servers that lost a large datagram, which every policy of one service shares: the clients
//! of its forwarders and of its walk read one table, a reload and a rebuild of the stubs keep it,
//! and a change of `edns_upstream_payload` clears it (task 9f of
//! `11-console-parity/06-transport-settings.md`, decision 433).

use super::fallback::lossy_signed;
use super::*;

/// The settings of a server that forwards `www.example` to `upstream` with no validation, with a
/// client that offers `size` and waits 300 ms an attempt.
fn forwarding_to(upstream: std::net::SocketAddr, size: u16) -> Settings {
    let mut forwarding = Forwarding::to(vec![Upstream::udp([upstream])]);
    forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new()
            .with_payload_size(size)
            .with_timeout(Duration::from_millis(300)),
        resolver::RetryPolicy::default(),
    );
    Settings {
        forwarding,
        ..settings()
    }
}

/// Ask the forwarder of the policy in force for `www.example`.
async fn ask(service: &DnsService) -> Answer<'static> {
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let policy = service.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    forwarder.forward(&request, &policy, None, None, true).await
}

/// The first question loses its datagram at 4096 and marks the upstream. After a reload with the
/// same settings and a rebuild of the stub routes, the next question offers 1232 at once. A reload
/// that changes the size to 1400 clears the table, and the question after it offers 1400 (its
/// answer of about 2000 bytes comes back cut, and is read over TCP). Breaks: give each policy a
/// table of its own in `marking`, and the second question offers 4096; keep the marks in
/// `follow`, and the third offers 1232.
#[tokio::test]
async fn the_marks_outlive_a_reload_and_a_new_size_clears_them() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let (upstream, offers) = lossy_signed(&root, &example, 1232).await;
    let service = DnsService::new().built_with(forwarding_to(upstream, 4096));
    let first = ask(&service).await;
    assert_eq!(first.rcode, Rcode::NOERROR);
    assert_eq!(*offers.lock().unwrap(), [4096, 1232]);
    assert!(
        service
            .payload_marks()
            .smaller(upstream, std::time::Instant::now())
    );

    service.reload(2, forwarding_to(upstream, 4096));
    service.reload_learned_stubs();
    let second = ask(&service).await;
    assert_eq!(second.rcode, Rcode::NOERROR);
    assert_eq!(*offers.lock().unwrap(), [4096, 1232, 1232]);

    service.reload(3, forwarding_to(upstream, 1400));
    let third = ask(&service).await;
    assert_eq!(third.rcode, Rcode::NOERROR);
    assert_eq!(*offers.lock().unwrap(), [4096, 1232, 1232, 1400]);
}

/// The client of the walk from the root reads the table of the service: a root server marked in
/// it is offered 1232 by a question whose own offer never fell back, priming included. Break: put
/// the table in the forwarding client alone, and the root hears 4096.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_walk_reads_the_marks_of_the_service() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let (root_server, heard) = super::fallback::signed_root(&root, &example).await;
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new()
            .with_payload_size(4096)
            .with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_minimiser(resolver::Minimiser::new(resolver::Mode::Off))
    .with_hints(vec![std::net::IpAddr::V4([192, 0, 2, 1].into())])
    .with_route(std::net::IpAddr::V4([192, 0, 2, 1].into()), root_server);
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        ..settings()
    });
    service
        .payload_marks()
        .mark(root_server, std::time::Instant::now(), 1232);
    let policy = service.policy.load_full();
    let forwarder = policy.forwarder.clone().expect("the route of the walk");
    let question = Question {
        name: Name::from_text("example").unwrap(),
        qtype: RecordType::DS,
        qclass: Class::IN,
    };
    let until = tokio::time::Instant::now() + Duration::from_secs(2);
    let reply = forwarder
        .ask_unjudged(
            &question,
            until,
            &resolver::Offer::default(),
            &mut resolver::Path::off(),
        )
        .await
        .expect("the root answers the DS of example");
    assert!(!reply.answers.is_empty());
    let heard = heard.lock().unwrap().clone();
    assert!(!heard.is_empty());
    assert!(heard.iter().all(|offer| *offer == 1232), "{heard:?}");
}
