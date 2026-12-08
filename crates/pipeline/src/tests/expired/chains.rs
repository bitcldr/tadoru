//! A chain across three routes whose middle half read a cell: the joined chain keeps the touch of
//! that half, so its failure holds nothing that another query reads.

use super::flights::{Held, ask_at, asks_the_held_name};
use super::*;
use resolver::testing::Signed;

type Table = std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>;

fn key(name: &str, rtype: RecordType) -> (String, RecordType) {
    (name.to_owned(), rtype)
}

/// U, on the ordinary route that validates, answers `alias.example.` with a signed CNAME to
/// `www.mid.test.`, NXDOMAIN and an SOA, as a resolver that cannot see the forward answers.
async fn upstream() -> (Held, Arc<resolver::Validator>) {
    let root = Signed::around_now(".");
    let example = Signed::around_now("example");
    let mut table: Table = Table::new();
    table.insert(key(".", RecordType::DNSKEY), root.key_set());
    table.insert(
        key("example.", RecordType::DS),
        root.sign(vec![example.ds()]),
    );
    table.insert(key("example.", RecordType::DNSKEY), example.key_set());
    table.insert(
        key("alias.example.", RecordType::A),
        example.sign(vec![alias("alias.example", "www.mid.test")]),
    );
    let log: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let held = Held::replying(move |bytes| {
        let mut out = scripted_reply(&table, &[], &log, bytes)?;
        if asks_the_held_name(bytes) {
            let mut reply = Message::parse(&out).ok()?.into_owned();
            reply.set_rcode(Rcode::NXDOMAIN);
            reply.authorities.push(soa_of("test."));
            out.clear();
            reply.write(&mut out).unwrap();
        }
        Some(out)
    })
    .await;
    (held, validating(root.anchor()))
}

/// A loopback server that answers each question by `answer`, with AA set.
async fn answering(
    answer: impl Fn(&Message<'_>, &mut Message<'static>) + Send + 'static,
) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            answer(&query, &mut reply);
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    local
}

/// A `[[forward]]` of `suffix` to `to` that validates nothing, with the check of rebinding off.
fn insecure(suffix: &str, to: SocketAddr) -> tadoru_core::Forward {
    tadoru_core::Forward::new(
        Name::from_text(suffix).unwrap(),
        tadoru_core::Forwarder::Plain(to),
        Vec::new(),
        tadoru_core::Dnssec::Insecure { note: None },
        false,
    )
}

/// An SOA record of `apex`.
fn soa_of(apex: &str) -> Record<'static> {
    Record::new(
        Name::from_text(apex).unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: Name::from_text(&format!("ns.{apex}")).unwrap(),
            rname: Name::from_text(&format!("admin.{apex}")).unwrap(),
            serial: dns_proto::Serial::new(1),
            refresh: 3_600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// The chain of three routes: U for `alias.example.`, the `[[forward]]` of `mid.test`, whose
/// server answers `www.mid.test.` with a CNAME to `www.end.test.`, and the `[[forward]]` of
/// `end.test`, whose server answers that name with a CNAME back to `alias.example.`. The forwards
/// validate nothing, and the check of rebinding is off.
async fn three_routes() -> (DnsService, Held) {
    let (held, validator) = upstream().await;
    let mid = answering(|query, reply| {
        if query.questions[0].name == Name::from_text("www.mid.test.").unwrap() {
            reply.answers.push(alias("www.mid.test", "www.end.test"));
        }
    })
    .await;
    let end = answering(|query, reply| {
        if query.questions[0].name == Name::from_text("www.end.test.").unwrap() {
            reply.answers.push(alias("www.end.test", "alias.example"));
        }
    })
    .await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![held.upstream.clone()]),
        forwards: tadoru_core::Forwards::of(vec![
            insecure("mid.test", mid),
            insecure("end.test", end),
        ]),
        dnssec: Some(validator),
        rebinding: rebinding(false),
        recursion: everybody(),
        ..settings()
    });
    (service, held)
}

/// `forwarder`, marked as a route that a copy gave.
fn marked(forwarder: &Forwarder) -> Arc<Forwarder> {
    Arc::new(Forwarder {
        suffix: forwarder.suffix.clone(),
        exempt: forwarder.exempt.clone(),
        walk: forwarder.walk.clone(),
        validator: forwarder.validator.clone(),
        resolution: forwarder.resolution.clone(),
        upstreams: forwarder.upstreams.clone(),
        health: Arc::clone(&forwarder.health),
        epoch: forwarder.epoch,
        concurrency: forwarder.concurrency,
        rests_on_copy: true,
    })
}

/// Put the policy in force again, with the `[[forward]]` of each suffix of `forwards` and the stub
/// of each apex of `stubs` marked as a route that a copy gave, as the build marks the route of a
/// stub whose server a copy names.
pub(crate) fn mark(service: &DnsService, forwards: &[&str], stubs: &[&str]) {
    let running = service.inner.policy.load_full();
    let named = |names: &[&str], name: &Name<'_>| {
        names
            .iter()
            .any(|text| Name::from_text(text).unwrap() == *name)
    };
    let by_suffix = running
        .by_suffix
        .iter()
        .map(
            |(forward, forwarder)| match named(forwards, forward.suffix()) {
                true => (forward.clone(), marked(forwarder)),
                false => (forward.clone(), Arc::clone(forwarder)),
            },
        )
        .collect();
    let stubs = running
        .stubs
        .iter()
        .cloned()
        .map(|mut stub| {
            if named(stubs, &stub.apex) {
                stub.forwarder = stub.forwarder.as_deref().map(marked);
            }
            stub
        })
        .collect();
    service.inner.policy.store(Arc::new(Policy {
        revision: running.revision,
        settings: running.settings.clone(),
        forwarder: running.forwarder.clone(),
        by_suffix,
        stubs,
        cache_generation: running.cache_generation,
        asking: Arc::clone(&running.asking),
        names_epoch: Arc::clone(&running.names_epoch),
    }));
}

/// Whether the chase of `alias.example.` holds its failure, in the part of the ordinary route.
fn held(service: &DnsService) -> bool {
    let policy = service.inner.policy.load_full();
    let forwarder = Arc::clone(policy.forwarder.as_ref().expect("the ordinary route"));
    let question = Question {
        name: Name::from_text("alias.example.").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    service
        .held_chase(&forwarder, &question, &policy, None)
        .is_some()
}

/// A chain across three routes, where only the middle one read a cell. U, on the ordinary route
/// that validates, answers `alias.example.` with a CNAME to `www.mid.test.`. The `[[forward]]` of
/// `mid.test` answers that name with a CNAME to `www.end.test.`, and it is marked as a route that
/// a copy gave, so its work is touched and the clock of the query is not. The `[[forward]]` of
/// `end.test` answers with a CNAME back to `alias.example.`, so the last half fails: the chain
/// loops across the routes. The query gets SERVFAIL, and the chase holds nothing. The control, with
/// no mark, holds the failure, so the test can see a hold. The end of a chase in a zone of this
/// server is the test of a stub in `stub_route.rs`.
///
/// Breaks: take the touch of the routes before alone where the chain crosses into the last route,
/// and the failure is held. Drop the touch of the routes so far from the failure of a loop, and it
/// is held too.
#[tokio::test]
async fn a_chain_whose_middle_half_read_a_cell_holds_nothing() {
    for marked in [false, true] {
        let (service, upstream) = three_routes().await;
        if marked {
            mark(&service, &["mid.test"], &[]);
        }
        upstream.release(1);
        let [message] = joined([ask_at(&service, "alias.example", Clock::new())]).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{marked}");
        assert_eq!(upstream.asked(), 1, "{marked}: U heard the alias");
        assert_eq!(held(&service), !marked, "{marked}: the hold of the chase");
    }
}
