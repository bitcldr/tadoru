//! A `[[forward]]` through the outbound proxy (`11-console-parity/08-outbound-proxy.md`, task 12b).
//!
//! Each forward through the proxy goes to an address of TEST-NET, where no server of this machine
//! listens, or to a name under `.invalid`. The one direct forward is the inner forward of
//! `corp.test` in [`a_nested_forward_asks_its_ds_through_the_proxy_of_the_forward_above`], at a
//! server on loopback, which the selector always sends direct. The fake SOCKS5 proxy of `resolver::testing::proxy` maps every
//! destination to a TLS front on loopback, whose certificate holds `dns.example.test` and
//! `dns.proxied.invalid`, and which answers from a [`Served`] of this module. So an answer proves
//! the tunnel, and what the proxy was asked shows where the query went. The walk and the
//! ordinary list go to servers on loopback, direct.

use resolver::testing::Peer;
use resolver::testing::proxy::{Answer, Fake};
use tadoru_core::{Forward, Forwarder as Entry, Proxy, ProxyKind, RequestKind, Routes};

use super::*;

/// The address of TEST-NET that the forward of `corp.test` names.
const CORP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 51, 100, 61);

/// The address of TEST-NET that the outer forward of `test` names.
const OUTER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 51, 100, 62);

/// Routes through the SOCKS5 proxy at `at`, for the forwarders, with no user.
fn socks(at: SocketAddr) -> Routes {
    Routes::new(
        Some(Proxy::new(ProxyKind::Socks5, at).expect("a proxy")),
        vec![RequestKind::Forwarders],
        Vec::new(),
        None,
    )
    .expect("routes")
}

/// A server of DNS over TLS on loopback that answers each query as `served` does.
async fn tls_front(served: &Served) -> Peer {
    let served = served.clone();
    Peer::over_tls(move |bytes| {
        Message::parse(bytes)
            .ok()
            .and_then(|query| served.reply(&query))
            .unwrap_or_default()
    })
    .await
}

/// The client of the forwarders, trusting the root of `peer` alone.
fn trusting(peer: &Peer) -> Resolution {
    Resolution::new(
        resolver::UpstreamClient::new()
            .with_timeout(Duration::from_secs(5))
            .with_encrypted(resolver::Encrypted::new(
                &resolver::TlsClients::new(peer.roots.clone()).expect("the root of the peer"),
            )),
        resolver::RetryPolicy {
            deadline: Duration::from_secs(10),
            ..resolver::RetryPolicy::default()
        },
    )
}

/// The DoT entry of `at` for the name of the certificate of the TLS front.
fn tls_at(at: std::net::Ipv4Addr) -> Entry {
    Entry::parse(&format!("tls://{} ({at})", Peer::NAME)).expect("an entry")
}

/// The DoT entry of the named form for `host`, which a SOCKS5 proxy reaches by its name.
fn tls_named(host: &str) -> Entry {
    let Some(tadoru_core::PeerName::Host(host)) = tadoru_core::PeerName::parse(host) else {
        panic!("{host} is no host name");
    };
    Entry::Encrypted(
        tadoru_core::EncryptedForwarder::by_proxy(tadoru_core::Encryption::Tls, host, None)
            .expect("an entry of the named form"),
    )
}

fn validating_forward(suffix: &str, to: Entry) -> Forward {
    Forward::new(
        name(suffix),
        to,
        Vec::new(),
        tadoru_core::Dnssec::Validate,
        true,
    )
}

/// A signed root on `public`, the ordinary route over UDP and direct, and a signed `corp.test`
/// on `dc`, behind the TLS front `peer`. The settings validate, and the client of the forwarders
/// trusts the root of `peer`. They hold no forward and no proxy.
async fn corp_behind_tls() -> (Served, Served, Peer, Settings) {
    let root = Signed::around_now(".");
    let (public, dc) = (Served::at(60), Served::at(61));
    delegated(&root, &public, "corp.test", &[&dc]);
    let peer = tls_front(&dc).await;
    let mut settings = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
    settings.forwarding.resolution = trusting(&peer);
    (public, dc, peer, settings)
}

/// `settings` with `forward` alone, and the proxy routes `routes`.
fn forwarding_through(settings: &Settings, routes: Routes, forward: Forward) -> Settings {
    Settings {
        forwarding: Forwarding {
            routes,
            ..settings.forwarding.clone()
        },
        forwards: tadoru_core::Forwards::of(vec![forward]),
        ..settings.clone()
    }
}

/// The service of a server that recurses from the root on `public` and validates with `root`,
/// with the client of the forwarders `resolution`, the proxy routes `routes`, `forwards` and the
/// policy of the client subnet `subnets`. The walk sends whole names, so the root, which holds the
/// DS sets of its children, answers them. The walk reaches each of `children` at its address of
/// TEST-NET, direct.
async fn recursing(
    root: &Signed,
    public: &Served,
    children: &[&Served],
    resolution: Resolution,
    routes: Routes,
    forwards: Vec<Forward>,
    subnets: tadoru_core::SubnetPolicy,
) -> DnsService {
    public.put(root.key_set());
    // The root names itself, for the priming of the walk: `ns.` at the address of `public`, with
    // its glue.
    public.put(root.sign(vec![record(".", RData::Ns(name("ns")))]));
    *public.glue.lock().unwrap() = vec![record("ns", RData::A(public.ip()))];
    let at = public.serve().await;
    let hint = std::net::IpAddr::V4(public.ip());
    let mut walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![hint])
    .with_route(hint, at)
    .with_minimiser(resolver::Minimiser::new(resolver::Mode::Off));
    for child in children {
        walk = walk.with_route(std::net::IpAddr::V4(child.ip()), child.serve().await);
    }
    DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        dnssec: Some(validating(root.anchor())),
        forwarding: Forwarding {
            resolution,
            routes,
            ..Forwarding::to(Vec::new())
        },
        forwards: tadoru_core::Forwards::of(forwards),
        subnets,
        ..settings()
    })
}

/// Every request that `fake` read went to `address` at `port`, as an address (ATYP 1), and it
/// read at least one.
fn tunnels_to(fake: &Fake, address: std::net::Ipv4Addr, port: u16, case: &str) {
    let asked = fake.asked();
    assert!(!asked.is_empty(), "{case}: the proxy was asked nothing");
    for request in asked {
        assert_eq!(request.kind, Some(1), "{case}");
        assert_eq!(request.address, address.octets(), "{case}");
        assert_eq!(request.port, port, "{case}");
    }
}

fn www_corp() -> Vec<u8> {
    query_with_dnssec_ok(b"\x03www\x04corp\x04test\x00", RecordType::A)
}

/// The forward of `suffix` in force.
fn forward_of(service: &DnsService, suffix: &str) -> Arc<Forwarder> {
    let policy = service.policy.load_full();
    let (_, forwarder) = policy
        .by_suffix
        .iter()
        .find(|(forward, _)| *forward.suffix() == name(suffix))
        .expect("the forward");
    Arc::clone(forwarder)
}

/// A validating `[[forward]]` through a SOCKS5 proxy, in the forwarding mode. The proxy is asked
/// for the address of the entry alone, the answer carries AD, and the questions of `corp.test`
/// reach `dc` through the tunnel. The DS question of `corp.test` goes to the route above it, the
/// ordinary list, direct, and never to the forward. Break: route the forward direct, in
/// `build_suffix_forwarders` (no answer, for nothing listens at `198.51.100.61`).
#[tokio::test]
async fn a_validating_forward_goes_through_the_proxy_and_asks_its_ds_above() {
    let (public, dc, peer, settings) = corp_behind_tls().await;
    let fake = Fake::socks(peer.socket, Answer::Tunnel, Duration::ZERO).await;
    let service = DnsService::new().built_with(forwarding_through(
        &settings,
        socks(fake.address),
        validating_forward("corp.test", tls_at(CORP)),
    ));
    let message = answer_from(&service, &www_corp()).await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert!(message.flags.authentic_data());
    tunnels_to(&fake, CORP, 853, "the forward");
    assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
    assert!(dc.heard("corp.test", RecordType::DNSKEY) >= 1);
    assert_eq!(dc.heard("corp.test", RecordType::DS), 0);
    assert!(public.heard("corp.test", RecordType::DS) >= 1);
}

/// Under `resolution = "recurse"`, a validating `[[forward]]` goes through the proxy, and the walk
/// and the DS question above the forward go direct to the root on loopback. A name outside the
/// forward is walked, and the proxy is asked nothing more. Break: route the forward direct, in
/// `build_suffix_forwarders` (no answer). No code gives the walk a proxy route to break, because
/// each address of the walk is `UpstreamAddress::plain`.
#[tokio::test]
async fn a_forward_through_the_proxy_under_recurse_leaves_the_walk_and_its_ds_question_direct() {
    let root = Signed::around_now(".");
    let (public, dc) = (Served::at(60), Served::at(61));
    delegated(&root, &public, "corp.test", &[&dc]);
    let peer = tls_front(&dc).await;
    let fake = Fake::socks(peer.socket, Answer::Tunnel, Duration::ZERO).await;
    let service = recursing(
        &root,
        &public,
        &[],
        trusting(&peer),
        socks(fake.address),
        vec![validating_forward("corp.test", tls_at(CORP))],
        tadoru_core::SubnetPolicy::default(),
    )
    .await;
    let message = answer_from(&service, &www_corp()).await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert!(message.flags.authentic_data());
    tunnels_to(&fake, CORP, 853, "the forward");
    assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
    assert_eq!(dc.heard("corp.test", RecordType::DS), 0);
    assert!(
        public.heard("corp.test", RecordType::DS) >= 1,
        "the walk asked the DS set"
    );

    let asked = fake.accepted();
    let before = public.heard_under("test");
    let outside = query_with_dnssec_ok(b"\x03www\x05other\x04test\x00", RecordType::A);
    let _ = answer_from(&service, &outside).await;
    assert!(
        public.heard_under("test") > before,
        "the walk asked the root"
    );
    assert_eq!(fake.accepted(), asked, "the walk went through the proxy");
}

/// A validating `[[forward]]` nested in another one takes the DS question of its suffix to the
/// route above it, the outer forward, so through the proxy of the outer forward, while its own
/// queries go direct to a server on loopback, which the selector always sends direct. The root
/// never hears that DS question. Break: send the chain questions of every forward to the walk
/// (the root hears it, and the outer server does not).
#[tokio::test]
async fn a_nested_forward_asks_its_ds_through_the_proxy_of_the_forward_above() {
    let root = Signed::around_now(".");
    let (public, outer, dc) = (Served::at(60), Served::at(62), Served::at(61));
    let test = delegated(&root, &public, "test", &[&outer]);
    delegated(&test, &outer, "corp.test", &[&dc]);
    let front = tls_front(&outer).await;
    let fake = Fake::socks(front.socket, Answer::Tunnel, Duration::ZERO).await;
    let inner = dc.serve().await;
    let service = recursing(
        &root,
        &public,
        &[],
        trusting(&front),
        socks(fake.address),
        vec![
            validating_forward("test", tls_at(OUTER)),
            validating_forward("corp.test", Entry::Plain(inner)),
        ],
        tadoru_core::SubnetPolicy::default(),
    )
    .await;
    let message = answer_from(&service, &www_corp()).await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert!(message.flags.authentic_data());
    assert_eq!(dc.heard("www.corp.test", RecordType::A), 1, "direct");
    assert!(
        outer.heard("corp.test", RecordType::DS) >= 1,
        "through the proxy"
    );
    tunnels_to(&fake, OUTER, 853, "the outer forward");
    assert_eq!(public.heard("corp.test", RecordType::DS), 0);
}

/// A `[[forward]]` of the named form through a SOCKS5 proxy is one upstream, with one entry of the
/// latency table, which holds a sample after its answer. The proxy is asked for the name, ATYP 3,
/// and TLS checks it. Break: build the upstreams of a forward with `Routes::direct()` (no upstream,
/// SERVFAIL).
#[tokio::test]
async fn a_named_forward_through_socks5_is_one_upstream_in_the_latency_table() {
    let (_, dc, peer, settings) = corp_behind_tls().await;
    let fake = Fake::socks(peer.socket, Answer::Tunnel, Duration::ZERO).await;
    let service = DnsService::new().built_with(forwarding_through(
        &settings,
        socks(fake.address),
        validating_forward("corp.test", tls_named(Peer::PROXIED_NAME)),
    ));
    let forward = forward_of(&service, "corp.test");
    assert_eq!(forward.upstreams.len(), 1);
    assert_eq!(
        forward.upstreams[0].addresses()[0].peer().to_string(),
        format!("{}:853", Peer::PROXIED_NAME)
    );
    assert_eq!(forward.health.len(), 1);
    assert_eq!(forward.health.smoothed(0), None);
    let message = answer_from(&service, &www_corp()).await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert!(message.flags.authentic_data());
    assert!(forward.health.smoothed(0).is_some(), "no sample");
    assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
    let asked = fake.asked();
    assert!(!asked.is_empty());
    for request in asked {
        assert_eq!(request.kind, Some(3));
        assert_eq!(request.address, Peer::PROXIED_NAME.as_bytes());
        assert_eq!(request.port, 853);
    }
}

/// The query for `www.corp.test`, with an OPT record that holds a client subnet option of the
/// client, `203.0.113.0/24`.
fn www_corp_with_subnet() -> Vec<u8> {
    let mut query = query_for(b"\x03www\x04corp\x04test\x00", RecordType::A);
    let value = [0, 1, 24, 0, 203, 0, 113];
    query[11] = 1; // ARCOUNT
    query.push(0); // the root owner of the OPT record
    query.extend_from_slice(&41u16.to_be_bytes());
    query.extend_from_slice(&1232u16.to_be_bytes());
    query.extend_from_slice(&[0, 0, 0, 0]);
    query.extend_from_slice(&u16::try_from(value.len() + 4).unwrap().to_be_bytes());
    query.extend_from_slice(&8u16.to_be_bytes());
    query.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    query.extend_from_slice(&value);
    query
}

/// A `[[forward]]` through the proxy sends no client subnet, under a policy that sends one to the
/// servers of the walk, for a client whose own query carries one. The server of the zone answers
/// through the tunnel and hears no option. The control, in the same service: the root refers
/// `other.test` to a server on loopback, and the walk of a name in it for the same client sends
/// the option there (review PF-A-103). The root itself never carries one (RFC 7871 section 12.1).
/// Breaks: set an option on every question of `ask_elsewhere` (the guard of `resolver` then fails
/// the query), and remove that guard too (the option reaches `dc`). Stop the fixture from reading
/// the option, and the control fails.
#[tokio::test]
async fn a_forward_through_the_proxy_sends_no_client_subnet() {
    let root = Signed::around_now(".");
    let (public, dc, other) = (Served::at(60), Served::at(61), Served::at(63));
    delegated(&root, &public, "corp.test", &[&dc]);
    // An unsigned child of the root, which the walk asks at 192.0.2.63.
    *public.refers.lock().unwrap() = vec![(
        name("other.test"),
        vec![record("other.test", RData::Ns(name("ns.other.test")))],
        vec![record("ns.other.test", RData::A(other.ip()))],
    )];
    other.put(vec![record("www.other.test", RData::A(GOOD))]);
    let peer = tls_front(&dc).await;
    let fake = Fake::socks(peer.socket, Answer::Tunnel, Duration::ZERO).await;
    let service = recursing(
        &root,
        &public,
        &[&other],
        trusting(&peer),
        socks(fake.address),
        vec![validating_forward("corp.test", tls_at(CORP))],
        tadoru_core::SubnetPolicy::new(
            Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
            false,
            Vec::new(),
        ),
    )
    .await;
    let message = answer_as(&service, &www_corp_with_subnet(), "93.184.216.34").await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
    assert_eq!(
        dc.subnets.load(Ordering::SeqCst),
        0,
        "an option went through the proxy"
    );
    tunnels_to(&fake, CORP, 853, "the forward");

    let walked = query_for(b"\x03www\x05other\x04test\x00", RecordType::A);
    let _ = answer_as(&service, &walked, "93.184.216.34").await;
    assert!(
        other.heard("www.other.test", RecordType::A) >= 1,
        "the walk did not reach the child"
    );
    assert!(
        other.subnets.load(Ordering::SeqCst) >= 1,
        "the walk sent no option to the child"
    );
    assert_eq!(dc.subnets.load(Ordering::SeqCst), 0);
}

/// A `[[forward]]` whose one entry makes no upstream, an entry of the named form whose route is
/// direct, answers SERVFAIL for its names. It asks nobody: not the ordinary route and not the
/// server of the zone. Break: leave a forward with no upstream out of the policy (the ordinary
/// route answers).
#[tokio::test]
async fn a_forward_with_no_upstream_answers_servfail_and_asks_nobody() {
    let (public, dc, _peer, settings) = corp_behind_tls().await;
    let service = DnsService::new().built_with(forwarding_through(
        &settings,
        Routes::direct(),
        validating_forward("corp.test", tls_named(Peer::PROXIED_NAME)),
    ));
    assert!(forward_of(&service, "corp.test").upstreams.is_empty());
    let message = answer_from(&service, &www_corp()).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(public.heard_under("corp.test"), 0);
    assert_eq!(dc.heard_under("corp.test"), 0);
}

/// A reload that moves a validating `[[forward]]` from SOCKS5 proxy A to proxy B, with the same
/// TLS entry and the same ordinary list, moves the cache generation, because the route of each
/// forward is in the identity of the answers (task 15 of `08-outbound-proxy.md`, decision 798),
/// and gives the forward a new history and a new trust epoch, so its answer of the old route is
/// not read: the next question goes to `dc` again, through proxy B (review PF-P-002). The entry
/// stays TLS on both routes, so the route alone makes the change. Break: leave the route of a
/// forward out of the identity (the generation stays). The trust epoch alone is tested where the
/// identity stays, in [`a_forward_with_another_user_keeps_the_generation_and_takes_a_new_epoch`].
#[tokio::test]
async fn a_forward_on_another_proxy_reads_none_of_its_old_answers() {
    let (_, dc, peer, settings) = corp_behind_tls().await;
    let (a, b) = (
        Fake::socks(peer.socket, Answer::Tunnel, Duration::ZERO).await,
        Fake::socks(peer.socket, Answer::Tunnel, Duration::ZERO).await,
    );
    let forward = validating_forward("corp.test", tls_at(CORP));
    let service = DnsService::new().built_with(forwarding_through(
        &settings,
        socks(a.address),
        forward.clone(),
    ));
    assert!(
        answer_from(&service, &www_corp())
            .await
            .flags
            .authentic_data()
    );
    let (generation, epoch) = (
        service.cache_generation(),
        forward_epoch_of(&service, "corp.test"),
    );
    let held = forward_of(&service, "corp.test");

    service.reload(2, forwarding_through(&settings, socks(b.address), forward));
    assert_ne!(
        service.cache_generation(),
        generation,
        "the generation stayed"
    );
    assert_ne!(forward_epoch_of(&service, "corp.test"), epoch);
    assert!(!Arc::ptr_eq(
        &forward_of(&service, "corp.test").health,
        &held.health
    ));
    assert!(
        answer_from(&service, &www_corp())
            .await
            .flags
            .authentic_data()
    );
    assert_eq!(
        dc.heard("www.corp.test", RecordType::A),
        2,
        "the old answer was read"
    );
    tunnels_to(&b, CORP, 853, "proxy B");
}

/// The control of the test above: a reload with the same routes keeps the history, the epoch and
/// the cached answer, so the next question reads the cache. Break: keep no forward at a reload
/// (the epoch moves, and `dc` is asked again).
#[tokio::test]
async fn a_forward_on_the_same_proxy_keeps_its_history_and_its_answers() {
    let (_, dc, peer, settings) = corp_behind_tls().await;
    let a = Fake::socks(peer.socket, Answer::Tunnel, Duration::ZERO).await;
    let forward = validating_forward("corp.test", tls_at(CORP));
    let running = forwarding_through(&settings, socks(a.address), forward);
    let service = DnsService::new().built_with(running.clone());
    assert!(
        answer_from(&service, &www_corp())
            .await
            .flags
            .authentic_data()
    );
    let (generation, epoch) = (
        service.cache_generation(),
        forward_epoch_of(&service, "corp.test"),
    );
    let held = forward_of(&service, "corp.test");

    service.reload(2, running);
    assert_eq!(service.cache_generation(), generation);
    assert_eq!(forward_epoch_of(&service, "corp.test"), epoch);
    assert!(Arc::ptr_eq(
        &forward_of(&service, "corp.test").health,
        &held.health
    ));
    assert!(
        answer_from(&service, &www_corp())
            .await
            .flags
            .authentic_data()
    );
    assert_eq!(dc.heard("www.corp.test", RecordType::A), 1, "asked again");
}

/// A question that started on proxy A and ends after the reload to proxy B stores its answer
/// under the old trust epoch, and the next question does not read it: it goes to `dc` again,
/// through proxy B (review PF-P-002). Proxy A holds its answer to `CONNECT` until the reload has
/// run. Each wait has a deadline of 10 s, and the old question 20 s. The reload moves the cache
/// generation too, because the route of the forward is in the identity (decision 798), so the late
/// answer is stored under the old generation as well. Break: compare the entries alone in the keep
/// of `build_suffix_forwarders` and leave the route out of the identity (the next question reads
/// the late answer).
#[tokio::test]
async fn a_late_answer_of_the_old_proxy_is_not_read_under_the_new_one() {
    let (_, dc, peer, settings) = corp_behind_tls().await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let a = Fake::socks_held(peer.socket, Arc::clone(&gate)).await;
    let b = Fake::socks(peer.socket, Answer::Tunnel, Duration::ZERO).await;
    let forward = validating_forward("corp.test", tls_at(CORP));
    let service = Arc::new(DnsService::new().built_with(forwarding_through(
        &settings,
        socks(a.address),
        forward.clone(),
    )));
    let generation = service.cache_generation();
    let asking = {
        let service = Arc::clone(&service);
        tokio::spawn(async move { answer_from(&service, &www_corp()).await })
    };
    tokio::time::timeout(Duration::from_secs(10), a.heard.acquire())
        .await
        .expect("proxy A heard the question")
        .expect("the semaphore is open")
        .forget();
    service.reload(2, forwarding_through(&settings, socks(b.address), forward));
    assert_ne!(service.cache_generation(), generation);
    // Every tunnel of the old question opens from here on.
    gate.add_permits(100);
    let late = tokio::time::timeout(Duration::from_secs(20), asking)
        .await
        .expect("the old question ended")
        .expect("the old question ran");
    assert!(late.flags.authentic_data(), "{late:?}");
    assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
    assert!(
        b.asked().is_empty(),
        "the old question went through proxy B"
    );

    assert!(
        answer_from(&service, &www_corp())
            .await
            .flags
            .authentic_data()
    );
    assert_eq!(
        dc.heard("www.corp.test", RecordType::A),
        2,
        "the late answer was read"
    );
    tunnels_to(&b, CORP, 853, "proxy B");
}

/// Routes through the HTTP proxy at `at`, for the forwarders, with `user`.
fn http_as(at: SocketAddr, user: &str) -> Routes {
    Routes::new(
        Some(Proxy::new(ProxyKind::Http, at).expect("a proxy")),
        vec![RequestKind::Forwarders],
        Vec::new(),
        Some(user.to_owned()),
    )
    .expect("routes")
}

fn insecure_forward(suffix: &str, to: Entry) -> Forward {
    Forward::new(
        name(suffix),
        to,
        Vec::new(),
        tadoru_core::Dnssec::Insecure { note: None },
        true,
    )
}

/// A `[[forward]]` that does not validate goes through SOCKS5 proxy A, which refuses each
/// `CONNECT`: it answers SERVFAIL, and the failure is held for `failure_ttl`, so a client of
/// another prefix gets it with no new question to proxy A. A reload to proxy B, which tunnels,
/// moves the cache generation, so the failure of A is not read, and the question of a third client
/// answers through B (review PF-A-101, decision 798). Each client asks once, from a prefix of its
/// own, so the hold of one second of a costly failure for its prefix plays no part. Break: leave
/// the route out of the identity of the answers (the generation stays, and the held failure of A
/// answers SERVFAIL).
#[tokio::test]
async fn a_forward_that_does_not_validate_reads_no_failure_of_its_old_proxy() {
    let (_, dc, peer, settings) = corp_behind_tls().await;
    let a = Fake::socks(peer.socket, Answer::Refuse(5), Duration::ZERO).await;
    let b = Fake::socks(peer.socket, Answer::Tunnel, Duration::ZERO).await;
    let forward = insecure_forward("corp.test", tls_at(CORP));
    let service = DnsService::new().built_with(forwarding_through(
        &settings,
        socks(a.address),
        forward.clone(),
    ));
    let www = www_corp();
    let first = answer_as(&service, &www, "192.0.2.10").await;
    assert_eq!(first.rcode(), Rcode::SERVFAIL, "{first:?}");
    let asked = a.accepted();
    assert!(asked >= 1, "proxy A was asked nothing");
    // The control: the failure is held for every client.
    let held = answer_as(&service, &www, "198.51.100.20").await;
    assert_eq!(held.rcode(), Rcode::SERVFAIL, "{held:?}");
    assert_eq!(a.accepted(), asked, "the failure is not held");

    let generation = service.cache_generation();
    service.reload(2, forwarding_through(&settings, socks(b.address), forward));
    assert_ne!(
        service.cache_generation(),
        generation,
        "the generation stayed"
    );
    let message = answer_as(&service, &www, "203.0.113.30").await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    tunnels_to(&b, CORP, 853, "proxy B");
    assert_eq!(dc.heard("www.corp.test", RecordType::A), 1);
    assert_eq!(a.accepted(), asked, "proxy A was asked after the reload");
}

/// A reload that changes the user of the route of a validating `[[forward]]` alone, on one HTTP
/// proxy, keeps the cache generation, because the identity of the answers holds whether a user is
/// set and never the user (review PW-P-009). The route differs, so the forward takes a new history
/// and a new trust epoch, and its answer of the old user is not read: the next question goes to
/// `dc` again (decision 716). Break: compare the entries alone in the keep of
/// `build_suffix_forwarders` (the old epoch answers from the cache), or write the user in the
/// identity (the generation moves).
#[tokio::test]
async fn a_forward_with_another_user_keeps_the_generation_and_takes_a_new_epoch() {
    let (_, dc, peer, settings) = corp_behind_tls().await;
    let proxy = Fake::http(peer.socket, Answer::Tunnel).await;
    let forward = validating_forward("corp.test", tls_at(CORP));
    let service = DnsService::new().built_with(forwarding_through(
        &settings,
        http_as(proxy.address, "a"),
        forward.clone(),
    ));
    assert!(
        answer_from(&service, &www_corp())
            .await
            .flags
            .authentic_data()
    );
    let (generation, epoch) = (
        service.cache_generation(),
        forward_epoch_of(&service, "corp.test"),
    );
    service.reload(
        2,
        forwarding_through(&settings, http_as(proxy.address, "b"), forward),
    );
    assert_eq!(
        service.cache_generation(),
        generation,
        "the generation moved"
    );
    assert_ne!(forward_epoch_of(&service, "corp.test"), epoch);
    assert!(
        answer_from(&service, &www_corp())
            .await
            .flags
            .authentic_data()
    );
    assert_eq!(
        dc.heard("www.corp.test", RecordType::A),
        2,
        "the answer of the old user was read"
    );
    let asked = proxy.asked();
    assert!(asked.len() >= 2, "{asked:?}");
    for request in asked {
        assert_eq!(request.line, format!("CONNECT {CORP}:853 HTTP/1.1"));
    }
}
