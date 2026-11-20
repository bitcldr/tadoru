//! The `Alt-Svc` of the TCP doors of the console, with real doors on loopback and clients of our
//! own: which answers carry it, which peers get it, and when a UDP door is named (task 21 of
//! `11-console-parity/07-web-service.md`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::StatusCode;
use axum::http::header::ALT_SVC;
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::*;
use crate::Door;
use crate::tcp::Advert;

/// The name of the certificate of the doors of the tests, which the TCP client asks for.
const NAME: &str = "console.example.test";

/// How long a test waits for what must come.
const AT_MOST: Duration = Duration::from_secs(10);

/// The certificate of the doors: as the TCP doors take it, as the UDP doors take it, and the root
/// of a client.
struct Certificate {
    tls: crate::tls::Live,
    quic: Arc<QuicServerConfig>,
    root: CertificateDer<'static>,
}

fn certificate() -> Certificate {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![NAME.to_owned()]).unwrap();
    let der = params.self_signed(&key).unwrap().der().clone();
    let signing = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap();
    let certified = rustls::sign::CertifiedKey::new(vec![der.clone()], signing);
    let config = crate::tls::server_config(certified.clone()).unwrap();
    Certificate {
        tls: Arc::new(arc_swap::ArcSwapOption::from_pointee(config)),
        quic: crate::tls::quic_config(certified).unwrap(),
        root: der,
    }
}

/// A TCP door on loopback that serves `app` as `door`, with no cap for a peer while `exempt`
/// holds. With `alternatives`, it reads the name of its own address there, and the trust of the
/// configuration of `state`. The door stops when the sender drops.
fn tcp_door(
    app: axum::Router,
    door: Door,
    tls: &crate::tls::Live,
    state: &crate::ApiState,
    alternatives: Option<&Alternatives>,
    exempt: &Arc<AtomicBool>,
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let bound = crate::tcp::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address().unwrap();
    let advert = alternatives.map(|alternatives| Advert {
        alternative: alternatives.of(address),
        live: Arc::clone(&state.live),
    });
    let exempt = Arc::clone(exempt);
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(crate::tcp::serve_app(
        bound,
        door,
        app,
        Arc::clone(tls),
        move |_| exempt.load(Ordering::SeqCst),
        advert,
        async {
            let _ = stopping.await;
        },
        crate::tcp::Limits::default(),
    ));
    (address, stop)
}

/// The same through [`crate::tcp::serve`], the function that the binary calls, with the router of
/// the binary and a peer that is never exempt.
fn served_door(
    door: Door,
    tls: &crate::tls::Live,
    state: &crate::ApiState,
    alternatives: &Alternatives,
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let bound = crate::tcp::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address().unwrap();
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(crate::tcp::serve(
        bound,
        door,
        state.clone(),
        Arc::clone(tls),
        |_| false,
        alternatives.of(address),
        async {
            let _ = stopping.await;
        },
    ));
    (address, stop)
}

/// A client of HTTP/2 on one connection to the door at `address`.
async fn http2(
    address: SocketAddr,
    root: &CertificateDer<'static>,
) -> hyper::client::conn::http2::SendRequest<Body> {
    tokio::time::timeout(AT_MOST, async {
        let stream = crate::tcp::tests::connect(address, root, b"h2").await;
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(connection);
        sender
    })
    .await
    .expect("a connection within its deadline")
}

/// A client of HTTP/1.1 on one connection to the door at `address`.
async fn http1(
    address: SocketAddr,
    root: &CertificateDer<'static>,
) -> hyper::client::conn::http1::SendRequest<Body> {
    tokio::time::timeout(AT_MOST, async {
        let stream = crate::tcp::tests::connect(address, root, b"http/1.1").await;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        sender
    })
    .await
    .expect("a connection within its deadline")
}

/// A `GET` of `path` with the bearer `token`, for HTTP/2.
fn get(path: &str, token: Option<&str>) -> hyper::Request<Body> {
    let mut request = hyper::Request::get(format!("https://{NAME}{path}"));
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    request.body(Body::empty()).unwrap()
}

/// The same for HTTP/1.1, with the path alone and a `Host`.
fn get1(path: &str, token: Option<&str>) -> hyper::Request<Body> {
    let mut request = hyper::Request::get(path).header("host", NAME);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    request.body(Body::empty()).unwrap()
}

/// The status and the `Alt-Svc` of an answer, within [`AT_MOST`].
async fn asked2(
    sender: &mut hyper::client::conn::http2::SendRequest<Body>,
    request: hyper::Request<Body>,
) -> (StatusCode, Option<String>) {
    let answer = tokio::time::timeout(AT_MOST, sender.send_request(request))
        .await
        .expect("an answer within its deadline")
        .unwrap();
    (answer.status(), alt_svc_of(answer.headers()))
}

/// The same over HTTP/1.1. The body is read whole, so the connection can carry the next request.
async fn asked1(
    sender: &mut hyper::client::conn::http1::SendRequest<Body>,
    request: hyper::Request<Body>,
) -> (StatusCode, Option<String>) {
    tokio::time::timeout(AT_MOST, async {
        let answer = sender.send_request(request).await.unwrap();
        let status = answer.status();
        let alt_svc = alt_svc_of(answer.headers());
        let _ = http_body_util::BodyExt::collect(answer.into_body()).await;
        (status, alt_svc)
    })
    .await
    .expect("an answer within its deadline")
}

/// Every `Alt-Svc` field of `headers`, joined, or `None` where there is none.
fn alt_svc_of(headers: &axum::http::HeaderMap) -> Option<String> {
    let fields: Vec<&str> = headers
        .get_all(ALT_SVC)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    (!fields.is_empty()).then(|| fields.join(", "))
}

/// The snapshot that runs in `live`, as the next revision, with `node` read from `text`.
fn publish(live: &config::Live, text: &str) {
    let raw: config::raw::Node = toml::from_str(text).unwrap();
    let node = config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    let mut next = (*live.snapshot()).clone();
    next.revision += 1;
    next.node = node;
    live.publish(next);
}

/// What makes the loopback client a proxy of `api_trust`.
const TRUSTED: &str = "api_trust = [\"127.0.0.1\"]\n";

/// What `Alt-Svc` holds for a UDP door on port 4433.
const ON_4433: &str = "h3=\":4433\"; ma=86400";

/// A direct peer of a door of the console gets the name of its UDP door over HTTP/2 and HTTP/1.1,
/// with the port of the UDP door, which is not the port of the TCP door here. Break: no insert in
/// the handler, or a value built from the port of the TCP door.
#[tokio::test]
async fn a_direct_peer_of_a_console_door_gets_alt_svc_over_http2_and_http1() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let certificate = certificate();
    let alternatives = Alternatives::default();
    let app = crate::router(state.clone(), Door::Console);
    let exempt = Arc::new(AtomicBool::new(false));
    let (address, _stop) = tcp_door(
        app,
        Door::Console,
        &certificate.tls,
        &state,
        Some(&alternatives),
        &exempt,
    );
    let _named = alternatives.name(address, 4433, true);

    let mut two = http2(address, &certificate.root).await;
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, Some(ON_4433.to_owned()))
    );
    let mut one = http1(address, &certificate.root).await;
    assert_eq!(
        asked1(&mut one, get1("/api/server", Some(&token))).await,
        (StatusCode::OK, Some(ON_4433.to_owned()))
    );
}

/// A peer in `api_trust` gets no `Alt-Svc`, and the same peer gets it again once the list drops
/// it, on the same connection. Break: the read of the trust taken out of
/// [`Alternative::header`].
#[tokio::test]
async fn a_peer_of_api_trust_gets_no_alt_svc() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let certificate = certificate();
    let alternatives = Alternatives::default();
    let app = crate::router(state.clone(), Door::Console);
    let exempt = Arc::new(AtomicBool::new(false));
    let (address, _stop) = tcp_door(
        app,
        Door::Console,
        &certificate.tls,
        &state,
        Some(&alternatives),
        &exempt,
    );
    let _named = alternatives.name(address, 4433, true);
    let mut two = http2(address, &certificate.root).await;
    let header = state.live.snapshot().node.api_client_header().to_owned();

    publish(&state.live, TRUSTED);
    let mut request = get("/api/server", Some(&token));
    request.headers_mut().insert(
        header.as_str().parse::<axum::http::HeaderName>().unwrap(),
        "192.0.2.7".parse().unwrap(),
    );
    assert_eq!(asked2(&mut two, request).await, (StatusCode::OK, None));

    publish(&state.live, "");
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, Some(ON_4433.to_owned()))
    );
}

/// A layer of a test around the router of the binary that publishes `during` before the router
/// runs and `after` once it answered, where `flipping` holds.
fn flipping_router(
    state: &crate::ApiState,
    flipping: &Arc<AtomicBool>,
    during: &'static str,
    after: &'static str,
) -> axum::Router {
    let live = Arc::clone(&state.live);
    let flipping = Arc::clone(flipping);
    crate::router(state.clone(), Door::Console).layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let live = Arc::clone(&live);
            let flipping = flipping.load(Ordering::SeqCst);
            async move {
                if flipping {
                    publish(&live, during);
                }
                let answer = next.run(request).await;
                if flipping {
                    publish(&live, after);
                }
                answer
            }
        },
    ))
}

/// A request whose peer is direct when it arrives, trusted when the guard reads it, and direct
/// again when it is answered gets no `Alt-Svc`: the guard took it for a proxy, so its answer goes
/// back through one (review AS-P-001). The 400 `proxy-header` shows that the guard of the binary
/// saw the trust. The control publishes nothing and gets the header. Break: the rule of plan v1,
/// which read the trust before the router and after it, and gave the header here.
#[tokio::test]
async fn a_peer_that_the_guard_took_for_a_proxy_gets_none() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let certificate = certificate();
    let alternatives = Alternatives::default();
    let flipping = Arc::new(AtomicBool::new(false));
    let app = flipping_router(&state, &flipping, TRUSTED, "");
    let exempt = Arc::new(AtomicBool::new(false));
    let (address, _stop) = tcp_door(
        app,
        Door::Console,
        &certificate.tls,
        &state,
        Some(&alternatives),
        &exempt,
    );
    let _named = alternatives.name(address, 4433, true);
    let mut two = http2(address, &certificate.root).await;

    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, Some(ON_4433.to_owned()))
    );
    flipping.store(true, Ordering::SeqCst);
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::BAD_REQUEST, None)
    );
}

/// An answer during which anything was published gets no `Alt-Svc`, also where the peer stays
/// direct throughout, because the door cannot tell which snapshot the guard read. Break: the
/// comparison of the two snapshots taken out, so the trust of the second one alone decides.
#[tokio::test]
async fn an_answer_during_a_publish_gets_none() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let certificate = certificate();
    let alternatives = Alternatives::default();
    let flipping = Arc::new(AtomicBool::new(true));
    let app = flipping_router(&state, &flipping, "", "");
    let exempt = Arc::new(AtomicBool::new(false));
    let (address, _stop) = tcp_door(
        app,
        Door::Console,
        &certificate.tls,
        &state,
        Some(&alternatives),
        &exempt,
    );
    let _named = alternatives.name(address, 4433, true);
    let mut two = http2(address, &certificate.root).await;
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, None)
    );
    flipping.store(false, Ordering::SeqCst);
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, Some(ON_4433.to_owned()))
    );
}

/// Through the function that the binary calls: a door of `api_listen` names nothing, even with a
/// name for its own address, and a door of the console with no name names nothing either. The
/// control is a door of the console with a name. Break: the check of the door in `tcp::serve`
/// taken out.
#[tokio::test]
async fn an_unnamed_door_and_a_door_of_api_listen_get_none() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let certificate = certificate();
    let alternatives = Alternatives::default();

    let (api, _api_stop) = served_door(Door::Api, &certificate.tls, &state, &alternatives);
    let _api_named = alternatives.name(api, 4433, true);
    let mut two = http2(api, &certificate.root).await;
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, None)
    );

    let (console, _console_stop) =
        served_door(Door::Console, &certificate.tls, &state, &alternatives);
    let mut two = http2(console, &certificate.root).await;
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, None)
    );
    let _console_named = alternatives.name(console, 4433, true);
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, Some(ON_4433.to_owned()))
    );
}

/// Each answer of a router carries it: a problem document of the API, a file of the console and
/// the 503 of a timeout. An answer that the door makes itself, the 503 to a proxy that left
/// `api_trust`, does not (review AS-P-005). The timeout is the layer of the binary's router with a
/// limit of a test, because the binary's limit is 30 seconds. Break: the insert limited to an answer
/// of 2xx, or the insert on the answer of the door.
#[tokio::test]
async fn every_answer_of_a_router_carries_it_and_an_answer_of_the_door_does_not() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let certificate = certificate();
    let alternatives = Alternatives::default();
    let exempt = Arc::new(AtomicBool::new(false));

    let (api, _api_stop) = tcp_door(
        crate::router(state.clone(), Door::Console),
        Door::Console,
        &certificate.tls,
        &state,
        Some(&alternatives),
        &exempt,
    );
    let _api_named = alternatives.name(api, 4433, true);
    let mut two = http2(api, &certificate.root).await;
    assert_eq!(
        asked2(&mut two, get("/api/nothing-here", None)).await,
        (StatusCode::NOT_FOUND, Some(ON_4433.to_owned()))
    );

    let (files, _files_stop) = tcp_door(
        crate::console::router(state.clone(), &FILES),
        Door::Console,
        &certificate.tls,
        &state,
        Some(&alternatives),
        &exempt,
    );
    let _files_named = alternatives.name(files, 4433, true);
    let mut two = http2(files, &certificate.root).await;
    assert_eq!(
        asked2(&mut two, get("/", None)).await,
        (StatusCode::OK, Some(ON_4433.to_owned()))
    );

    let slow = axum::Router::new()
        .route(
            "/slow",
            axum::routing::get(|| async {
                tokio::time::sleep(AT_MOST).await;
                "late"
            }),
        )
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            Duration::from_millis(50),
        ));
    let (timing, _timing_stop) = tcp_door(
        slow,
        Door::Console,
        &certificate.tls,
        &state,
        Some(&alternatives),
        &exempt,
    );
    let _timing_named = alternatives.name(timing, 4433, true);
    let mut two = http2(timing, &certificate.root).await;
    assert_eq!(
        asked2(&mut two, get("/slow", None)).await,
        (StatusCode::SERVICE_UNAVAILABLE, Some(ON_4433.to_owned()))
    );

    // The connection opens exempt, and the configuration says the peer is direct, so an answer of
    // the router carries the name. Once the test of the door says the peer is exempt no longer,
    // the door answers 503 itself.
    let leaving = Arc::new(AtomicBool::new(true));
    let (door, _door_stop) = tcp_door(
        crate::router(state.clone(), Door::Console),
        Door::Console,
        &certificate.tls,
        &state,
        Some(&alternatives),
        &leaving,
    );
    let _door_named = alternatives.name(door, 4433, true);
    let mut one = http1(door, &certificate.root).await;
    assert_eq!(
        asked1(&mut one, get1("/api/nothing-here", None)).await,
        (StatusCode::NOT_FOUND, Some(ON_4433.to_owned()))
    );
    leaving.store(false, Ordering::SeqCst);
    assert_eq!(
        asked1(&mut one, get1("/api/nothing-here", None)).await,
        (StatusCode::SERVICE_UNAVAILABLE, None)
    );
}

const fn file(path: &'static str, etag: &'static str) -> console_files::File {
    console_files::File {
        path,
        body: path.as_bytes(),
        content_type: "text/html; charset=utf-8",
        etag,
    }
}

/// The files of a console of the tests, sorted by bytes.
static TABLE: [console_files::File; 2] = [
    file("404.html", "\"t404\""),
    file("index.html", "\"tindex\""),
];

static FILES: console_files::Files = match console_files::Files::new(&TABLE, "default-src 'self'") {
    Some(files) => files,
    None => panic!("the table of the tests is out of order"),
};

/// A UDP door whose certificate is cleared is named no longer, while a TCP connection that was
/// open before keeps answering, and the restore names it again without a new door (review
/// AS-P-002). A door that starts with no certificate is named once one is installed. Break:
/// `Live::install` that leaves the name as it was.
#[tokio::test]
async fn the_name_follows_the_certificate_of_the_udp_door() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let certificate = certificate();
    let places = crate::quic::Places::default();
    let alternatives = places.alternatives();
    let exempt = Arc::new(AtomicBool::new(false));
    let (address, _stop) = tcp_door(
        crate::router(state.clone(), Door::Console),
        Door::Console,
        &certificate.tls,
        &state,
        Some(alternatives),
        &exempt,
    );
    let bound = crate::quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut live = crate::quic::Live::start(bound, Some(Arc::clone(&certificate.quic))).unwrap();
    let port = live.address().unwrap().port();
    live.name(alternatives, address);
    let named = format!("h3=\":{port}\"; ma=86400");

    let mut two = http2(address, &certificate.root).await;
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, Some(named.clone()))
    );
    live.install(None);
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, None)
    );
    live.install(Some(Arc::clone(&certificate.quic)));
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, Some(named.clone()))
    );

    // The same address, named by a door that starts with no certificate.
    drop(live);
    let bound = crate::quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut late = crate::quic::Live::start(bound, None).unwrap();
    let port = late.address().unwrap().port();
    late.name(alternatives, address);
    assert_eq!(alternatives.named(address), None);
    late.install(Some(Arc::clone(&certificate.quic)));
    assert_eq!(
        alternatives.named(address),
        Some(HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400")).unwrap())
    );
}

/// No door is named on a UDP port that a DNS listener holds, on any address, and the name comes
/// back once the port is free again. A port of DNS that is not the door's changes nothing: the
/// control (decision 848). Break: `named` that ignores the ports of DNS.
#[test]
fn no_door_is_named_on_a_udp_port_of_dns() {
    let alternatives = Alternatives::default();
    let address: SocketAddr = "192.0.2.1:5343".parse().unwrap();
    let _named = alternatives.name(address, 5343, true);
    let on = HeaderValue::from_static("h3=\":5343\"; ma=86400");

    alternatives.commit_dns_ports([53, 853]);
    assert_eq!(alternatives.named(address), Some(on.clone()));
    // A preflight holds the port, and its commit keeps it.
    alternatives.hold_candidate([5343]).keep();
    assert_eq!(alternatives.named(address), None);
    assert_eq!(
        alternatives.dns_ports(),
        std::collections::BTreeSet::from([53, 853, 5343])
    );
    alternatives.commit_dns_ports([53, 5343]);
    assert_eq!(alternatives.named(address), None);
    alternatives.commit_dns_ports([53]);
    assert_eq!(alternatives.named(address), Some(on.clone()));
}

/// A preflight whose bind is refused drops the ports of its candidate at once, and keeps those
/// of the revision that runs (review AS-A-103). A later preflight replaces the ports of an earlier
/// one that no commit served. Break: a candidate that keeps its ports when it drops.
#[test]
fn a_refused_preflight_drops_the_ports_of_its_candidate() {
    let alternatives = Alternatives::default();
    let address: SocketAddr = "192.0.2.1:5343".parse().unwrap();
    let _named = alternatives.name(address, 5343, true);
    alternatives.commit_dns_ports([53]);

    let held = alternatives.hold_candidate([5343, 853]);
    assert_eq!(alternatives.named(address), None);
    drop(held);
    assert_eq!(
        alternatives.dns_ports(),
        std::collections::BTreeSet::from([53])
    );
    assert_eq!(
        alternatives.named(address),
        Some(HeaderValue::from_static("h3=\":5343\"; ma=86400"))
    );

    alternatives.hold_candidate([5343]).keep();
    alternatives.hold_candidate([853]).keep();
    assert_eq!(
        alternatives.dns_ports(),
        std::collections::BTreeSet::from([53, 853])
    );
}

/// A copy withdraws only the name that it made: a later name of the same address stands when an
/// older copy drops, and one copy of a name is enough to end it, whichever drops first. Break: a
/// withdrawal by the address alone, or one on the last copy alone.
#[test]
fn an_old_name_does_not_withdraw_a_newer_one() {
    let alternatives = Alternatives::default();
    let address: SocketAddr = "192.0.2.1:5343".parse().unwrap();
    let old = alternatives.name(address, 1000, true);
    let new = alternatives.name(address, 2000, true);
    drop(old);
    assert_eq!(
        alternatives.named(address),
        Some(HeaderValue::from_static("h3=\":2000\"; ma=86400"))
    );
    let copy = new.copy();
    drop(copy);
    assert_eq!(alternatives.named(address), None);
    // A certificate that reaches a withdrawn name does not bring it back.
    new.certify(true);
    assert_eq!(alternatives.named(address), None);
    drop(new);
    assert_eq!(alternatives.named(address), None);
}

/// A copy of an old name that stays alive changes nothing of a newer name of the same address: it
/// neither certifies a newer door that has no certificate, nor silences one that has (review
/// AS-X-104). The newer copy does both. Break: `certify` that does not compare the numbers.
#[test]
fn an_old_name_does_not_certify_a_newer_one() {
    let alternatives = Alternatives::default();
    let address: SocketAddr = "192.0.2.1:5343".parse().unwrap();
    let on = HeaderValue::from_static("h3=\":2000\"; ma=86400");
    let old = alternatives.name(address, 1000, true);
    let new = alternatives.name(address, 2000, false);
    old.certify(true);
    assert_eq!(alternatives.named(address), None);
    new.certify(true);
    assert_eq!(alternatives.named(address), Some(on.clone()));
    old.certify(false);
    assert_eq!(alternatives.named(address), Some(on));
    new.certify(false);
    assert_eq!(alternatives.named(address), None);
}

/// While the latch of the UDP doors holds, every attempt over HTTP/3 is refused, so a TCP door
/// names its UDP door no longer, and sends no `clear` either (review AS-X-101). The control is the
/// answer before the latch, on the same connection. Break: `named` that does not read the latch, or
/// a table of `Places` with a latch of its own.
#[tokio::test]
async fn the_latch_of_the_udp_doors_ends_every_name() {
    let (_dir, state, _manager, token) = crate::testing::served();
    let certificate = certificate();
    let places = crate::quic::Places::default();
    let alternatives = places.alternatives().clone();
    let exempt = Arc::new(AtomicBool::new(false));
    let (address, _stop) = tcp_door(
        crate::router(state.clone(), Door::Console),
        Door::Console,
        &certificate.tls,
        &state,
        Some(&alternatives),
        &exempt,
    );
    let _named = alternatives.name(address, 4433, true);
    let mut two = http2(address, &certificate.root).await;
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, Some(ON_4433.to_owned()))
    );
    places.latch_for_tests();
    assert_eq!(
        asked2(&mut two, get("/api/server", Some(&token))).await,
        (StatusCode::OK, None)
    );
}

/// The close of the process ends every name, and a name after it names nothing (review AS-A-102).
/// Break: `close` that keeps the names, or `name` that ignores it.
#[test]
fn a_closed_table_names_nothing() {
    let alternatives = Alternatives::default();
    let address: SocketAddr = "192.0.2.1:5343".parse().unwrap();
    let _before = alternatives.name(address, 5343, true);
    assert_eq!(
        alternatives.named(address),
        Some(HeaderValue::from_static("h3=\":5343\"; ma=86400"))
    );
    alternatives.close();
    assert_eq!(alternatives.named(address), None);
    let _after = alternatives.name(address, 5343, true);
    assert_eq!(alternatives.named(address), None);
}

/// A client of `h3` at `address` that trusts `root`, and its connection.
async fn h3_client(
    address: SocketAddr,
    root: CertificateDer<'static>,
) -> (
    h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    quinn::Connection,
) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let connection = tokio::time::timeout(AT_MOST, endpoint.connect(address, NAME).unwrap())
        .await
        .expect("a handshake within its deadline")
        .unwrap();
    let (mut driver, send) = tokio::time::timeout(
        AT_MOST,
        h3::client::new(h3_quinn::Connection::new(connection.clone())),
    )
    .await
    .expect("a setup of HTTP/3 within its deadline")
    .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        drop(endpoint);
    });
    (send, connection)
}

/// An answer over HTTP/3 never names a UDP door, through the router of the binary, while the TCP
/// door of the same address names it: the control (review AS-P-005). Break: the insert moved out of
/// the TCP door into the router, as a layer.
#[tokio::test]
async fn an_answer_over_http3_carries_no_alt_svc() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let certificate = certificate();
    let places = crate::quic::Places::default();
    let alternatives = places.alternatives().clone();
    let exempt = Arc::new(AtomicBool::new(false));
    let (tcp, _tcp_stop) = tcp_door(
        crate::router(state.clone(), Door::Console),
        Door::Console,
        &certificate.tls,
        &state,
        Some(&alternatives),
        &exempt,
    );
    let bound = crate::quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut live = crate::quic::Live::start(bound, Some(Arc::clone(&certificate.quic))).unwrap();
    let udp = live.address().unwrap();
    live.name(&alternatives, tcp);
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(crate::quic::serve_app(
        live.accepting(),
        Door::Console,
        crate::router(state.clone(), Door::Console),
        places.clone(),
        |_| false,
        async {
            let _ = stopping.await;
        },
    ));

    let (mut asking, _connection) = h3_client(udp, certificate.root.clone()).await;
    let answer = tokio::time::timeout(AT_MOST, async {
        let mut stream = asking
            .send_request(
                axum::http::Request::get(format!("https://{NAME}/api/nothing-here"))
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        stream.finish().await.unwrap();
        stream.recv_response().await.unwrap()
    })
    .await
    .expect("an answer within its deadline");
    assert_eq!(answer.status(), StatusCode::NOT_FOUND);
    assert_eq!(alt_svc_of(answer.headers()), None);

    let mut two = http2(tcp, &certificate.root).await;
    assert_eq!(
        asked2(&mut two, get("/api/nothing-here", None)).await,
        (
            StatusCode::NOT_FOUND,
            Some(format!("h3=\":{}\"; ma=86400", udp.port()))
        )
    );
    drop(stop);
}

/// The end of the accept loop of a UDP door ends its name, while its `Live` still exists, so a
/// loop that ends on its own names nothing. The control is the name while the loop runs. Break:
/// `Accepting` with no copy of the name.
#[tokio::test]
async fn a_door_withdraws_its_name_when_its_loop_ends() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let certificate = certificate();
    let places = crate::quic::Places::new(crate::quic::Limits {
        drain: Duration::from_millis(50),
        ..crate::quic::Limits::default()
    });
    let alternatives = places.alternatives().clone();
    let address: SocketAddr = "192.0.2.1:5343".parse().unwrap();
    let bound = crate::quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut live = crate::quic::Live::start(bound, Some(Arc::clone(&certificate.quic))).unwrap();
    let port = live.address().unwrap().port();
    live.name(&alternatives, address);
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(crate::quic::serve_app(
        live.accepting(),
        Door::Console,
        crate::router(state, Door::Console),
        places,
        |_| false,
        async {
            let _ = stopping.await;
        },
    ));
    tokio::task::yield_now().await;
    assert_eq!(
        alternatives.named(address),
        Some(HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400")).unwrap())
    );
    drop(stop);
    tokio::time::timeout(AT_MOST, task)
        .await
        .expect("the door stops within its deadline")
        .unwrap();
    assert_eq!(alternatives.named(address), None);
    drop(live);
}
