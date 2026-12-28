//! The `Alt-Svc` of the TCP doors of the console in the listener set: the name of each UDP door
//! after its commit and not before, its end with the commit that stops the door and with the stop
//! of the process, the ports of the DNS listeners, a proxy of `api_trust`, and the real `PATCH`
//! that turns `console_http3` on and off.

use super::*;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// A snapshot of `revision`: `listen` on `listen`, the doors of the console on `console`, the
/// doors of the API on `api`, `console_http3` as `http3` says, the text `extra`, and the two
/// certificate files.
fn doors_with(
    revision: u64,
    listen: &[SocketAddr],
    (api, console): (&[SocketAddr], &[SocketAddr]),
    http3: bool,
    extra: &str,
    (certificate, key): (&std::path::Path, &std::path::Path),
) -> Snapshot {
    let raw: settings::raw::Node = toml::from_str(&node_text(
        listen,
        (api, console),
        http3,
        extra,
        (certificate, key),
    ))
    .unwrap();
    let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    Snapshot::new(
        Revision::new(revision),
        node,
        Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// The text of the `node.toml` of [`doors_with`].
fn node_text(
    listen: &[SocketAddr],
    (api, console): (&[SocketAddr], &[SocketAddr]),
    http3: bool,
    extra: &str,
    (certificate, key): (&std::path::Path, &std::path::Path),
) -> String {
    let list = |addresses: &[SocketAddr]| {
        addresses
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "listen = [{}]\nudp_workers = 1\nmetrics_listen = \"\"\n\
         api_listen = [{}]\nconsole_listen = [{}]\nconsole_http3 = {http3}\n{extra}\
         tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        list(listen),
        list(api),
        list(console),
        certificate.display().to_string(),
        key.display().to_string(),
    )
}

/// The `Alt-Svc` and the status of the answer of a door at `address` to a `GET` of
/// `/api/server` over HTTP/1.1, within the deadline of [`read_path`].
async fn alt_svc_at(address: SocketAddr) -> (http::StatusCode, Option<String>) {
    let (answer, _) = read_path(address, "/api/server").await.unwrap();
    let alt_svc = answer
        .headers()
        .get(http::header::ALT_SVC)
        .map(|value| value.to_str().unwrap().to_owned());
    (answer.status(), alt_svc)
}

/// What `Alt-Svc` holds for the UDP door at `address`.
fn h3_of(address: SocketAddr) -> String {
    format!("h3=\":{}\"; ma=86400", address.port())
}

/// What the table of the listener set names for `address` now, read at once.
fn named(listeners: &Listeners, address: SocketAddr) -> Option<String> {
    listeners
        .udp_places
        .alternatives()
        .named(address)
        .map(|value| value.to_str().unwrap().to_owned())
}

/// A listener set whose doors serve the state of an API, that state, and a set of DNS listeners.
fn listening() -> (
    Arc<Listeners>,
    DnsService,
    (tempfile::TempDir, api::ApiState),
) {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let (state_dir, state) = api_state();
    listeners.serve_doors(state.clone());
    (listeners, DnsService::new(), (state_dir, state))
}

/// The TCP door of an address names its UDP door only once the commit served it, never after
/// the preflight alone, and never on a door of `api_listen`. A revision that moves the address
/// ends the old name in its commit and names the new address only then, and a revision that
/// turns `console_http3` off ends the name before its commit returns. Each
/// table is read at once after the call, in the one thread of the test, so no task of a door runs
/// in between. Break: the name taken at the preflight; no end of the name in `forget_door`, so
/// only the end of the accept loop ends it.
#[tokio::test]
async fn alt_svc_names_a_udp_door_from_its_commit_until_it_goes() {
    let (listeners, service, _state_dir) = listening();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let files = (chain.as_path(), key.as_path());
    let plain = free_address();
    let door = free_address();
    let api_door = free_address();

    let off = doors_with(1, &[plain], (&[api_door], &[door]), false, "", files);
    apply(&listeners, &off, &service);
    assert_eq!(alt_svc_at(door).await, (http::StatusCode::OK, None));

    let on = doors_with(2, &[plain], (&[api_door], &[door]), true, "", files);
    listeners.bind_for(&on, loaded(&on)).unwrap();
    assert_eq!(named(&listeners, door), None, "named at the preflight");
    assert_eq!(alt_svc_at(door).await, (http::StatusCode::OK, None));
    listeners.commit(&on, &service);
    assert_eq!(named(&listeners, door), Some(h3_of(door)));
    assert_eq!(
        alt_svc_at(door).await,
        (http::StatusCode::OK, Some(h3_of(door)))
    );
    assert_eq!(alt_svc_at(api_door).await, (http::StatusCode::OK, None));

    let moved = free_address();
    let next = doors_with(3, &[plain], (&[api_door], &[moved]), true, "", files);
    listeners.bind_for(&next, loaded(&next)).unwrap();
    assert_eq!(named(&listeners, moved), None, "named at the preflight");
    assert_eq!(named(&listeners, door), Some(h3_of(door)));
    listeners.commit(&next, &service);
    assert_eq!(
        named(&listeners, door),
        None,
        "the old name outlived its commit"
    );
    assert_eq!(named(&listeners, moved), Some(h3_of(moved)));
    assert_eq!(
        alt_svc_at(moved).await,
        (http::StatusCode::OK, Some(h3_of(moved)))
    );

    let again = doors_with(4, &[plain], (&[api_door], &[moved]), false, "", files);
    apply(&listeners, &again, &service);
    assert_eq!(
        named(&listeners, moved),
        None,
        "the name outlived its commit"
    );
    assert_eq!(alt_svc_at(moved).await, (http::StatusCode::OK, None));
}

/// The stop of the process ends every name in its first step, while the task of each door, which
/// holds the other copy of the name, still runs. Then the accept loop ends and
/// the UDP port of the door comes free. Break: a `Live` that `close_doors` leaks,
/// which keeps the socket of its endpoint; or no close of the table, with a `Live` whose drop leaves
/// its name.
#[tokio::test]
async fn the_stop_of_the_process_ends_every_name_at_once() {
    let (listeners, service, _state_dir) = listening();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let files = (chain.as_path(), key.as_path());
    let plain = free_address();
    let door = free_address();
    let on = doors_with(1, &[plain], (&[], &[door]), true, "", files);
    apply(&listeners, &on, &service);
    assert_eq!(named(&listeners, door), Some(h3_of(door)));

    let closing = listeners.close_doors(CLOSE_FLUSH);
    let mut closing = std::pin::pin!(closing);
    // One poll, so the close starts and no other task runs before the read.
    let first = std::future::poll_fn(|cx| std::task::Poll::Ready(closing.as_mut().poll(cx))).await;
    assert_eq!(named(&listeners, door), None);
    if first.is_pending() {
        closing.await;
    }
    assert!(udp_frees(door).await, "the stopped door kept its UDP port");
}

/// A revision that commits after the stop of the process began starts no UDP door and names none:
/// the close of the doors would not reach it. Its socket is free
/// at once, and no QUIC handshake finishes there. The control is the door of the revision before
/// the stop. Break: no close of the table in `close_doors`; no check of the table at the start of a
/// door.
#[tokio::test]
async fn a_commit_after_the_stop_of_the_process_names_nothing() {
    let (listeners, service, _state_dir) = listening();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let files = (chain.as_path(), key.as_path());
    let plain = free_address();
    let door = free_address();
    let on = doors_with(1, &[plain], (&[], &[door]), true, "", files);
    apply(&listeners, &on, &service);
    assert_eq!(named(&listeners, door), Some(h3_of(door)));
    tokio::time::timeout(AT_MOST, listeners.close_doors(CLOSE_FLUSH))
        .await
        .unwrap();

    let late = free_address();
    let after = doors_with(2, &[plain], (&[], &[door, late]), true, "", files);
    apply(&listeners, &after, &service);
    assert_eq!(named(&listeners, late), None);
    assert!(udp_free(late), "a door started after the stop");
    assert!(read_over_http3(late, "/api/server").await.is_none());
    assert_eq!(alt_svc_at(late).await, (http::StatusCode::OK, None));
}

/// A preflight whose bind is refused drops the UDP ports of the DNS listeners that it named, so a
/// door that a DNS listener of that refused revision would have shadowed is named again at once.
/// Break: ports of a candidate that stay after a refused bind.
#[tokio::test]
async fn a_refused_preflight_leaves_the_ports_of_the_revision_that_runs() {
    let (listeners, service, _state_dir) = listening();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let files = (chain.as_path(), key.as_path());
    let plain = free_address();
    let door = free_address();
    let on = doors_with(1, &[plain], (&[], &[door]), true, "", files);
    apply(&listeners, &on, &service);
    assert_eq!(named(&listeners, door), Some(h3_of(door)));

    // A DNS listener of HTTP/3 on the port of the door, at another address, and a new door on an
    // address that something else holds, so the preflight fails. Without IPv6 loopback, it fails
    // at the first bind; either way the ports were held before any bind.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy = taken.local_addr().unwrap();
    let shadowing = format!("http3_listen = [\"[::1]:{}\"]\n", door.port());
    let refused = doors_with(2, &[plain], (&[], &[door, busy]), true, &shadowing, files);
    assert!(listeners.bind_for(&refused, loaded(&refused)).is_err());
    assert_eq!(
        listeners.udp_places.alternatives().dns_ports(),
        std::collections::BTreeSet::from([plain.port()])
    );
    assert_eq!(named(&listeners, door), Some(h3_of(door)));
    drop(taken);
}

/// A proxy of `api_trust` gets no `Alt-Svc` from the listener set: the 400 `proxy-header` shows that
/// the door took the client for a proxy. The control is the same door with no `api_trust`. Break:
/// a door that names the UDP door without the trust of the configuration.
#[tokio::test]
async fn a_proxy_of_api_trust_gets_no_alt_svc_from_a_door_of_the_console() {
    let (listeners, service, (_state_dir, state)) = listening();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let files = (chain.as_path(), key.as_path());
    let plain = free_address();
    let door = free_address();
    let trusting = doors_with(
        1,
        &[plain],
        (&[], &[door]),
        true,
        "api_trust = [\"127.0.0.1\"]\n",
        files,
    );
    apply(&listeners, &trusting, &service);
    assert_eq!(named(&listeners, door), Some(h3_of(door)));
    // The doors read the trust from the state of the API.
    state.live.publish(trusting.clone());
    assert_eq!(
        alt_svc_at(door).await,
        (http::StatusCode::BAD_REQUEST, None)
    );
    state
        .live
        .publish(doors_with(2, &[plain], (&[], &[door]), true, "", files));
    assert_eq!(
        alt_svc_at(door).await,
        (http::StatusCode::OK, Some(h3_of(door)))
    );
}

/// Whether `address`, of the other family, can be bound over UDP and TCP now.
fn free_over_both(address: SocketAddr) -> bool {
    std::net::UdpSocket::bind(address).is_ok() && std::net::TcpListener::bind(address).is_ok()
}

/// No door is named while a DNS listener holds its UDP port on another address of the node, in
/// the other family here: `listen`, `quic_listen` and `http3_listen` alike, which
/// `Node::validate` allows. The set of ports widens at the preflight, before the
/// DNS listener binds, and the name comes back once a revision drops the listener. Break: no
/// widening in `bind_checked`, or ports read from the address of the door alone.
#[tokio::test]
async fn no_door_is_named_on_a_udp_port_that_a_dns_listener_holds() {
    for list in ["listen", "quic_listen", "http3_listen"] {
        let (listeners, service, _state_dir) = listening();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let files = (chain.as_path(), key.as_path());
        let plain = free_address();
        let door = free_address();
        let other = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, door.port()));
        if !free_over_both(other) {
            eprintln!("skipped: {other} cannot be bound on this machine");
            return;
        }
        let alone = doors_with(1, &[plain], (&[], &[door]), true, "", files);
        apply(&listeners, &alone, &service);
        assert_eq!(named(&listeners, door), Some(h3_of(door)), "{list}");

        let (listen, extra) = match list {
            "listen" => (vec![plain, other], String::new()),
            _ => (vec![plain], format!("{list} = [\"{other}\"]\n")),
        };
        let held = doors_with(2, &listen, (&[], &[door]), true, &extra, files);
        listeners.bind_for(&held, loaded(&held)).unwrap();
        assert_eq!(named(&listeners, door), None, "{list}: the preflight");
        listeners.commit(&held, &service);
        assert_eq!(named(&listeners, door), None, "{list}: the commit");
        assert_eq!(
            alt_svc_at(door).await,
            (http::StatusCode::OK, None),
            "{list}"
        );

        let free = doors_with(3, &[plain], (&[], &[door]), true, "", files);
        apply(&listeners, &free, &service);
        assert_eq!(
            alt_svc_at(door).await,
            (http::StatusCode::OK, Some(h3_of(door))),
            "{list}"
        );
    }
}

/// A token of an administrator, for the `PATCH` of [`the_patch_of_console_http3_answers_with_no_alt_svc`].
const ADMIN: &str = "admintoken.ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

/// One request over HTTP/1.1 to the door at `address`, with the token of [`ADMIN`], answered whole
/// within 10 seconds: its status and its `Alt-Svc`.
async fn ask_door(
    address: SocketAddr,
    method: &str,
    body: &'static str,
) -> (http::StatusCode, Option<String>) {
    let stream = door_connection(address).await.unwrap();
    let request = http::Request::builder()
        .method(method)
        .uri("/api/node")
        .header("host", "dns.example.test")
        .header("authorization", format!("Bearer {ADMIN}"))
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from_static(
            body.as_bytes(),
        )))
        .unwrap();
    let asked = async {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(connection);
        let answer = sender.send_request(request).await.unwrap();
        let status = answer.status();
        let alt_svc = answer
            .headers()
            .get(http::header::ALT_SVC)
            .map(|value| value.to_str().unwrap().to_owned());
        let _ = http_body_util::BodyExt::collect(answer.into_body()).await;
        (status, alt_svc)
    };
    tokio::time::timeout(AT_MOST, asked).await.unwrap()
}

/// The real `PATCH` of `console_http3`, through a manager whose preflight and commit are those of
/// the listener set, as the start wires them: the answer of the `PATCH` that turns it on carries no
/// `Alt-Svc`, because the configuration moved during it, and the next request names the door. The
/// answer of the `PATCH` that turns it off carries none, and the name is gone once that answer
/// arrived. Break: the comparison of the two snapshots of the door taken out, so
/// the answer that turned it on names the door; or no end of the name in `forget_door`.
#[tokio::test]
async fn the_patch_of_console_http3_answers_with_no_alt_svc() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let door = free_address();

    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    std::fs::write(
        roots.config.path.join("node.toml"),
        node_text(&[plain], (&[], &[door]), false, "", (&chain, &key)),
    )
    .unwrap();
    let live = Arc::new(settings::Live::starting());
    let binding = Arc::clone(&listeners);
    let committing = Arc::clone(&listeners);
    let manager = Arc::new(
        config::ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live))
            .with_preflight(Box::new(move |snapshot: &Snapshot| {
                binding
                    .bind_for(snapshot, loaded(snapshot))
                    .map_err(config::MachineRefusal::Bind)
            }))
            .with_commit(Box::new(move |snapshot: &Snapshot| {
                committing.commit(snapshot, &service);
            })),
    );
    manager.adopt(UnixSeconds::new(100)).unwrap();

    let (_state_dir, mut state) = api_state();
    let by = tadoru_core::Acting::cli("test", "test");
    let account = state
        .auth
        .create_account(
            "operator",
            tadoru_core::Role::Admin,
            None,
            None,
            state::Vouch::Host,
            &by,
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
    let presented = tadoru_core::Presented::parse(ADMIN).unwrap();
    state
        .auth
        .put_token(
            &state::Token {
                id: presented.id,
                verifier: tadoru_core::hash_token(&presented.secret),
                kind: state::TokenKind::Api,
                label: None,
                account: Some(account.id),
                created_at: UnixSeconds::new(100),
                expires_at: None,
                spent_at: None,
            },
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(100),
        )
        .unwrap();
    state.config = manager;
    state.live = live;
    listeners.serve_doors(state);

    assert_eq!(
        ask_door(door, "PATCH", r#"{"console_http3": true}"#).await,
        (http::StatusCode::OK, None)
    );
    assert_eq!(named(&listeners, door), Some(h3_of(door)));
    assert_eq!(
        ask_door(door, "GET", "").await,
        (http::StatusCode::OK, Some(h3_of(door)))
    );
    assert_eq!(
        ask_door(door, "PATCH", r#"{"console_http3": false}"#).await,
        (http::StatusCode::OK, None)
    );
    assert_eq!(named(&listeners, door), None);
    assert_eq!(
        ask_door(door, "GET", "").await,
        (http::StatusCode::OK, None)
    );
}
