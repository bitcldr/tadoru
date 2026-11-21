//! The upstreams of the named form: an encrypted entry with no address, `Addresses::ByProxy`, which
//! a SOCKS5 proxy reaches by its name (`11-console-parity/08-outbound-proxy.md`, task 12, ADR-346).
//! Each name is under `.invalid`, so no resolver of this machine knows it, and
//! [`a_named_upstream_looks_up_nothing_on_this_machine`] watches the lookups of the process.

use std::sync::atomic::{AtomicUsize, Ordering};

use tadoru_core::{EncryptedForwarder, Encryption, PeerName};

use super::*;

const PROXIED: &str = "dns.proxied.invalid";
const OTHER: &str = "other.proxied.invalid";

/// The entry of `Addresses::ByProxy` of `protocol` for `host`, as the cross-file check of task 14
/// makes it, through a SOCKS5 proxy at `proxy`.
fn named(protocol: Encryption, host: &str, proxy: SocketAddr) -> Upstream {
    let Some(PeerName::Host(host)) = PeerName::parse(host) else {
        panic!("{host} is no host name");
    };
    let entry = Forwarder::Encrypted(EncryptedForwarder::by_proxy(protocol, host, None).unwrap());
    let mut upstreams = Upstream::routed(&entry, &routes(ProxyKind::Socks5, proxy, None));
    assert_eq!(upstreams.len(), 1, "{entry}");
    upstreams.remove(0)
}

fn dns_query() -> Encryption {
    Encryption::Https {
        path: tadoru_core::UrlPath::parse("/dns-query").unwrap(),
    }
}

/// An origin of DoT, or of DoH where `http2` is set, whose certificate holds `name`.
async fn origin(name: &'static str, http2: bool) -> Origin {
    Origin::start(Serving {
        holds: Some(name),
        http2,
        ..Serving::default()
    })
    .await
}

/// The one request that `fake` read was `CONNECT` to `name` at `port`, as a name: ATYP 3 and its
/// bytes.
fn asked_for(fake: &Fake, name: &str, port: u16, case: &str) {
    let asked = fake.asked();
    assert_eq!(asked.len(), 1, "{case}");
    assert_eq!(asked[0].kind, Some(3), "{case}");
    assert_eq!(asked[0].address, name.as_bytes(), "{case}");
    assert_eq!(asked[0].port, port, "{case}");
}

/// DoT and DoH entries of the named form go through a fake SOCKS5 proxy, which is asked for the
/// name and the port of the entry, ATYP 3, and the answer comes back through the tunnel. TLS
/// carries the name of the entry. Break: make the peer of a named upstream its first socket, or
/// none, in `Upstream::routed` (no upstream is made, and `named` fails).
#[tokio::test]
async fn a_named_upstream_asks_through_socks5_with_its_name() {
    let dot = origin(PROXIED, false).await;
    let fake = Fake::socks(dot.address, Answer::Tunnel, Duration::ZERO).await;
    let upstream = named(Encryption::Tls, PROXIED, fake.address);
    answered(&ask(&client(&dot.roots), &upstream).await, "dot");
    asked_for(&fake, PROXIED, 853, "dot");
    assert_eq!(dot.names.lock().unwrap().as_slice(), [PROXIED]);

    let doh = origin(PROXIED, true).await;
    let doh_fake = Fake::socks(doh.address, Answer::Tunnel, Duration::ZERO).await;
    let upstream = named(dns_query(), PROXIED, doh_fake.address);
    answered(&ask(&client(&doh.roots), &upstream).await, "doh");
    asked_for(&doh_fake, PROXIED, 443, "doh");
    assert_eq!(doh.names.lock().unwrap().as_slice(), [PROXIED]);
}

/// TLS checks the name of a named upstream (review PF-P-003). The origin's certificate is trusted
/// by the client and holds another name, `other.proxied.invalid`, so the handshake fails with
/// `Certificate`, "the name does not match", on a client of its own and so a pool of its own. The
/// control, an upstream named `other.proxied.invalid` on a fresh client that trusts the same root,
/// gets its answer. Break: take a certificate of any name in the verifier of `TlsClients` (the
/// first case gets an answer).
#[tokio::test]
async fn a_named_upstream_refuses_a_trusted_certificate_of_another_name() {
    let other = origin(OTHER, false).await;
    let fake = Fake::socks(other.address, Answer::Tunnel, Duration::ZERO).await;
    let wrong = named(Encryption::Tls, PROXIED, fake.address);
    match failure(ask(&client(&other.roots), &wrong).await, "a wrong name") {
        UpstreamError::Certificate {
            address, category, ..
        } => {
            assert_eq!(address.to_string(), format!("{PROXIED}:853"));
            assert_eq!(category, "the name does not match");
        }
        error => panic!("a wrong name: {error}"),
    }
    asked_for(&fake, PROXIED, 853, "a wrong name");

    let control = Fake::socks(other.address, Answer::Tunnel, Duration::ZERO).await;
    let right = named(Encryption::Tls, OTHER, control.address);
    answered(&ask(&client(&other.roots), &right).await, "the right name");
    asked_for(&control, OTHER, 853, "the right name");
}

/// A request with a client subnet never goes through a proxy. To an upstream whose route is a
/// SOCKS5 proxy it fails with `Unrouted` before anything is taken: no query, and the proxy accepts
/// no connection. The control, the same request with no option on a client of its own, gets its
/// answer through the same proxy. Break: drop the check of the client subnet in `routable`.
#[tokio::test]
async fn a_client_subnet_never_goes_through_a_proxy() {
    let origin = Origin::start(Serving::default()).await;
    let fake = Fake::socks(origin.address, Answer::Tunnel, Duration::ZERO).await;
    let upstream = routed(
        &format!("tls://{NAME} (192.0.2.141)"),
        &routes(ProxyKind::Socks5, fake.address, None),
    );
    let subnet = dns_proto::ClientSubnet::new("203.0.113.0".parse().unwrap(), 24);
    let carrying = Request {
        client_subnet: Some(subnet),
        ..Request::new(question())
    };
    let client = client(&origin.roots);
    let sends = Sends::within(Allowance::FULL);
    let exchange = tokio::time::timeout(
        client.timeout() + Duration::from_secs(20),
        client.resolve_within(
            &carrying,
            &upstream,
            Instant::now() + client.timeout(),
            &sends,
        ),
    )
    .await
    .expect("the exchange ends");
    assert_eq!(exchange.queries, 0);
    match failure(exchange, "a client subnet") {
        UpstreamError::Unrouted { address } => {
            assert_eq!(address.to_string(), "192.0.2.141:853");
        }
        error => panic!("a client subnet: {error}"),
    }
    assert_eq!(sends.count(), 0);
    assert_eq!(fake.accepted(), 0, "a connection reached the proxy");

    answered(
        &ask(&self::client(&origin.roots), &upstream).await,
        "no option",
    );
    assert_eq!(fake.accepted(), 1);
}

/// The name of the variable that says that the test runs inside the namespaces of the harness.
const INSIDE: &str = "TADORU_LOOKUP_HARNESS";

/// The name of the variable that names the file that the inner run writes once its asserts passed.
const MARKER: &str = "TADORU_LOOKUP_MARKER";

/// What the inner run writes to the marker.
const PASSED: &str = "passed";

/// A named upstream makes no lookup of this machine, on success and on a refusal of the proxy
/// (review PF-P-001). A lookup of the system leaves no trace in the counters of this crate, so the
/// test runs in a network namespace of its own ([`harness`]). There `/etc/resolv.conf` names a
/// fake DNS server on loopback, `/etc/nsswitch.conf` reads `hosts: files dns`, and the sockets of
/// nscd and of systemd-resolved are hidden. Every query to the fake counts. A control lookup first
/// proves that the fake sees the lookups of the process. Then DoT and DoH succeed through the fake
/// SOCKS5 proxy, and DoT fails at a refusal of the proxy, and the fake DNS server counts no query.
/// The inner run writes a marker once its asserts passed, and the outer run reads it, so a run that
/// ran no test fails (review PF-A-001).
///
/// It needs unprivileged user namespaces, `unshare` and `ip`, so `cargo test` leaves it out. The
/// job `lookups` of `scheduled.yml` runs it on Sunday, with
/// `cargo test -p resolver --lib named::a_named_upstream -- --ignored`. Break: look up the name of
/// a named peer in `connections::open_stream` and ignore the result (the count is not 0).
#[test]
#[ignore = "needs unprivileged user and network namespaces, unshare and ip"]
fn a_named_upstream_looks_up_nothing_on_this_machine() {
    if std::env::var_os(INSIDE).is_none() {
        harness();
        return;
    }
    watchdog(90, || async {
        let queries = Arc::new(AtomicUsize::new(0));
        fake_dns(Arc::clone(&queries)).await;
        let control = tokio::time::timeout(
            Duration::from_secs(20),
            tokio::net::lookup_host("harness-control.invalid:53"),
        )
        .await;
        assert!(control.is_ok(), "the control lookup did not end");
        assert!(
            queries.load(Ordering::SeqCst) > 0,
            "the harness does not see the lookups of this process"
        );
        queries.store(0, Ordering::SeqCst);

        let dot = origin(PROXIED, false).await;
        let fake = Fake::socks(dot.address, Answer::Tunnel, Duration::ZERO).await;
        let upstream = named(Encryption::Tls, PROXIED, fake.address);
        answered(&ask(&client(&dot.roots), &upstream).await, "dot");
        asked_for(&fake, PROXIED, 853, "dot");

        let doh = origin(PROXIED, true).await;
        let doh_fake = Fake::socks(doh.address, Answer::Tunnel, Duration::ZERO).await;
        let upstream = named(dns_query(), PROXIED, doh_fake.address);
        answered(&ask(&client(&doh.roots), &upstream).await, "doh");

        // Reply code 4 of RFC 1928: host unreachable.
        let refusing = Fake::socks(dot.address, Answer::Refuse(4), Duration::ZERO).await;
        let upstream = named(Encryption::Tls, PROXIED, refusing.address);
        match failure(ask(&client(&dot.roots), &upstream).await, "a refusal") {
            UpstreamError::Proxy { .. } => {}
            error => panic!("a refusal: {error}"),
        }
        asked_for(&refusing, PROXIED, 853, "a refusal");
        // A lookup that a task started and nobody waited for still reaches the fake. 300 ms on
        // loopback is far past its first datagram.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            queries.load(Ordering::SeqCst),
            0,
            "a named upstream was looked up on this machine"
        );
    });
    // The watchdog returns only where every assert passed.
    let marker = std::env::var_os(MARKER).expect("the harness names the marker");
    std::fs::write(marker, PASSED).unwrap();
}

/// Run this test again inside a user, network and mount namespace of its own, so that every lookup
/// of the process reaches the fake DNS server of the test:
///
/// - loopback is up;
/// - `/etc/resolv.conf` names 127.0.0.1 alone. Where it is a link into `/run/systemd/resolve`, that
///   directory is replaced first by one that holds the same file, so the link reaches it;
/// - `/etc/nsswitch.conf` is that of this machine with `hosts: files dns`, so no module of NSS other
///   than DNS answers a name that `/etc/hosts` does not hold;
/// - the directories of the sockets of nscd and of systemd-resolved are hidden.
///
/// Then it checks the marker that the inner run writes once its asserts passed.
fn harness() {
    let directory = std::env::temp_dir().join(format!("tadoru-lookups-{}", std::process::id()));
    let empty = directory.join("empty");
    let resolve = directory.join("resolve");
    std::fs::create_dir_all(&empty).unwrap();
    std::fs::create_dir_all(&resolve).unwrap();
    let resolv = "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n";
    for file in [
        directory.join("resolv.conf"),
        resolve.join("resolv.conf"),
        resolve.join("stub-resolv.conf"),
    ] {
        std::fs::write(file, resolv).unwrap();
    }
    let mut nsswitch: String = std::fs::read_to_string("/etc/nsswitch.conf")
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.trim_start().starts_with("hosts:"))
        .flat_map(|line| [line, "\n"])
        .collect();
    nsswitch.push_str("hosts: files dns\n");
    std::fs::write(directory.join("nsswitch.conf"), nsswitch).unwrap();
    let marker = directory.join("marker");
    let script = r#"set -e
PATH="$PATH:/usr/sbin:/sbin"
ip link set lo up
if [ -d /run/systemd/resolve ]; then mount --bind "$1/resolve" /run/systemd/resolve; fi
mount --bind "$1/resolv.conf" /etc/resolv.conf
if [ -f /etc/nsswitch.conf ]; then mount --bind "$1/nsswitch.conf" /etc/nsswitch.conf; fi
for nscd in /var/run/nscd /run/nscd; do
    if [ -d "$nscd" ]; then mount --bind "$1/empty" "$nscd"; fi
done
exec "$2" --exact "$3" --ignored --nocapture --test-threads=1"#;
    let test = format!(
        "{}::a_named_upstream_looks_up_nothing_on_this_machine",
        module_path!()
            .split_once("::")
            .map_or(module_path!(), |(_, path)| path)
    );
    let status = std::process::Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--mount", "sh", "-c"])
        .arg(script)
        .arg("sh")
        .arg(&directory)
        .arg(std::env::current_exe().unwrap())
        .arg(&test)
        .env(INSIDE, "1")
        .env(MARKER, &marker)
        .status()
        .expect("unshare runs");
    let written = std::fs::read_to_string(&marker);
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        status.success(),
        "the test inside the harness failed: {status}"
    );
    assert_eq!(
        written.ok().as_deref(),
        Some(PASSED),
        "the run inside the harness ran no test: {test}"
    );
}

/// A DNS server on 127.0.0.1:53, over UDP and TCP, that counts each query and each connection,
/// and answers each datagram REFUSED at once, so a lookup ends.
async fn fake_dns(queries: Arc<AtomicUsize>) {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:53").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:53").await.unwrap();
    let counting = Arc::clone(&queries);
    tokio::spawn(async move {
        let mut buffer = [0u8; 1500];
        while let Ok((length, from)) = udp.recv_from(&mut buffer).await {
            counting.fetch_add(1, Ordering::SeqCst);
            if length < 12 {
                continue;
            }
            let mut reply = buffer[..length].to_vec();
            reply[2] |= 0x80;
            reply[3] = (reply[3] & 0xf0) | 5;
            let _ = udp.send_to(&reply, from).await;
        }
    });
    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp.accept().await {
            queries.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
}
