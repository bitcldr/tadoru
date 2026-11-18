//! Tests of the query of `tadoru dig` (11.03 task 17): each option reaches its field of the query,
//! the default server of `node.toml`, a lookup through the resolver that the test gives, a
//! certificate for another name, each transport of a host name, and an answer over each of the six
//! transports (task 19).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use api::dns_client::{DnsClientAttemptOutcome, DnsClientOutcome, DnsClientTransport};
use dns_proto::{Class, RecordType};
use resolver::Recursion;
use resolver::dns_client::{AfterTruncation, ClientEdns, ClientProtocol, ClientQuery};
use resolver::testing::Peer;
use tadoru_core::{AttemptTime, PayloadSize, PlainTransport};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

/// The longest that a test waits for one query, past its own deadline of 15 seconds.
const WAIT: Duration = Duration::from_secs(30);

/// Options with `server` and `name` alone.
fn options(server: &str, name: &str) -> DnsClientQuery {
    DnsClientQuery {
        server: Some(server.to_owned()),
        name: Some(name.to_owned()),
        ..DnsClientQuery::default()
    }
}

/// A default server that the test does not expect to be asked for.
fn no_default() -> Result<SocketAddr, String> {
    Err(String::from("the default server was read"))
}

/// A lookup that the test does not expect to run.
async fn no_lookup(_: String, _: u16) -> std::io::Result<Vec<IpAddr>> {
    Err(std::io::Error::other("a lookup ran"))
}

/// Plain transports, with no TLS client.
fn plain() -> Transports {
    Transports::new(resolver::SocketBudget::new(8))
}

/// Transports whose TLS clients trust the root of `peer` alone.
fn trusting(peer: &Peer) -> Transports {
    let clients = resolver::TlsClients::new(peer.roots.clone()).unwrap();
    plain().with_tls(&clients)
}

/// The reply of one question with QR set, from the octets of the query.
fn echoed(query: &[u8]) -> Vec<u8> {
    let mut reply = query.to_vec();
    reply[2] |= 0x80;
    reply
}

/// Ask, and wait no longer than [`WAIT`].
async fn asked<D, L, LFut>(
    options: DnsClientQuery,
    default: D,
    transports: &Transports,
    lookup: L,
) -> Result<DnsClientReply, NotAsked>
where
    D: FnOnce() -> Result<SocketAddr, String>,
    L: FnOnce(String, u16) -> LFut,
    LFut: Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    let request = prepared(options, default)?;
    tokio::time::timeout(WAIT, ask(request, transports, lookup))
        .await
        .expect("the query ends by its deadline")
}

/// A server of this test on 127.0.0.1 over UDP, which answers each query with its own octets and
/// QR set, and keeps the last query in `seen`.
async fn echo_over_udp(seen: Arc<Mutex<Vec<u8>>>) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 4096];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            *seen.lock().unwrap() = buffer[..length].to_vec();
            let _ = socket.send_to(&echoed(&buffer[..length]), from).await;
        }
    });
    address
}

/// A server of this test on 127.0.0.1 over TCP, which answers each query on a connection with its
/// own octets and QR set.
async fn echo_over_tcp() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut length = [0; 2];
                while stream.read_exact(&mut length).await.is_ok() {
                    let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
                    if stream.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    let reply = echoed(&query);
                    let mut framed = u16::try_from(reply.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&reply);
                    if stream.write_all(&framed).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    address
}

/// A port on 127.0.0.1 where nothing listens over UDP, as far as the test can make one.
fn closed_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A config root in a new directory, whose `node.toml` holds `text`.
fn config_root(text: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(config::node::FILE), text).unwrap();
    dir
}

/// The query that `options` make, pinned as `tadoru dig` pins it.
async fn query_of(options: DnsClientQuery) -> ClientQuery {
    let request = match prepared(options, no_default) {
        Ok(request) => request,
        Err(not_asked) => panic!("the options are refused: {not_asked:?}"),
    };
    let Ok((server, _)) = pin(&request, Instant::now() + WAIT, no_lookup).await else {
        panic!("the server of the options does not pin");
    };
    client_query(&request, server)
}

/// Every option left out gives the query of the route's defaults, and each option set changes its
/// own field to the value that it names. Break: `recursion` read inverted, or `payload_size`
/// dropped for the default.
#[tokio::test]
async fn each_option_builds_its_field() {
    let defaults = query_of(options("192.0.2.1", "Www.Example.com")).await;
    assert_eq!(
        defaults.server.address(),
        "192.0.2.1:53".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        defaults.server.protocol(),
        &ClientProtocol::Plain(PlainTransport::Udp)
    );
    assert_eq!(defaults.question.name().to_string(), "Www.Example.com.");
    assert_eq!(defaults.question.qtype(), RecordType::A);
    assert_eq!(defaults.question.qclass(), Class::IN);
    assert_eq!(defaults.recursion, Recursion::Desired);
    assert!(!defaults.checking_disabled);
    assert_eq!(
        defaults.edns,
        Some(ClientEdns {
            payload_size: PayloadSize::new(1232).unwrap(),
            dnssec_ok: false,
        })
    );
    assert_eq!(defaults.after_truncation, AfterTruncation::AskOverTcp);
    assert_eq!(
        defaults.attempt_time,
        AttemptTime::new(Duration::from_millis(3000)).unwrap()
    );

    let set = query_of(DnsClientQuery {
        transport: Some(String::from("tcp")),
        qtype: Some(String::from("MX")),
        class: Some(String::from("CH")),
        recursion: Some(false),
        checking_disabled: Some(true),
        dnssec: Some(true),
        payload_size: Some(4096),
        tcp_after_truncation: Some(false),
        timeout_ms: Some(250),
        ..options("192.0.2.1:5353", "example.com")
    })
    .await;
    assert_eq!(
        set.server.address(),
        "192.0.2.1:5353".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        set.server.protocol(),
        &ClientProtocol::Plain(PlainTransport::Tcp)
    );
    assert_eq!(set.question.qtype(), RecordType::MX);
    assert_eq!(set.question.qclass(), Class::CH);
    assert_eq!(set.recursion, Recursion::Clear);
    assert!(set.checking_disabled);
    assert_eq!(
        set.edns,
        Some(ClientEdns {
            payload_size: PayloadSize::new(4096).unwrap(),
            dnssec_ok: true,
        })
    );
    assert_eq!(set.after_truncation, AfterTruncation::Keep);
    assert_eq!(
        set.attempt_time,
        AttemptTime::new(Duration::from_millis(250)).unwrap()
    );

    let bare = query_of(DnsClientQuery {
        edns: Some(false),
        ..options("192.0.2.1", "example.com")
    })
    .await;
    assert_eq!(bare.edns, None, "no OPT record without edns");
}

/// An option that the route refuses is refused here with the same refusal, before any lookup or
/// read of `node.toml`, and a default server that does not read asks nothing. Break: fill the
/// default server before the check of a given one.
#[tokio::test]
async fn a_refused_option_asks_nothing() {
    let refused = asked(
        DnsClientQuery {
            dnssec: Some(true),
            edns: Some(false),
            ..options("dns.example.test", "example.com")
        },
        no_default,
        &plain(),
        no_lookup,
    )
    .await;
    assert!(
        matches!(
            refused,
            Err(NotAsked::Query(QueryRefusal::DnssecWithoutEdns))
        ),
        "{refused:?}"
    );
    let refused = asked(
        options("tls://dns.example.test:53", "example.com"),
        no_default,
        &plain(),
        no_lookup,
    )
    .await;
    match refused {
        Err(NotAsked::Query(refusal)) => assert_eq!(refusal.field(), "server"),
        other => panic!("a TLS server on port 53 is asked: {other:?}"),
    }
    let unread = asked(
        DnsClientQuery {
            server: None,
            ..options("", "example.com")
        },
        || Err(String::from("SENTINEL-NODE")),
        &plain(),
        no_lookup,
    )
    .await;
    match unread {
        Err(NotAsked::Server(words)) => assert_eq!(words, "SENTINEL-NODE"),
        other => panic!("a default server that does not read is asked: {other:?}"),
    }
}

/// With no `--server`, the query goes to the first address of `listen` in `node.toml`, and the
/// server there answers with the question the options named. Break: take the last address of
/// `listen`, or drop the DO bit.
#[tokio::test]
async fn a_query_against_a_running_server_answers() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let server = echo_over_udp(Arc::clone(&seen)).await;
    let root = config_root(&format!(
        "listen = [\"127.0.0.1:{}\", \"127.0.0.1:1\"]\n",
        server.port()
    ));
    let reply = asked(
        DnsClientQuery {
            server: None,
            dnssec: Some(true),
            ..options("", "Answer.Test")
        },
        || default_server(root.path()),
        &plain(),
        no_lookup,
    )
    .await
    .unwrap();
    assert_eq!(reply.outcome, DnsClientOutcome::Answered, "{reply:?}");
    assert_eq!(reply.server.address, Some(server.ip()));
    assert_eq!(reply.server.port, server.port());
    let message = reply.message.expect("the message of the answer");
    assert_eq!(message.question[0].name, "Answer.Test.");
    let edns = message.edns.expect("the echoed OPT record");
    assert!(edns.dnssec_ok, "the query carried the DO bit");
    let query = seen.lock().unwrap().clone();
    assert_eq!(query[2] & 0x01, 0x01, "RD is set in the query");
}

/// With no server where `node.toml` points, the attempt finds nothing there: `unreachable`, with
/// the address and the port of the file. Break: read the port of the fallback in place of the file.
#[tokio::test]
async fn a_query_with_no_server_there_is_unreachable() {
    let port = closed_port();
    let root = config_root(&format!("listen = [\"127.0.0.1:{port}\"]\n"));
    let reply = asked(
        DnsClientQuery {
            server: None,
            timeout_ms: Some(2000),
            ..options("", "example.com")
        },
        || default_server(root.path()),
        &plain(),
        no_lookup,
    )
    .await
    .unwrap();
    assert_eq!(reply.outcome, DnsClientOutcome::Unreachable, "{reply:?}");
    assert_eq!(reply.server.port, port);
    assert_eq!(reply.attempts.len(), 1);
    assert_eq!(reply.attempts[0].transport, DnsClientTransport::Udp);
}

/// The default server of each `node.toml`: no config root, a config root with no file, the
/// default `listen`, the first of two addresses, a file that does not read, and a `listen` that is
/// empty. Break: read a missing file as an error, or take the last address.
#[test]
fn the_default_server_comes_from_node_toml() {
    let missing = tempfile::tempdir().unwrap();
    assert_eq!(
        default_server(&missing.path().join("no-such-root")).unwrap(),
        "127.0.0.1:53".parse::<SocketAddr>().unwrap(),
        "no config root"
    );
    assert_eq!(
        default_server(missing.path()).unwrap(),
        "127.0.0.1:53".parse::<SocketAddr>().unwrap(),
        "a config root with no node.toml"
    );
    let defaults = config_root("");
    assert_eq!(
        default_server(defaults.path()).unwrap(),
        "127.0.0.1:5300".parse::<SocketAddr>().unwrap(),
        "the default of listen"
    );
    let named = config_root("listen = [\"[::1]:5353\", \"127.0.0.1:53\"]\n");
    assert_eq!(
        default_server(named.path()).unwrap(),
        "[::1]:5353".parse::<SocketAddr>().unwrap(),
        "the first address, as written"
    );
    let wildcard = config_root("listen = [\"0.0.0.0:5353\"]\n");
    let error = default_server(wildcard.path()).unwrap_err();
    assert!(error.contains("listens on every address"), "{error}");
    let broken = config_root("listen = 7\n");
    let error = default_server(broken.path()).unwrap_err();
    assert!(error.ends_with("Name the server with --server"), "{error}");
    let empty = config_root("listen = []\n");
    let error = default_server(empty.path()).unwrap_err();
    assert!(error.contains("listens nowhere"), "{error}");
}

/// An entry of `listen` that names a device is skipped, and where every entry names one, the
/// default server is refused with the words to name one. Break: take the first entry, device or
/// not. A device is a form of Linux alone.
#[cfg(target_os = "linux")]
#[test]
fn the_default_server_skips_an_entry_with_a_device() {
    let mixed = config_root("listen = [\"127.0.0.1:5353@lo\", \"[::1]:5354\"]\n");
    assert_eq!(
        default_server(mixed.path()).unwrap(),
        "[::1]:5354".parse::<SocketAddr>().unwrap()
    );
    let devices = config_root("listen = [\"127.0.0.1:5353@lo\"]\n");
    let error = default_server(devices.path()).unwrap_err();
    assert!(error.contains("names a device"), "{error}");
    assert!(error.ends_with("Name the server with --server"), "{error}");
}

/// A server whose certificate holds another name than the one asked for is refused at the
/// handshake, and the same server with its own name answers. Break: build the transports with no
/// check of the name.
#[tokio::test]
async fn a_certificate_for_another_name_is_refused() {
    let peer = Peer::over_tls(echoed).await;
    let transports = trusting(&peer);
    let port = peer.socket.port();
    let refused = asked(
        options(
            &format!("tls://other.example.test:{port} (127.0.0.1)"),
            "example.com",
        ),
        no_default,
        &transports,
        no_lookup,
    )
    .await
    .unwrap();
    assert_eq!(refused.outcome, DnsClientOutcome::Tls, "{refused:?}");
    assert_eq!(refused.attempts[0].outcome, DnsClientAttemptOutcome::Tls);
    assert!(refused.message.is_none());

    let answered = asked(
        options(
            &format!("tls://{}:{port} (127.0.0.1)", Peer::NAME),
            "example.com",
        ),
        no_default,
        &transports,
        no_lookup,
    )
    .await
    .unwrap();
    assert_eq!(answered.outcome, DnsClientOutcome::Answered, "{answered:?}");
    assert_eq!(
        answered.server.certificate_name.as_deref(),
        Some(Peer::NAME)
    );
}

/// A `tcp://` host name is looked up with its name and its port, pinned to the first address of
/// the lookup, and asked over TCP alone. Break: pin the last address, or ask over UDP first.
#[tokio::test]
async fn a_tcp_host_name_is_looked_up_and_asked_over_tcp() {
    let server = echo_over_tcp().await;
    let asked_for = Arc::new(Mutex::new(None));
    let lookup = {
        let asked_for = Arc::clone(&asked_for);
        move |host: String, port: u16| async move {
            *asked_for.lock().unwrap() = Some((host, port));
            Ok(vec![server.ip(), "127.0.0.2".parse().unwrap()])
        }
    };
    let reply = asked(
        options(
            &format!("tcp://{}:{}", Peer::NAME, server.port()),
            "example.com",
        ),
        no_default,
        &plain(),
        lookup,
    )
    .await
    .unwrap();
    assert_eq!(
        asked_for.lock().unwrap().clone(),
        Some((Peer::NAME.to_owned(), server.port()))
    );
    assert_eq!(reply.outcome, DnsClientOutcome::Answered, "{reply:?}");
    let transports: Vec<_> = reply.attempts.iter().map(|it| it.transport).collect();
    assert_eq!(transports, [DnsClientTransport::Tcp]);
    assert_eq!(reply.server.address, Some(server.ip()));
    assert_eq!(reply.server.host_name.as_deref(), Some(Peer::NAME));
    assert_eq!(
        reply.server.resolved,
        [server.ip(), "127.0.0.2".parse::<IpAddr>().unwrap()]
    );
}

/// An `h3://` host name is asked over HTTP/3 at the address of its lookup, with the certificate
/// checked against the host name, and answers with the status 200. Break: ask an `h3` target over
/// HTTP/2.
#[tokio::test]
async fn an_h3_host_name_is_asked_over_http3() {
    let peer = Peer::over_http3(echoed).await;
    let address = peer.socket.ip();
    let reply = asked(
        options(
            &format!("h3://{}:{}{}", Peer::NAME, peer.socket.port(), Peer::PATH),
            "example.com",
        ),
        no_default,
        &trusting(&peer),
        move |_, _| async move { Ok(vec![address]) },
    )
    .await
    .unwrap();
    assert_eq!(reply.outcome, DnsClientOutcome::Answered, "{reply:?}");
    assert_eq!(reply.attempts[0].transport, DnsClientTransport::Http3);
    assert_eq!(reply.attempts[0].status, Some(200));
    assert_eq!(reply.server.path.as_deref(), Some(Peer::PATH));
}

/// `tadoru dig` asks a server of the test on 127.0.0.1 over UDP, TCP, DoT, DoH, DoQ and DoH on
/// HTTP/3, each named by its scheme, and each answer holds the message and the time that it took.
/// The text of the command names the transport of the server and of the attempt, with the time,
/// and the exit code is 0 (11.03 task 19). Breaks: a transport that the command asks over another
/// one, or an attempt whose time is not kept.
#[tokio::test]
async fn each_transport_answers_with_the_message_and_its_time() {
    let udp = echo_over_udp(Arc::new(Mutex::new(Vec::new()))).await;
    let tcp = echo_over_tcp().await;
    let tls = Peer::over_tls(echoed).await;
    let https = Peer::over_https(echoed).await;
    let quic = Peer::over_quic(echoed).await;
    let http3 = Peer::over_http3(echoed).await;
    let mut roots = rustls::RootCertStore::empty();
    for peer in [&tls, &https, &quic, &http3] {
        roots.extend(peer.roots.roots.iter().cloned());
    }
    let transports = plain().with_tls(&resolver::TlsClients::new(roots).unwrap());
    let (name, path) = (Peer::NAME, Peer::PATH);
    let targets = [
        (udp.to_string(), udp.port(), DnsClientTransport::Udp, "udp"),
        (
            format!("tcp://{tcp}"),
            tcp.port(),
            DnsClientTransport::Tcp,
            "tcp",
        ),
        (
            format!("tls://{name}:{} (127.0.0.1)", tls.socket.port()),
            tls.socket.port(),
            DnsClientTransport::Tls,
            "tls",
        ),
        (
            format!("https://{name}:{}{path} (127.0.0.1)", https.socket.port()),
            https.socket.port(),
            DnsClientTransport::Https,
            "https",
        ),
        (
            format!("quic://{name}:{} (127.0.0.1)", quic.socket.port()),
            quic.socket.port(),
            DnsClientTransport::Quic,
            "quic",
        ),
        (
            format!("h3://{name}:{}{path} (127.0.0.1)", http3.socket.port()),
            http3.socket.port(),
            DnsClientTransport::Http3,
            "h3",
        ),
    ];
    let query_time = u64::try_from(DnsClientControl::QUERY_TIME.as_micros()).unwrap();
    for (server, port, transport, word) in targets {
        let reply = asked(
            options(&server, "Exit.Test"),
            no_default,
            &transports,
            no_lookup,
        )
        .await
        .unwrap();
        assert_eq!(
            reply.outcome,
            DnsClientOutcome::Answered,
            "{word}: {reply:?}"
        );
        assert_eq!(reply.attempts.len(), 1, "{word}: {reply:?}");
        let attempt = &reply.attempts[0];
        assert_eq!(attempt.transport, transport, "{word}");
        assert!(
            attempt.elapsed_us > 0 && attempt.elapsed_us < query_time,
            "{word}: the time it took, {} us",
            attempt.elapsed_us
        );
        assert_eq!(
            attempt.handshake_us.is_some(),
            !matches!(word, "udp" | "tcp"),
            "{word}: {attempt:?}"
        );
        if let Some(handshake) = attempt.handshake_us {
            assert!(
                handshake > 0 && handshake <= attempt.elapsed_us,
                "{word}: {attempt:?}"
            );
        }
        let message = reply.message.as_ref().expect("the message of the answer");
        assert!(message.flags.qr, "{word}");
        assert_eq!(message.question[0].name, "Exit.Test.", "{word}");

        let done = finished(Ok(reply), false);
        assert_eq!(done.code, 0, "{word}: {done:?}");
        assert_eq!(done.stderr, "", "{word}");
        assert!(
            done.stdout
                .starts_with(&format!(";; server 127.0.0.1 port {port} over {word}")),
            "{}",
            done.stdout
        );
        assert!(
            done.stdout
                .contains(&format!(";; attempt 1 over {word}: answered in ")),
            "{}",
            done.stdout
        );
    }
}

/// A lookup that gives no address, fails, or does not end in the time of one attempt asks
/// nothing: `unresolved` twice and `timeout`, each with no attempt and with its problem. Break:
/// read an empty lookup as an answer, or a failed one as `timeout`.
#[tokio::test]
async fn a_host_name_with_no_address_asks_nothing() {
    let host = || options("dns.example.test", "example.com");
    let empty = asked(host(), no_default, &plain(), |_, _| async {
        Ok(Vec::new())
    })
    .await
    .unwrap();
    assert_eq!(empty.outcome, DnsClientOutcome::Unresolved, "{empty:?}");
    assert!(empty.attempts.is_empty());
    assert!(empty.server.address.is_none());

    let failed = asked(host(), no_default, &plain(), |_, _| async {
        Err(std::io::Error::other("SENTINEL-LOOKUP"))
    })
    .await
    .unwrap();
    assert_eq!(failed.outcome, DnsClientOutcome::Unresolved, "{failed:?}");
    assert!(
        failed
            .problem
            .as_deref()
            .is_some_and(|problem| problem.ends_with("SENTINEL-LOOKUP")),
        "{failed:?}"
    );

    let started = Instant::now();
    let slow = asked(
        DnsClientQuery {
            timeout_ms: Some(100),
            ..host()
        },
        no_default,
        &plain(),
        |_, _| std::future::pending(),
    )
    .await
    .unwrap();
    assert_eq!(slow.outcome, DnsClientOutcome::Timeout, "{slow:?}");
    assert!(slow.attempts.is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the lookup ends at the time of one attempt, not at the deadline"
    );
}

/// The resolver of this machine gives `localhost` as loopback addresses, each once.
#[tokio::test]
async fn the_machine_looks_localhost_up_as_loopback() {
    let addresses = tokio::time::timeout(WAIT, machine_lookup(String::from("localhost"), 53))
        .await
        .expect("the lookup ends")
        .expect("localhost resolves");
    assert!(!addresses.is_empty());
    assert!(addresses.iter().all(IpAddr::is_loopback), "{addresses:?}");
    let unique: std::collections::HashSet<_> = addresses.iter().collect();
    assert_eq!(unique.len(), addresses.len(), "{addresses:?}");
}

/// A network part that never ends is cut at the end of the network part, as on the route: the
/// outcome is `timeout` with the words of the route, the server is the one asked, and the command
/// does not hang. The clock is paused, so the 14 seconds pass at once. Break: call the network part
/// with no backstop, and the wait of the test ends it.
#[tokio::test(start_paused = true)]
async fn a_network_part_that_never_ends_is_cut() {
    let started = Instant::now();
    let reply = tokio::time::timeout(
        WAIT,
        super::asked(
            prepared(options("192.0.2.1", "example.com"), no_default).unwrap(),
            no_lookup,
            |_, _| std::future::pending::<resolver::dns_client::ClientReply>(),
        ),
    )
    .await
    .expect("the backstop ends the query")
    .unwrap();
    assert_eq!(reply.outcome, DnsClientOutcome::Timeout, "{reply:?}");
    assert_eq!(reply.problem.as_deref(), Some(NOT_ENDED));
    assert!(reply.attempts.is_empty());
    assert_eq!(reply.server.address, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(
        started.elapsed(),
        DnsClientControl::QUERY_TIME - CONVERSION,
        "the cut is the end of the network part"
    );
}

/// The options of `tadoru dig` and the words after it, as the command line reads them.
fn parsed(words: &[&str]) -> Result<DnsClientQuery, &'static str> {
    use clap::Parser as _;
    let args = crate::Args::try_parse_from(["tadoru", "dig"].iter().chain(words))
        .unwrap_or_else(|error| panic!("{words:?} does not parse: {error}"));
    match args.command {
        Some(crate::Command::Dig(dig)) => dig.options(),
        other => panic!("{words:?} is not dig: {other:?}"),
    }
}

/// The fields of the options, to compare two of them.
type Fields = (
    [Option<String>; 5],
    [Option<bool>; 5],
    Option<u64>,
    Option<u64>,
);

/// The fields of `options`: server, transport, name, type and class, then recursion,
/// checking_disabled, dnssec, edns and tcp_after_truncation, then payload_size and timeout_ms.
fn fields(options: &DnsClientQuery) -> Fields {
    (
        [
            options.server.clone(),
            options.transport.clone(),
            options.name.clone(),
            options.qtype.clone(),
            options.class.clone(),
        ],
        [
            options.recursion,
            options.checking_disabled,
            options.dnssec,
            options.edns,
            options.tcp_after_truncation,
        ],
        options.payload_size,
        options.timeout_ms,
    )
}

/// A flag and its words, with the change that it makes to the fields.
type Flag = (&'static [&'static str], fn(&mut Fields));

/// With no flag, each field is the default of the route. Each flag alone changes its own field and
/// no other. Break: read `--no-edns` into `tcp_after_truncation`.
#[test]
fn each_flag_reaches_its_option() {
    let some = |text: &str| Some(text.to_owned());
    let unset = fields(&parsed(&["example.com"]).unwrap());
    assert_eq!(
        unset,
        (
            [None, None, some("example.com"), None, None],
            [Some(true), Some(false), Some(false), Some(true), Some(true)],
            None,
            None,
        )
    );
    let cases: [Flag; 12] = [
        (&["--server", "192.0.2.1"], |f| {
            f.0[0] = Some("192.0.2.1".into())
        }),
        (&["--transport", "tcp"], |f| f.0[1] = Some("tcp".into())),
        (&["MX"], |f| f.0[3] = Some("MX".into())),
        (&["--class", "CH"], |f| f.0[4] = Some("CH".into())),
        (&["--no-recursion"], |f| f.1[0] = Some(false)),
        (&["--checking-disabled"], |f| f.1[1] = Some(true)),
        (&["--dnssec"], |f| f.1[2] = Some(true)),
        (&["--no-edns"], |f| f.1[3] = Some(false)),
        (&["--no-tcp-retry"], |f| f.1[4] = Some(false)),
        (&["--payload-size", "4096"], |f| f.2 = Some(4096)),
        (&["--timeout", "250"], |f| f.3 = Some(250)),
        (&["--json"], |_| {}),
    ];
    for (words, json) in [
        (&["--json", "example.com"][..], true),
        (&["example.com"], false),
    ] {
        use clap::Parser as _;
        let args = crate::Args::try_parse_from(["tadoru", "dig"].iter().chain(words)).unwrap();
        let Some(crate::Command::Dig(dig)) = args.command else {
            panic!("{words:?} is not dig");
        };
        assert_eq!(dig.json, json, "{words:?}");
    }
    for (flag, change) in cases {
        let mut words = vec!["example.com"];
        words.extend_from_slice(flag);
        let mut expected = unset.clone();
        change(&mut expected);
        assert_eq!(fields(&parsed(&words).unwrap()), expected, "{flag:?}");
    }
}

/// `@` and a server, in any place among the words, names the server, and the forms of
/// `manual/cli.md` read: `@h3://` and `@tcp://` with a host name. A server named twice, no name,
/// and a word past the type are refused. Break: read only the first word as a server.
#[test]
fn a_server_after_at_names_the_server() {
    let after = parsed(&["example.com", "AAAA", "@h3://dns.google/dns-query"]).unwrap();
    assert_eq!(after.server.as_deref(), Some("h3://dns.google/dns-query"));
    assert_eq!(after.name.as_deref(), Some("example.com"));
    assert_eq!(after.qtype.as_deref(), Some("AAAA"));
    let before = parsed(&["@tcp://dns.home.example", "router.home.arpa"]).unwrap();
    assert_eq!(before.server.as_deref(), Some("tcp://dns.home.example"));
    assert_eq!(before.name.as_deref(), Some("router.home.arpa"));
    assert_eq!(before.qtype, None);

    for words in [
        &["--server", "192.0.2.1", "@192.0.2.2", "example.com"][..],
        &["@192.0.2.1", "@192.0.2.2", "example.com"],
        &["@192.0.2.1"],
        &["example.com", "A", "IN"],
    ] {
        assert!(parsed(words).is_err(), "{words:?} is taken");
    }
}

/// Each form of a server in `manual/cli.md` reads through the checks of the route into the
/// transport that the manual names. Break: drop `--transport` from the options.
#[test]
fn each_server_of_the_manual_reads_with_its_transport() {
    let cases = [
        (&["@tcp://dns.home.example", "router.home.arpa"][..], "tcp"),
        (&["@h3://dns.google/dns-query", "example.com"], "h3"),
        (
            &[
                "--server",
                "h3://dns.google/dns-query (8.8.8.8)",
                "--transport",
                "h3",
                "example.com",
            ],
            "h3",
        ),
        (
            &[
                "--server",
                "192.168.1.1",
                "--transport",
                "tcp",
                "router.home.arpa",
            ],
            "tcp",
        ),
        (&["@192.168.1.1", "router.home.arpa"], "udp"),
        (
            &[
                "--server",
                "tls://dns.quad9.net (9.9.9.9)",
                "example.com",
                "MX",
            ],
            "tls",
        ),
    ];
    for (words, transport) in cases {
        let request = prepared(parsed(words).unwrap(), no_default)
            .unwrap_or_else(|not_asked| panic!("{words:?}: {not_asked:?}"));
        assert_eq!(request.target.transport().label(), transport, "{words:?}");
    }
}

/// A refusal of an option names the flag that the person wrote, not the field of the body. Break:
/// print the words of the route as they are.
#[test]
fn a_refusal_names_its_flag() {
    let refusal = |words: &[&str]| match prepared(parsed(words).unwrap(), no_default) {
        Err(NotAsked::Query(refusal)) => refused(&refusal),
        other => panic!("{words:?} is not refused: {other:?}"),
    };
    assert_eq!(
        refusal(&[
            "--payload-size",
            "70000",
            "--server",
            "192.0.2.1",
            "example.com"
        ]),
        "--payload-size: 70000 is outside 512 to 4096"
    );
    assert_eq!(
        refusal(&["--timeout", "9", "--server", "192.0.2.1", "example.com"]),
        "--timeout: 9 is outside 100 to 5000"
    );
    assert_eq!(
        refusal(&[
            "--dnssec",
            "--no-edns",
            "--server",
            "192.0.2.1",
            "example.com"
        ]),
        "--dnssec: the DO bit lives in the OPT record, which --no-edns leaves out"
    );
    assert!(refusal(&["--server", "192.0.2.1", "example.com", "AXFR"]).starts_with("the type: "),);
}

/// The words of a line of a shell, split at spaces, with a part in single quotes kept whole.
fn shell_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for character in line.chars() {
        match character {
            '\'' => quoted = !quoted,
            ' ' if !quoted => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            other => word.push(other),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Each example of `tadoru dig` in `manual/cli.md` parses, and passes the checks of the route.
/// Break: write `--server https://... --transport h3` in the manual, which the checks refuse.
#[test]
fn each_example_of_the_manual_is_a_query() {
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("manual/cli.md");
    let text = std::fs::read_to_string(page).unwrap();
    let examples: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("tadoru dig "))
        .collect();
    assert!(examples.len() >= 8, "{examples:?}");
    for example in examples {
        let words = shell_words(example);
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let options = parsed(&words).unwrap_or_else(|words| panic!("{example}: {words}"));
        if let Err(not_asked) = prepared(options, || Ok(FALLBACK)) {
            panic!("{example}: {not_asked:?}");
        }
    }
}

/// The config root of `tadoru dig` and the words after it, as the command line reads them.
fn config_root_of(words: &[&str]) -> PathBuf {
    use clap::Parser as _;
    let args = crate::Args::try_parse_from(["tadoru"].iter().chain(words)).unwrap();
    super::config_root(&args.roots())
}

/// A damaged `bootstrap.toml` and a pipe in its place, beside a good `node.toml`, still give the
/// server of `node.toml`, through `--config-dir` and through `--data-dir`, and nothing waits on
/// the pipe. Break: read `bootstrap.toml` for the roots, and the pipe holds the thread past its
/// wait.
#[test]
fn a_bootstrap_file_never_stops_the_default_server() {
    let broken = config_root("listen = [\"192.0.2.7:5353\"]\n");
    std::fs::write(broken.path().join("bootstrap.toml"), "state_dir = [\n").unwrap();
    let data = tempfile::tempdir().unwrap();
    let config = data.path().join("config");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(
        config.join(config::node::FILE),
        "listen = [\"[::1]:5354\"]\n",
    )
    .unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(config.join("bootstrap.toml"))
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo made the pipe");

    let broken_dir = broken.path().to_str().unwrap().to_owned();
    let data_dir = data.path().to_str().unwrap().to_owned();
    let (send, read) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let servers = (
            default_server(&config_root_of(&[
                "--config-dir",
                &broken_dir,
                "dig",
                "x.test",
            ])),
            default_server(&config_root_of(&["--data-dir", &data_dir, "dig", "x.test"])),
        );
        let _ = send.send(servers);
    });
    let (from_broken, from_pipe) = read
        .recv_timeout(Duration::from_secs(10))
        .expect("nothing waits on the pipe");
    assert_eq!(
        from_broken.unwrap(),
        "192.0.2.7:5353".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        from_pipe.unwrap(),
        "[::1]:5354".parse::<SocketAddr>().unwrap()
    );
}

/// The trust store is read for an encrypted transport alone, and never for UDP or TCP. Break: read
/// it for every transport.
#[test]
fn the_trust_store_is_read_for_an_encrypted_transport_alone() {
    use tadoru_core::Transport;
    let cases = [
        (Transport::Udp, 0),
        (Transport::Tcp, 0),
        (Transport::Tls, 1),
        (Transport::Https, 1),
        (Transport::Quic, 1),
        (Transport::Http3, 1),
    ];
    for (transport, reads) in cases {
        let read = std::cell::Cell::new(0);
        let _ = transports_for(transport, || {
            read.set(read.get() + 1);
            crate::trust_store::TrustStore::Empty {
                unparsed: 0,
                errors: Vec::new(),
            }
        });
        assert_eq!(read.get(), reads, "{transport:?}");
    }
}

/// The errors of the store go to standard error, one line each, for an encrypted transport alone.
/// Break: drop the lines, or write them for UDP too.
#[test]
fn the_errors_of_the_trust_store_are_lines_of_standard_error() {
    use tadoru_core::Transport;
    let store = || crate::trust_store::TrustStore::Empty {
        unparsed: 0,
        errors: vec![
            String::from(
                "the trust store file /tmp/pipe.pem is a FIFO, not a regular file, so it is not read",
            ),
            String::from("1 more problems of the trust store are not listed"),
        ],
    };
    let (_, words) = transports_for(Transport::Tls, store);
    assert_eq!(
        words,
        "tadoru dig: the trust store file /tmp/pipe.pem is a FIFO, not a regular file, so it is \
         not read\ntadoru dig: 1 more problems of the trust store are not listed\n"
    );
    let (_, words) = transports_for(Transport::Udp, store);
    assert_eq!(words, "");
}

/// A control or format character in a path of the store is escaped on standard error, so ESC, a
/// line end or a turn of the direction of the text never reaches the terminal raw, and an ordinary
/// path stays as it is (review TB-Z-001). Break: write the error raw.
#[test]
fn a_path_of_the_trust_store_is_escaped_on_standard_error() {
    use tadoru_core::Transport;
    let store = || crate::trust_store::TrustStore::Empty {
        unparsed: 0,
        errors: vec![
            String::from(
                "the trust store file /tmp/a\u{1b}[2Jb\nc\u{202e}d.pem is a FIFO, not a regular \
                 file, so it is not read",
            ),
            String::from(
                "the trust store file /etc/ssl/certs/ca.pem is a FIFO, not a regular file, so it \
                 is not read",
            ),
        ],
    };
    let (_, words) = transports_for(Transport::Tls, store);
    assert_eq!(
        words,
        "tadoru dig: the trust store file /tmp/a\\x1b[2Jb\\x0ac\\u{202e}d.pem is a FIFO, not a \
         regular file, so it is not read\ntadoru dig: the trust store file /etc/ssl/certs/ca.pem \
         is a FIFO, not a regular file, so it is not read\n"
    );
    assert!(
        !words.contains('\u{1b}') && !words.contains('\u{202e}') && words.lines().count() == 2,
        "{words:?}"
    );
}

/// The whole command over TLS, with `SSL_CERT_FILE` naming a pipe that nobody writes, ends within
/// its bound, and standard error names the pipe (reviews TB-A-001 and TB-A-008). A child process
/// runs the command, because the variable is read by the process. Break: open the store without
/// `O_NONBLOCK` and without the look at the name, and the child waits at the bound; or drop the
/// lines of the store, and the pipe is not named.
#[cfg(unix)]
#[test]
fn an_encrypted_query_names_a_trust_store_pipe_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let pipe = dir.path().join("certificates.pem");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo made the pipe");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cli::dig::tests::a_child_that_asks_over_tls",
            "--ignored",
            "--test-threads=1",
        ])
        .env("SSL_CERT_FILE", &pipe)
        .env_remove("SSL_CERT_DIR")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let bound = std::time::Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > bound {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the query over TLS still waits after 60 seconds");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = child.wait_with_output().unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(status.success(), "{said}");
    assert!(said.contains("1 passed"), "the child ran no test: {said}");
}

/// The child of `an_encrypted_query_names_a_trust_store_pipe_at_once`: the command asks a closed
/// port over TLS, and its standard error names the pipe of `SSL_CERT_FILE`.
#[cfg(unix)]
#[test]
#[ignore = "an_encrypted_query_names_a_trust_store_pipe_at_once runs it in a child process"]
fn a_child_that_asks_over_tls() {
    let pipe = std::env::var_os("SSL_CERT_FILE").expect("the parent names the pipe");
    let port = closed_port();
    let options = DnsClientQuery {
        timeout_ms: Some(1000),
        ..options(&format!("tls://dns.test:{port} (127.0.0.1)"), "example.com")
    };
    let missing = tempfile::tempdir().unwrap();
    let finished = run(options, &missing.path().join("no-root"), false);
    assert!(
        finished.stderr.starts_with(&format!(
            "tadoru dig: the trust store file {} is a FIFO, not a regular file, so it is not \
             read\n",
            std::path::Path::new(&pipe).display()
        )),
        "{finished:?}"
    );
}

/// The whole command over TLS, with `SSL_CERT_FILE` naming a private key whose begin line holds
/// its body: standard error names the file and the kind of its fault, and holds neither the key
/// nor the bytes of its line (review TB-Y-002). A child process runs the command, because the
/// variable is read by the process. Break: let the error of the PEM parser into the words of the
/// store.
#[test]
fn a_private_key_in_the_trust_store_stays_off_standard_error() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key.pem");
    std::fs::write(&key, format!("-----BEGIN PRIVATE KEY-----{SECRET}\n")).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cli::dig::tests::a_child_that_asks_over_tls_with_a_key",
            "--ignored",
            "--test-threads=1",
        ])
        .env("SSL_CERT_FILE", &key)
        .env_remove("SSL_CERT_DIR")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let bound = std::time::Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > bound {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the query over TLS still runs after 60 seconds");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = child.wait_with_output().unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(status.success(), "{said}");
    assert!(said.contains("1 passed"), "the child ran no test: {said}");
}

/// The body of a private key on its begin line, as a file named by mistake can hold it.
const SECRET: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";

/// The child of `a_private_key_in_the_trust_store_stays_off_standard_error`: the command asks a
/// closed port over TLS, and its standard error names the key file without its bytes.
#[test]
#[ignore = "a_private_key_in_the_trust_store_stays_off_standard_error runs it in a child process"]
fn a_child_that_asks_over_tls_with_a_key() {
    let key = std::env::var_os("SSL_CERT_FILE").expect("the parent names the key");
    let port = closed_port();
    let options = DnsClientQuery {
        timeout_ms: Some(1000),
        ..options(&format!("tls://dns.test:{port} (127.0.0.1)"), "example.com")
    };
    let missing = tempfile::tempdir().unwrap();
    let finished = run(options, &missing.path().join("no-root"), false);
    assert!(
        finished.stderr.starts_with(&format!(
            "tadoru dig: the trust store file {}: section 1 does not read: its first line is not \
             a whole begin line\n",
            std::path::Path::new(&key).display()
        )),
        "{finished:?}"
    );
    // The parser shows a line as a list of its bytes: `M` is 77, `I` is 73.
    let said = format!("{}{}", finished.stdout, finished.stderr);
    assert!(
        !said.contains(SECRET) && !said.contains("77, 73, 73, 69"),
        "{finished:?}"
    );
}

/// A plain query of the whole command ends within its bound while `SSL_CERT_FILE` names a pipe
/// that nobody writes. A child process runs the command, because the variable is read by the
/// process. The bounded read of task 18a refuses such a pipe at once, so this test no longer
/// catches a read of the store for a plain query; the count of reads in
/// `the_trust_store_is_read_for_an_encrypted_transport_alone` does. This one holds that the
/// whole command never waits on the pipe.
#[cfg(unix)]
#[test]
fn a_plain_query_does_not_wait_for_the_trust_store() {
    let dir = tempfile::tempdir().unwrap();
    let pipe = dir.path().join("certificates.pem");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo made the pipe");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cli::dig::tests::a_child_that_asks_over_udp",
            "--ignored",
            "--test-threads=1",
        ])
        .env("SSL_CERT_FILE", &pipe)
        .env_remove("SSL_CERT_DIR")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let bound = std::time::Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > bound {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the plain query still waits after 60 seconds");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = child.wait_with_output().unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(status.success(), "{said}");
    assert!(said.contains("1 passed"), "the child ran no test: {said}");
}

/// The child of `a_plain_query_does_not_wait_for_the_trust_store`: the command asks a closed port
/// over UDP, and ends `unreachable` with the code 1.
#[test]
#[ignore = "a_plain_query_does_not_wait_for_the_trust_store runs it in a child process"]
fn a_child_that_asks_over_udp() {
    let port = closed_port();
    let options = DnsClientQuery {
        timeout_ms: Some(1000),
        ..options(&format!("127.0.0.1:{port}"), "example.com")
    };
    let missing = tempfile::tempdir().unwrap();
    let finished = run(options, &missing.path().join("no-root"), false);
    assert_eq!(finished.code, 1, "{finished:?}");
    assert!(
        finished.stdout.contains(";; outcome unreachable"),
        "{finished:?}"
    );
}
