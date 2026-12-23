//! The exit test of the settings of the transport feature, through the built binary. For each
//! setting, a revision goes through `PATCH /api/server` or `PATCH /api/node`, and the next request
//! shows the change: the size in the OPT record of an answer and of an upstream query, who gets
//! recursion, whose header is believed, the waits of TCP, the backlog and the buffers of the
//! sockets, and the bars of the rate limits. A revision of the `@device` suffix waits for a
//! restart, and the request after the restart shows it.
//!
//! No test asserts that a step was quick. A step that must not happen is watched for a few
//! seconds, and a step that must happen waits up to an outer limit.

#![cfg(target_os = "linux")]
// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod lists;

use std::io::{Read as _, Write as _};
use std::net::{TcpStream, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use lists::{LIMIT, NEW, Node, Server, Session, wire};

/// A DNS answer, as far as these tests read it.
#[derive(Debug)]
struct Reply {
    rcode: u8,
    answers: u16,
    /// The payload size of its OPT record.
    opt: Option<u16>,
}

/// The octets of a question for `name` with the type `qtype`, with an OPT record that offers
/// `edns` where it is given.
fn question(name: &str, qtype: u16, edns: Option<u16>) -> Vec<u8> {
    let mut query = vec![0x5d, 0x11, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(&wire(name));
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&[0, 1]);
    if let Some(size) = edns {
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41]);
        query.extend_from_slice(&size.to_be_bytes());
        query.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    }
    query
}

/// The position after the name at `at`.
fn after_name(message: &[u8], mut at: usize) -> usize {
    loop {
        match message[at] {
            0 => return at + 1,
            length if length & 0xc0 == 0xc0 => return at + 2,
            length => at += 1 + usize::from(length),
        }
    }
}

/// The rcode, the count of answers and the OPT size of `message`.
fn read_reply(message: &[u8]) -> Reply {
    assert!(message.len() >= 12, "a short answer: {message:?}");
    let count = |at: usize| usize::from(u16::from_be_bytes([message[at], message[at + 1]]));
    let mut at = 12;
    for _ in 0..count(4) {
        at = after_name(message, at) + 4;
    }
    let mut opt = None;
    for _ in 0..count(6) + count(8) + count(10) {
        at = after_name(message, at);
        let kind = u16::from_be_bytes([message[at], message[at + 1]]);
        if kind == 41 {
            opt = Some(u16::from_be_bytes([message[at + 2], message[at + 3]]));
        }
        let length = usize::from(u16::from_be_bytes([message[at + 8], message[at + 9]]));
        at += 10 + length;
    }
    Reply {
        rcode: message[3] & 0x0f,
        answers: u16::from_be_bytes([message[6], message[7]]),
        opt,
    }
}

/// The answer of `listen` over UDP to a question for `name` from the address `from`, or `None`
/// where none came in a second.
fn udp(from: &str, listen: &str, name: &str, edns: Option<u16>) -> Option<Reply> {
    let socket = UdpSocket::bind((from, 0)).expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    socket
        .send_to(&question(name, 1, edns), listen)
        .expect("the question goes out");
    let mut buffer = [0u8; 4096];
    let (read, _) = socket.recv_from(&mut buffer).ok()?;
    Some(read_reply(&buffer[..read]))
}

/// The answer of the plain HTTP listener `listen` to a DoH question for `name`, with the header
/// `X-Forwarded-For` where `forwarded` is given: the status and, for a `200`, the answer.
fn doh(listen: &str, forwarded: Option<&str>, name: &str) -> (u16, Option<Reply>) {
    let body = question(name, 1, None);
    let header = forwarded.map_or_else(String::new, |who| format!("X-Forwarded-For: {who}\r\n"));
    let (status, _, body) = http(
        listen,
        &format!(
            "POST /dns-query HTTP/1.1\r\nHost: test\r\nContent-Type: application/dns-message\r\n\
             Accept: application/dns-message\r\n{header}Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            body.len()
        ),
        &body,
    );
    (status, (status == 200).then(|| read_reply(&body)))
}

/// One request over TCP to `listen`, with its head and body: the status, the head of the answer and
/// its body.
fn http(listen: &str, head: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    let stream = TcpStream::connect(listen).expect("the listener takes a connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    exchange(stream, head, body)
}

/// A verifier that takes any certificate: the test asks what a door does, not who it is.
#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// One request over TLS to `listen`, as [`http`] makes it.
fn https(listen: &str, head: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAny))
    .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("a name");
    let client = rustls::ClientConnection::new(Arc::new(config), name).expect("a client");
    let tcp = TcpStream::connect(listen).expect("the door takes a connection");
    tcp.set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    exchange(rustls::StreamOwned::new(client, tcp), head, body)
}

/// Send `head` and `body` over `stream`, and read the answer to its end.
fn exchange(
    mut stream: impl std::io::Read + std::io::Write,
    head: &str,
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    stream
        .write_all(head.as_bytes())
        .expect("the head goes out");
    stream.write_all(body).expect("the body goes out");
    let mut answer = Vec::new();
    // A reset or a close with no notice after the whole answer is no failure of the answer.
    let _ = stream.read_to_end(&mut answer);
    let split = answer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("a head and a body");
    let top = String::from_utf8_lossy(&answer[..split]).into_owned();
    let status = top
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status");
    (status, top, answer[split + 4..].to_vec())
}

/// An upstream on loopback that answers each query with one A record, and keeps the OPT size that
/// the last query offered: 0 where it held no OPT record. It runs until the test process ends.
fn recording_upstream() -> (String, Arc<AtomicU32>) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("an upstream socket");
    let address = socket.local_addr().expect("its address").to_string();
    let last = Arc::new(AtomicU32::new(u32::MAX));
    let seen = Arc::clone(&last);
    std::thread::spawn(move || {
        let mut query = [0u8; 4096];
        while let Ok((read, from)) = socket.recv_from(&mut query) {
            if read < 12 {
                continue;
            }
            let end = after_name(&query, 12) + 4;
            let size = if read >= end + 5 && query[end + 1] == 0 && query[end + 2] == 41 {
                u32::from(u16::from_be_bytes([query[end + 3], query[end + 4]]))
            } else {
                0
            };
            seen.store(size, Ordering::SeqCst);
            let mut answer = query[..end].to_vec();
            answer[2] = 0x81;
            answer[3] = 0x80;
            answer[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 7]);
            let _ = socket.send_to(&answer, from);
        }
    });
    (address, last)
}

/// A node with a server of this build on it and a session of its operator.
struct Rig {
    node: Node,
    server: Server,
    session: Session,
}

impl Rig {
    /// A server that forwards to `forwarder`, with `node` lines in `node.toml` and `server` lines
    /// in `server.toml`.
    fn start(dir: &Path, forwarder: &str, node: &str, server: &str) -> Self {
        let rig = Node::new(dir, forwarder);
        rig.write(
            "node.toml",
            &format!(
                "listen = [\"{}\"]\nmetrics_listen = \"\"\n{node}",
                rig.listen
            ),
        );
        rig.write(
            "server.toml",
            &format!("forwarders = [\"{forwarder}\"]\ndnssec_validation = false\n{server}"),
        );
        rig.add_account();
        let started = rig.start(Path::new(NEW), 1);
        let session = rig.session();
        Self {
            node: rig,
            server: started,
            session,
        }
    }

    /// `PATCH /api/{file}` with `body`, which must answer `200`: its body.
    fn patch(&self, file: &str, body: &str) -> String {
        let (status, head, answer) = self.session.send(
            "PATCH",
            &format!("/api/{file}"),
            Some("application/json"),
            body.as_bytes(),
        );
        assert_eq!(
            status,
            200,
            "{body}: {head}\n{answer}\n{}",
            self.server.logged()
        );
        answer
    }

    /// An address of a client that this node serves.
    fn listen(&self) -> &str {
        &self.node.listen
    }
}

/// A name that no cache holds, one per call.
fn fresh(prefix: &str) -> String {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    format!(
        "{prefix}{}.example.net",
        COUNT.fetch_add(1, Ordering::SeqCst)
    )
}

/// The OPT size of an answer to a question that offers 4096.
fn offered(listen: &str) -> Option<u16> {
    udp("127.0.0.1", listen, &fresh("a"), Some(4096))
        .expect("an answer")
        .opt
}

/// `edns_answer_payload` and `edns_upstream_payload`: the OPT record of the next answer, and of the
/// next question to the forwarder, offers the size that the revision wrote. The two sizes do not
/// follow each other, and `null` brings each back to 1232. Break: a setting that the apply of a
/// revision does not hand to the handler, so the next answer still offers its old size.
#[test]
fn a_revision_changes_the_sizes_of_the_next_answer_and_the_next_upstream_question() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (upstream, last) = recording_upstream();
    let rig = Rig::start(dir.path(), &upstream, "", "");
    assert_eq!(offered(rig.listen()), Some(1232));
    assert_eq!(last.load(Ordering::SeqCst), 1232, "the upstream question");

    rig.patch("server", r#"{"edns_answer_payload": 1400}"#);
    assert_eq!(offered(rig.listen()), Some(1400));
    assert_eq!(
        last.load(Ordering::SeqCst),
        1232,
        "the upstream is not moved"
    );

    rig.patch("server", r#"{"edns_upstream_payload": 1500}"#);
    assert_eq!(offered(rig.listen()), Some(1400));
    assert_eq!(last.load(Ordering::SeqCst), 1500, "the upstream question");

    rig.patch(
        "server",
        r#"{"edns_answer_payload": null, "edns_upstream_payload": null}"#,
    );
    assert_eq!(offered(rig.listen()), Some(1232));
    assert_eq!(last.load(Ordering::SeqCst), 1232, "the upstream question");
    rig.server.stop();
}

/// `allow_recursion`: a revision that takes the address of the client out of the list makes the
/// next question REFUSED, a deny entry takes one address out of a wider entry and leaves its
/// neighbor, and `null` gives the list back. Break: a list that the pipeline reads once at the
/// start.
#[test]
fn a_revision_of_allow_recursion_shows_in_the_next_question() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (upstream, _) = recording_upstream();
    let rig = Rig::start(dir.path(), &upstream, "", "");
    let ask = |from: &str| udp(from, rig.listen(), &fresh("r"), None).expect("an answer");
    assert_eq!(ask("127.0.0.1").rcode, 0);

    rig.patch("node", r#"{"allow_recursion": ["10.0.0.0/8"]}"#);
    assert_eq!(ask("127.0.0.1").rcode, 5, "the client left the list");

    rig.patch(
        "node",
        r#"{"allow_recursion": ["127.0.0.0/8", "!127.0.0.1"]}"#,
    );
    assert_eq!(ask("127.0.0.1").rcode, 5, "the deny entry");
    let neighbor = ask("127.0.0.2");
    assert_eq!((neighbor.rcode, neighbor.answers), (0, 1), "the neighbor");

    rig.patch("node", r#"{"allow_recursion": null}"#);
    assert_eq!(ask("127.0.0.1").rcode, 0, "the default list");
    rig.server.stop();
}

/// `encrypted_allow_recursion`, `http_trust` and `api_trust`, each on the door that reads it. The
/// DoH listener on plain HTTP answers a proxy of `http_trust`, and reads the client that the proxy
/// names against `encrypted_allow_recursion`. The TCP door of the API answers a proxy of
/// `api_trust` that names no client with 400. Each revision shows in the next request, and a deny
/// entry takes the proxy out of the wider entry. Break: a door that reads its list once at the
/// start.
#[test]
fn a_revision_of_a_trust_list_shows_in_the_next_request_of_its_door() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (upstream, _) = recording_upstream();
    let (doh_listen, api_listen) = (
        format!("127.0.0.1:{}", common::port()),
        format!("127.0.0.1:{}", common::port()),
    );
    let rig = Rig::start(
        dir.path(),
        &upstream,
        &format!(
            "http_listen = [\"{doh_listen}\"]\nhttp_trust = [\"127.0.0.1\"]\n\
             api_listen = [\"{api_listen}\"]\ntls_self_signed = true\n"
        ),
        "",
    );
    // The client of the home network that the proxy names.
    let client = Some("192.168.1.5");
    let rcode = || {
        let (status, reply) = doh(&doh_listen, client, &fresh("d"));
        assert_eq!(status, 200);
        reply.expect("an answer").rcode
    };
    let door = |header: Option<&str>| {
        let extra = header.map_or_else(String::new, |who| format!("X-Forwarded-For: {who}\r\n"));
        https(
            &api_listen,
            &format!("GET /api/health HTTP/1.1\r\nHost: test\r\n{extra}Connection: close\r\n\r\n"),
            b"",
        )
    };

    // encrypted_allow_recursion: the named client is the one that the list reads.
    assert_eq!(rcode(), 0);
    assert_eq!(
        doh(&doh_listen, Some("203.0.113.9"), &fresh("d"))
            .1
            .expect("an answer")
            .rcode,
        5
    );
    rig.patch("node", r#"{"encrypted_allow_recursion": ["10.0.0.0/8"]}"#);
    assert_eq!(rcode(), 5, "the client left the encrypted list");
    rig.patch("node", r#"{"encrypted_allow_recursion": null}"#);
    assert_eq!(rcode(), 0);

    // http_trust: a peer that leaves the list gets 403 at its next request, and one that comes back
    // is answered.
    rig.patch("node", r#"{"http_trust": ["127.0.0.0/8", "!127.0.0.1"]}"#);
    assert_eq!(
        doh(&doh_listen, client, &fresh("d")).0,
        403,
        "the deny entry"
    );
    rig.patch("node", r#"{"http_trust": ["127.0.0.1"]}"#);
    assert_eq!(rcode(), 0, "the proxy is back");
    rig.patch("node", r#"{"http_trust": null}"#);
    assert_eq!(doh(&doh_listen, client, &fresh("d")).0, 403, "no proxy");

    // api_trust: a proxy that names no client is refused, and a client that is named passes.
    assert_ne!(door(None).0, 400, "no proxy yet");
    rig.patch("node", r#"{"api_trust": ["127.0.0.1"]}"#);
    let (status, _, body) = door(None);
    assert_eq!(status, 400, "{}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("proxy-header"));
    assert_ne!(door(Some("203.0.113.9")).0, 400, "a client that is named");
    rig.patch("node", r#"{"api_trust": ["127.0.0.0/8", "!127.0.0.1"]}"#);
    assert_ne!(door(None).0, 400, "the deny entry takes the proxy out");
    rig.patch("node", r#"{"api_trust": null}"#);
    assert_ne!(door(None).0, 400, "no proxy again");
    rig.server.stop();
}

/// Ask from each address until `listen` stays silent or `count` questions went: how many answered.
fn answered(from: &str, listen: &str, count: usize) -> usize {
    (0..count)
        .take_while(|_| udp(from, listen, &fresh("q"), None).is_some())
        .count()
}

/// `rate_udp_queries_per_minute`: a bar of 5 over UDP drops the sixth question of a client that
/// sent five, and `null` gives it back the bar of `rate_queries_per_minute`. The count survives the
/// revision. Break: a bar that the limiter reads once at the start.
#[test]
fn a_revision_of_the_bar_of_udp_shows_in_the_next_question() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (upstream, _) = recording_upstream();
    let rig = Rig::start(dir.path(), &upstream, "", "");
    assert_eq!(answered("127.0.0.1", rig.listen(), 5), 5);

    rig.patch("server", r#"{"rate_udp_queries_per_minute": 5}"#);
    assert_eq!(answered("127.0.0.1", rig.listen(), 1), 0, "past the bar");

    rig.patch("server", r#"{"rate_udp_queries_per_minute": null}"#);
    assert_eq!(
        answered("127.0.0.1", rig.listen(), 1),
        1,
        "the bar of the node"
    );
    rig.server.stop();
}

/// `rate_window_minutes`: a window of two minutes holds twice the bar, so the questions that a
/// client of one minute lost get their answers, and the old window comes back with `null`. Break: a
/// window that the table of counts keeps from the start.
#[test]
fn a_revision_of_the_window_shows_in_the_next_question() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (upstream, _) = recording_upstream();
    let rig = Rig::start(dir.path(), &upstream, "", "rate_queries_per_minute = 3\n");
    assert_eq!(
        answered("127.0.0.1", rig.listen(), 8),
        3,
        "the bar of a minute"
    );

    rig.patch("server", r#"{"rate_window_minutes": 2}"#);
    assert_eq!(
        answered("127.0.0.1", rig.listen(), 1),
        1,
        "the window of two minutes"
    );

    rig.patch("server", r#"{"rate_window_minutes": null}"#);
    assert_eq!(
        answered("127.0.0.1", rig.listen(), 1),
        0,
        "the window of a minute again"
    );
    rig.server.stop();
}

/// `rate_prefix`: eight clients of one /24 send two questions each at a bar of two, which uses the
/// eight times of the subnet. A ninth address of the subnet is dropped at its first question. With
/// `32/128` its subnet is itself, and it is answered. With `24/56` again the counts of the
/// addresses go back into one subnet, so a tenth address is dropped. Break: a prefix that the
/// limiter keeps from the start.
#[test]
fn a_revision_of_the_prefix_shows_in_the_next_question() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (upstream, _) = recording_upstream();
    let rig = Rig::start(dir.path(), &upstream, "", "rate_queries_per_minute = 2\n");
    for last in 1..=8 {
        assert_eq!(answered(&format!("127.0.0.{last}"), rig.listen(), 2), 2);
    }
    assert_eq!(
        answered("127.0.0.20", rig.listen(), 1),
        0,
        "the subnet is spent"
    );

    rig.patch("server", r#"{"rate_prefix": "32/128"}"#);
    assert_eq!(answered("127.0.0.20", rig.listen(), 1), 1, "its own subnet");

    rig.patch("server", r#"{"rate_prefix": "24/56"}"#);
    assert_eq!(
        answered("127.0.0.21", rig.listen(), 1),
        0,
        "the subnet again"
    );
    rig.server.stop();
}

/// A zone of one name whose TXT answer is about 55 KB, under the config root of `dir`.
fn big_zone(dir: &Path) {
    let zone = dir.join("config").join("zones").join("big-test");
    std::fs::create_dir_all(&zone).expect("the zone directory");
    std::fs::write(
        zone.join("zone.toml"),
        "name = \"big.test\"\nkind = \"primary\"\n",
    )
    .expect("zone.toml");
    let mut text = String::from(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
    );
    for index in 0..200 {
        text.push_str(&format!("t IN TXT \"{index:0>250}\"\n"));
    }
    std::fs::write(zone.join("records.zone"), text).expect("records.zone");
}

/// What a client does to hold a connection, for the three waits of TCP.
#[derive(Clone, Copy)]
enum Hold {
    /// Sends nothing.
    Idle,
    /// Sends the length of a message and one octet of it, and nothing more.
    HalfMessage,
    /// Sends a stream of questions for a large answer, and reads nothing for a while.
    StopsReading,
}

/// How many questions a client of [`Hold::StopsReading`] sends, and so how many answers it asks
/// for. The answers are far more than the buffers of a connection on loopback hold.
const STREAM: usize = 300;

/// Hold a connection to `listen` as `hold` says for about `watch`, and tell whether the server
/// closed it. A client that sends nothing or half a message is watched with a read that waits
/// `watch`: the close of the server ends it at once, and a connection that stays open ends it at
/// `watch`. A client that stops reading sleeps `watch`, and then reads the answers: a connection
/// that the server closed gives fewer than were asked for.
fn closed_by_server(listen: &str, hold: Hold, watch: Duration) -> bool {
    let mut stream = TcpStream::connect(listen).expect("the listener takes a connection");
    match hold {
        Hold::Idle | Hold::HalfMessage => {
            if matches!(hold, Hold::HalfMessage) {
                stream.write_all(&[0, 30, 0]).expect("half a message");
            }
            stream
                .set_read_timeout(Some(watch))
                .expect("a read timeout");
            match stream.read(&mut [0u8; 1]) {
                Ok(0) => true,
                Ok(_) => false,
                Err(error) => !matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
            }
        }
        Hold::StopsReading => {
            let query = question("t.big.test", 16, None);
            let mut all = Vec::new();
            for _ in 0..STREAM {
                all.extend_from_slice(&u16::try_from(query.len()).expect("a length").to_be_bytes());
                all.extend_from_slice(&query);
            }
            stream.write_all(&all).expect("the questions go out");
            std::thread::sleep(watch);
            stream
                .set_read_timeout(Some(LIMIT))
                .expect("a read timeout");
            let mut buffer = vec![0u8; 1 << 16];
            let mut answers = 0;
            while answers < STREAM {
                let mut length = [0u8; 2];
                if stream.read_exact(&mut length).is_err() {
                    break;
                }
                let length = usize::from(u16::from_be_bytes(length));
                if stream.read_exact(&mut buffer[..length]).is_err() {
                    break;
                }
                answers += 1;
            }
            answers < STREAM
        }
    }
}

/// The three waits of TCP, in one server. At one second each, a client that holds a connection as
/// the wait names is closed. After a revision that gives each 60 seconds, the same client is not
/// closed in the seconds that the first one was. Break: a wait that a listener reads once, at the
/// start, rather than at each accept.
#[test]
fn a_revision_of_the_waits_of_tcp_shows_in_the_next_connection() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (upstream, _) = recording_upstream();
    std::fs::create_dir_all(dir.path().join("config")).expect("the config root");
    big_zone(dir.path());
    let rig = Rig::start(
        dir.path(),
        &upstream,
        "tcp_idle_timeout_seconds = 1\ntcp_read_timeout_seconds = 1\ntcp_write_timeout_seconds = 1\n",
        "",
    );
    let few = Duration::from_secs(3);
    for (hold, watch) in [
        (Hold::Idle, LIMIT),
        (Hold::HalfMessage, LIMIT),
        (Hold::StopsReading, few),
    ] {
        assert!(closed_by_server(rig.listen(), hold, watch), "at one second");
    }

    rig.patch(
        "node",
        r#"{"tcp_idle_timeout_seconds": 60, "tcp_read_timeout_seconds": 60, "tcp_write_timeout_seconds": 60}"#,
    );
    for hold in [Hold::Idle, Hold::HalfMessage, Hold::StopsReading] {
        assert!(
            !closed_by_server(rig.listen(), hold, few),
            "at sixty seconds"
        );
    }
    rig.server.stop();
}

/// The backlog that the kernel holds for the TCP listener on `port`: the send queue that `ss`
/// shows for a socket in the state LISTEN, which is its `sk_max_ack_backlog`. `None` where the
/// host has no `ss`.
fn backlog_of(port: u16) -> Option<u32> {
    let output = std::process::Command::new("ss")
        .args(["-H", "-t", "-l", "-n"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let found = text.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields
            .get(3)
            .is_some_and(|local| local.ends_with(&format!(":{port}")))
            .then(|| fields.get(2)?.parse().ok())?
    });
    Some(found.unwrap_or_else(|| panic!("no listening socket on port {port}")))
}

/// The receive and send buffers, in octets as the kernel holds them, of each UDP socket on `port`
/// that `ss` lists, or `None` where the host has no `ss`.
fn buffers_of(port: u16) -> Option<Vec<(u64, u64)>> {
    let output = std::process::Command::new("ss")
        .args(["-H", "-u", "-n", "-m", "-a"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let (mut ours, mut found) = (false, Vec::new());
    for line in text.lines() {
        if let Some(skmem) = line.trim().strip_prefix("skmem:") {
            if std::mem::take(&mut ours) {
                let part = |key: &str| {
                    skmem
                        .split([',', '(', ')'])
                        .find_map(|item| item.strip_prefix(key)?.parse::<u64>().ok())
                };
                found.push((part("rb")?, part("tb")?));
            }
        } else {
            ours = line
                .split_whitespace()
                .nth(3)
                .is_some_and(|local| local.ends_with(&format!(":{port}")));
        }
    }
    Some(found)
}

/// The limit of the kernel on a buffer that a process asks for, from `/proc/sys/net/core`.
fn cap(name: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

/// `tcp_backlog`, `udp_receive_buffer_kib` and `udp_send_buffer_kib`: a revision changes the socket
/// that runs, with no new socket, and the kernel shows it. The backlog is the one of the listening
/// socket, and the buffers are the ones of each UDP socket of the address, which the kernel doubles.
/// Where the host has no `ss`, or caps the buffers under 96 KiB, the buffers are not read. Break:
/// a setting that only a listener made after the revision reads.
#[test]
fn a_revision_of_the_backlog_and_the_buffers_shows_on_the_sockets_that_run() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (upstream, _) = recording_upstream();
    let rig = Rig::start(
        dir.path(),
        &upstream,
        "tcp_backlog = 64\nudp_receive_buffer_kib = 64\nudp_send_buffer_kib = 96\n",
        "",
    );
    let port = rig
        .listen()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .expect("a port");
    let buffers = buffers_of(port).filter(|_| cap("rmem_max").min(cap("wmem_max")) >= 96 * 1024);
    if buffers.is_none() {
        eprintln!("the buffers are not read: no ss, or a cap under 96 KiB");
    }
    let Some(backlog) = backlog_of(port) else {
        eprintln!("no ss on this host, so the sockets are not read");
        return;
    };
    assert_eq!(backlog, 64);
    if let Some(sockets) = &buffers {
        assert!(!sockets.is_empty(), "no UDP socket on port {port}");
        assert!(
            sockets
                .iter()
                .all(|&socket| socket == (128 * 1024, 192 * 1024)),
            "{sockets:?}"
        );
    }

    rig.patch(
        "node",
        r#"{"tcp_backlog": 100, "udp_receive_buffer_kib": 96, "udp_send_buffer_kib": 64}"#,
    );
    assert_eq!(backlog_of(port), Some(100));
    if buffers.is_some() {
        let sockets = buffers_of(port).expect("ss ran before");
        assert!(
            sockets
                .iter()
                .all(|&socket| socket == (192 * 1024, 128 * 1024)),
            "{sockets:?}"
        );
    }
    rig.server.stop();
}

/// The suffix `@device` of a `listen` entry waits for a restart. The revision answers with the wait,
/// the listener that runs keeps serving, and the next start reads the entry: with `@lo` the node
/// serves the next question and waits for nothing, and a device that does not exist is refused where
/// the revision is made. Break: a revision of `listen` that does not name `listen` in the settings that
/// wait.
#[test]
fn a_revision_of_a_device_waits_for_a_restart_and_the_next_start_reads_it() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (upstream, _) = recording_upstream();
    let rig = Rig::start(dir.path(), &upstream, "", "");
    let listen = rig.listen().to_owned();
    let with = |suffix: &str| format!(r#"{{"listen": ["{listen}{suffix}"]}}"#);
    let waiting = |rig: &Rig| {
        let (status, _, body) = rig.session.send("GET", "/api/info", None, b"");
        assert_eq!(status, 200, "{body}");
        body.contains("waits_for_restart")
    };
    assert!(!waiting(&rig));

    assert!(rig.patch("node", &with("@lo")).contains(r#""listen""#));
    assert!(waiting(&rig), "the suffix waits");
    assert_eq!(
        answered("127.0.0.1", rig.listen(), 1),
        1,
        "the listener that runs"
    );

    let Rig { node, server, .. } = rig;
    server.stop();
    let server = node.start(Path::new(NEW), 2);
    let rig = Rig {
        session: node.session(),
        node,
        server,
    };
    assert!(!waiting(&rig), "the start read the entry");
    assert_eq!(
        answered("127.0.0.1", rig.listen(), 1),
        1,
        "the listener on lo"
    );

    // A device that the host lacks is refused where the revision is made, so no start meets it.
    let (status, _, body) = rig.session.send(
        "PATCH",
        "/api/node",
        Some("application/json"),
        with("@tadoru-no0").as_bytes(),
    );
    assert_eq!(status, 422, "{body}");
    assert!(body.contains("tadoru-no0"), "{body}");
    assert_eq!(answered("127.0.0.1", rig.listen(), 1), 1);
    rig.server.stop();
}
