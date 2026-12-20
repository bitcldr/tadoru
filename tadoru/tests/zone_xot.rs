//! Zone transfers over DNS over TLS and DNS over QUIC through the built binary, the primary side of
//! RFC 9103. Each server here listens on plain TCP, on DoT and on DoQ, with a certificate of a test
//! authority for `ns1.lab.test`. Each transfer is read back through `dns_proto::transfer::Reader`,
//! padded, as a secondary of this server reads one. Each allowed request has its refusal beside it:
//! plain TCP and UDP beside TLS and QUIC, TLS 1.2 and no ALPN beside TLS 1.3 and `dot`, another
//! certificate beside the pinned one, and a revision that takes the rule away again.
//!
//! A transfer spends a start of its client, 6 a minute for an address and 12 for its `/24`, so the
//! tests spread their clients over addresses of the loopback network.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dns_proto::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{
    Class, Edns, KeyPin, Message, Name, Opcode, Question, RData, Rcode, Record, RecordType, Serial,
    Soa, Ttl,
};
use rcgen::PublicKeyData as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sha2::Digest as _;

mod common;
mod witness;

use witness::{a_zone_in, command, said, started_on, stop};

/// The name on the certificate of the server.
const HOST: &str = "ns1.lab.test";

/// How long a step waits for the server: a handshake, an answer, a line of the log.
const WAIT: Duration = Duration::from_secs(10);

/// The text of a refusal of a plain channel to a client that a rule takes over TLS or QUIC.
const ENCRYPTED_ONLY: &str = "this zone transfers over TLS or QUIC alone";

/// The text of a transfer over TLS 1.2.
const NEEDS_TLS_13: &str = "a zone transfer over TLS needs TLS 1.3";

/// The text of a transfer over TLS with no ALPN.
const NEEDS_DOT: &str = "a zone transfer over TLS needs the ALPN dot";

/// The variable that makes a missing `dig`, or a `dig` without TLS, fail the test of `dig`.
const REQUIRE_DIG: &str = "TADORU_REQUIRE_DIG";

/// A client certificate: its certificate and key, and the pin of its key.
struct Identity {
    certificate: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    pin: KeyPin,
}

impl Identity {
    /// A new self-signed client certificate with a key of its own.
    fn new(name: &str) -> Self {
        let made = rcgen::generate_simple_self_signed(vec![name.to_owned()])
            .expect("a client certificate");
        let digest: [u8; 32] =
            sha2::Sha256::digest(made.signing_key.subject_public_key_info()).into();
        Self {
            certificate: made.cert.der().clone(),
            key: PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()),
            pin: KeyPin::new(digest),
        }
    }
}

/// A server of this test: the binary on the roots of `dir`, and where it listens.
struct Primary {
    dir: tempfile::TempDir,
    server: Option<witness::Server>,
    listen: SocketAddr,
    tls: SocketAddr,
    quic: SocketAddr,
    metrics: String,
    /// The authority of the certificate of the server, and its file.
    ca: CertificateDer<'static>,
    ca_file: PathBuf,
    /// The runtime of the QUIC clients, and of the TCP connections from a chosen source.
    runtime: tokio::runtime::Runtime,
}

impl Primary {
    /// The zone `lab.test` at serial 100 with `rules` in its `zone.toml`, served by a new binary.
    fn start(rules: &str) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
        a_zone_in(dir.path(), "lab-test", "lab.test", rules, 100);
        Self::start_in(dir)
    }

    /// The zone `lab.test` at serial 100 with `rules`, and 24 hosts, so that a change of one record
    /// fits a difference that the server keeps.
    fn start_wide(rules: &str) -> Self {
        let hosts = (0..24u8).map(|host| format!("h{host:02} IN A 192.0.2.{}\n", 100 + host));
        Self::start_with(rules, &hosts.collect::<String>())
    }

    /// The zone `lab.test` at serial 100 with `rules`, and [`BIG`] TXT records of 200 octets, so
    /// that a transfer takes several messages of about 16,000 octets each.
    fn start_big(rules: &str) -> Self {
        let text = "x".repeat(200);
        let records = (0..BIG).map(|n| format!("t{n:04} IN TXT \"{text}\"\n"));
        Self::start_with(rules, &records.collect::<String>())
    }

    /// The zone `lab.test` at serial 100 with `rules`, and the lines `more` after its SOA, NS and A.
    fn start_with(rules: &str, more: &str) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
        a_zone_in(dir.path(), "lab-test", "lab.test", rules, 100);
        let text = format!(
            "$TTL 300\n@ IN SOA ns admin ( 100 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n{more}"
        );
        std::fs::write(dir.path().join("config/zones/lab-test/records.zone"), text)
            .expect("records.zone can be written");
        Self::start_in(dir)
    }

    /// Write the certificate, the key at mode 0600 and `node.toml` into `dir`, and start the
    /// binary on it.
    fn start_in(dir: tempfile::TempDir) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        sources_bind();
        let mut authority = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        authority
            .distinguished_name
            .push(rcgen::DnType::CommonName, "XoT test authority");
        let authority = rcgen::CertifiedIssuer::self_signed(
            authority,
            rcgen::KeyPair::generate().expect("a key of the authority"),
        )
        .expect("the authority");
        let key = rcgen::KeyPair::generate().expect("a key of the server");
        let leaf = rcgen::CertificateParams::new(vec![HOST.to_owned()])
            .expect("params")
            .signed_by(&key, &*authority)
            .expect("the certificate of the server");
        let tls_dir = dir.path().join("tls");
        std::fs::create_dir_all(&tls_dir).expect("the directory of the certificate");
        let chain = tls_dir.join("chain.pem");
        let key_file = tls_dir.join("key.pem");
        let ca_file = tls_dir.join("ca.pem");
        std::fs::write(&chain, format!("{}{}", leaf.pem(), authority.pem())).expect("the chain");
        std::fs::write(&key_file, key.serialize_pem()).expect("the key");
        // The binary refuses a key that other users can read.
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
            .expect("the key can be made private");
        std::fs::write(&ca_file, authority.pem()).expect("the authority");

        let port = |_| SocketAddr::from((Ipv4Addr::LOCALHOST, common::port()));
        let [listen, tls, quic, metrics] = [0, 1, 2, 3].map(port);
        std::fs::write(
            dir.path().join("config/node.toml"),
            format!(
                "listen = [\"{listen}\"]\ntls_listen = [\"{tls}\"]\nquic_listen = [\"{quic}\"]\n\
                 metrics_listen = \"{metrics}\"\nclock_grace_minutes = 0\n\
                 tls_certificate_file = {chain:?}\ntls_private_key_file = {key_file:?}\n"
            ),
        )
        .expect("node.toml can be written");
        let (server, _) = started_on(dir.path(), 1, Some(&listen.to_string()));
        let primary = Self {
            dir,
            server: Some(server),
            listen,
            tls,
            quic,
            metrics: metrics.to_string(),
            ca: authority.der().clone(),
            ca_file,
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .expect("a runtime"),
        };
        primary.wait_for_tls();
        primary
    }

    /// Wait until the DoT listener ends a handshake, within [`WAIT`].
    fn wait_for_tls(&self) {
        let began = Instant::now();
        let client = self.client(&rustls::version::TLS13, Some(b"dot"), None);
        loop {
            if self.try_dot(Ipv4Addr::LOCALHOST, &client).is_ok() {
                return;
            }
            assert!(began.elapsed() < WAIT, "no DoT handshake:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// What the server logged, with the colours of a terminal taken out.
    fn log(&self) -> String {
        let text = witness::logged(self.dir.path(), 1);
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars();
        while let Some(one) = chars.next() {
            match one {
                '\u{1b}' => drop(chars.by_ref().find(|&mark| mark == 'm')),
                _ => out.push(one),
            }
        }
        out
    }

    /// Wait until `check` holds, within [`WAIT`], and fail with `what` and the log where it does
    /// not. The log and the metrics trail the last octet of a transfer: the writer can send the FIN
    /// before it records the transfer, and the log goes through two threads. `check` gets the
    /// absolute deadline of the wait, so a probe inside it spends only the time that is left.
    fn eventually(&self, what: &str, check: impl Fn(Instant) -> bool) {
        let deadline = Instant::now() + WAIT;
        while !check(deadline) {
            assert!(
                Instant::now() < deadline,
                "{what}, not within {WAIT:?}:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Wait for a line of the log that holds `words`, within [`WAIT`].
    fn wait_for_line(&self, words: &str) {
        let began = Instant::now();
        while !self.log().contains(words) {
            assert!(began.elapsed() < WAIT, "no line {words:?}:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// A client of TLS that trusts the authority, speaks `version` alone, offers `alpn` and shows
    /// `identity` where the server asks.
    fn client(
        &self,
        version: &'static rustls::SupportedProtocolVersion,
        alpn: Option<&[u8]>,
        identity: Option<&Identity>,
    ) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.ca.clone()).expect("the authority is a root");
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[version])
        .expect("the version")
        .with_root_certificates(roots);
        let mut config = match identity {
            Some(identity) => builder
                .with_client_auth_cert(
                    vec![identity.certificate.clone()],
                    PrivateKeyDer::Pkcs8(identity.key.clone_key()),
                )
                .expect("the client certificate"),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = alpn.map(|alpn| vec![alpn.to_vec()]).unwrap_or_default();
        Arc::new(config)
    }

    /// A TCP connection to `to` from the address `source` of the loopback network, with a read
    /// timeout of [`WAIT`].
    fn tcp(&self, source: Ipv4Addr, to: SocketAddr) -> std::io::Result<TcpStream> {
        let stream = self.runtime.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.bind(SocketAddr::from((source, 0)))?;
            socket.connect(to).await
        })?;
        let stream = stream.into_std()?;
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(WAIT))?;
        Ok(stream)
    }

    /// A DoT connection from `source` whose handshake ended.
    fn try_dot(
        &self,
        source: Ipv4Addr,
        client: &Arc<rustls::ClientConfig>,
    ) -> std::io::Result<Dot> {
        let mut socket = self.tcp(source, self.tls)?;
        let name = ServerName::try_from(HOST).expect("a name");
        let mut connection = rustls::ClientConnection::new(Arc::clone(client), name)
            .map_err(std::io::Error::other)?;
        while connection.is_handshaking() {
            connection.complete_io(&mut socket)?;
        }
        Ok(Dot(rustls::StreamOwned::new(connection, socket)))
    }

    /// A DoT connection from `source` on `client`.
    fn dot(&self, source: Ipv4Addr, client: &Arc<rustls::ClientConfig>) -> Dot {
        self.try_dot(source, client).expect("a DoT handshake")
    }

    /// A DoQ connection from `source` that shows `identity` where the server asks.
    fn doq(&self, source: Ipv4Addr, identity: Option<&Identity>) -> Doq {
        self.doq_with(source, identity, None)
    }

    /// [`Primary::doq`], whose streams give the server `window` octets of credit each where it is
    /// given, so a transfer of several messages waits for the client to read.
    fn doq_with(&self, source: Ipv4Addr, identity: Option<&Identity>, window: Option<u32>) -> Doq {
        let tls = self.client(&rustls::version::TLS13, Some(b"doq"), identity);
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("a QUIC client");
        let _entered = self.runtime.enter();
        let mut endpoint =
            quinn::Endpoint::client(SocketAddr::from((source, 0))).expect("a QUIC endpoint");
        let mut config = quinn::ClientConfig::new(Arc::new(quic));
        if let Some(window) = window {
            let mut transport = quinn::TransportConfig::default();
            transport
                .stream_receive_window(quinn::VarInt::from_u32(window))
                .receive_window(quinn::VarInt::from_u32(4 << 20));
            config.transport_config(Arc::new(transport));
        }
        endpoint.set_default_client_config(config);
        let connecting = endpoint.connect(self.quic, HOST).expect("an attempt");
        let connection = self
            .runtime
            .block_on(async { tokio::time::timeout(WAIT, connecting).await })
            .expect("the handshake ends in time")
            .expect("a DoQ handshake");
        Doq {
            endpoint,
            connection,
        }
    }

    /// Ask `query` over DoQ on a new stream of `doq`, and give every message of the answer, read
    /// to the FIN.
    fn ask_doq(&self, doq: &Doq, query: &[u8]) -> Vec<Vec<u8>> {
        let framed = framed(query);
        let stream = self.runtime.block_on(async {
            tokio::time::timeout(WAIT, async {
                let (mut send, mut recv) = doq.connection.open_bi().await.expect("a stream");
                send.write_all(&framed).await.expect("the query goes out");
                send.finish().expect("the FIN of the query");
                recv.read_to_end(1 << 20)
                    .await
                    .expect("the answer to its FIN")
            })
            .await
        });
        frames(&stream.expect("the answer comes in time"))
    }

    /// Ask `query` over DoQ on a new stream of `doq`, and read its first message alone, so that
    /// the rest of the transfer waits on the credit of the stream.
    fn hold_doq(&self, doq: &Doq, query: &[u8]) -> Held {
        let framed = framed(query);
        let held = self.runtime.block_on(async {
            tokio::time::timeout(WAIT, async {
                let (mut send, mut recv) = doq.connection.open_bi().await.expect("a stream");
                send.write_all(&framed).await.expect("the query goes out");
                send.finish().expect("the FIN of the query");
                let mut read = vec![0u8; 2];
                recv.read_exact(&mut read).await.expect("the first length");
                let length = usize::from(u16::from_be_bytes([read[0], read[1]]));
                read.resize(2 + length, 0);
                recv.read_exact(&mut read[2..])
                    .await
                    .expect("the first message");
                Held { recv, read }
            })
            .await
        });
        held.expect("the first message comes in time")
    }

    /// Read the rest of `held` to its FIN, and give every message of the stream.
    fn finish_held(&self, mut held: Held) -> Vec<Vec<u8>> {
        let rest = self
            .runtime
            .block_on(async { tokio::time::timeout(WAIT, held.recv.read_to_end(1 << 20)).await });
        let rest = rest
            .expect("the rest comes in time")
            .expect("the rest to its FIN");
        held.read.extend_from_slice(&rest);
        frames(&held.read)
    }

    /// The page of the metrics endpoint, read before `deadline`.
    /// The connect, the write and each read take only the time left before `deadline`. A page that
    /// does not come whole by then is what came, and a probe that fails is an empty page.
    fn metrics_page(&self, deadline: Instant) -> String {
        let left = || {
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        };
        let address: SocketAddr = self.metrics.parse().expect("an address this test wrote");
        let Ok(mut stream) = TcpStream::connect_timeout(&address, left()) else {
            return String::new();
        };
        let request = b"GET /metrics HTTP/1.1\r\nHost: tadoru\r\nConnection: close\r\n\r\n";
        if stream.set_write_timeout(Some(left())).is_err() || stream.write_all(request).is_err() {
            return String::new();
        }
        let mut page = Vec::new();
        let mut chunk = [0u8; 4096];
        while Instant::now() < deadline && stream.set_read_timeout(Some(left())).is_ok() {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => page.extend_from_slice(&chunk[..read]),
            }
        }
        String::from_utf8_lossy(&page).into_owned()
    }

    /// Apply `text` as `server.toml` to the running server, and give the revision it made.
    fn apply_server(&self, text: &str) -> u64 {
        let file = self.dir.path().join(format!("server-{}.toml", text.len()));
        std::fs::write(&file, text).expect("the file can be written");
        let output = command(
            self.dir.path(),
            &[
                "config",
                "apply",
                file.to_str().expect("a path"),
                "--as-file",
                "server.toml",
            ],
        );
        let printed = said(&output);
        assert!(output.status.success(), "apply was refused: {printed}");
        printed
            .split_whitespace()
            .skip_while(|word| *word != "revision")
            .nth(1)
            .and_then(|number| number.parse().ok())
            .unwrap_or_else(|| panic!("no revision in {printed:?}"))
    }

    /// The revision that the state root names now.
    fn revision(&self) -> u64 {
        witness::revision(self.dir.path())
            .trim()
            .parse()
            .expect("the pointer names a number")
    }
}

impl Drop for Primary {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            stop(server);
        }
    }
}

/// A DoT connection whose handshake ended.
struct Dot(rustls::StreamOwned<rustls::ClientConnection, TcpStream>);

impl Dot {
    /// Send `message` with its length.
    fn send(&mut self, message: &[u8]) {
        self.0
            .write_all(&framed(message))
            .expect("the query goes out");
        self.0.flush().expect("the query is sent");
    }

    /// The next message of the connection.
    fn receive(&mut self) -> Vec<u8> {
        let mut prefix = [0u8; 2];
        self.0
            .read_exact(&mut prefix)
            .expect("an answer comes back");
        let mut message = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        self.0.read_exact(&mut message).expect("the whole answer");
        message
    }

    /// Ask `query`, and read its one answer.
    ///
    /// DoT gives no end of a transfer but its closing SOA, so a stray message after it would read
    /// as the answer here. The answer must have the ID and the type of the question of its query.
    fn ask(&mut self, query: &[u8]) -> Message<'static> {
        self.send(query);
        let answer = parsed(&self.receive());
        let asked = parsed(query);
        assert_eq!(answer.id, asked.id, "the answer of another query");
        let qtype =
            |message: &Message<'_>| message.questions.first().map(|question| question.qtype);
        assert_eq!(
            qtype(&answer),
            qtype(&asked),
            "the answer of another question"
        );
        answer
    }

    /// Ask `query`, a transfer of `mode`, and read it as a padded secondary reads it, with every
    /// message as it came.
    fn transfer(
        &mut self,
        query: &[u8],
        mode: Mode,
    ) -> (Result<Transferred, TransferError>, Vec<Vec<u8>>) {
        self.send(query);
        let id = u16::from_be_bytes([query[0], query[1]]);
        let mut reader = reader(id, mode);
        let mut messages = Vec::new();
        loop {
            let message = self.receive();
            messages.push(message);
            match reader.read(messages.last().expect("a message")) {
                Ok(Step::More(next)) => reader = next,
                Ok(Step::Done(done)) => return (Ok(done), messages),
                Err(error) => return (Err(error), messages),
            }
        }
    }
}

/// A stream of DoQ whose first message the client read, and whose rest waits.
struct Held {
    recv: quinn::RecvStream,
    read: Vec<u8>,
}

/// A DoQ connection whose handshake ended, with its endpoint.
struct Doq {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
}

impl Drop for Doq {
    fn drop(&mut self) {
        self.connection.close(quinn::VarInt::from_u32(0), b"");
        self.endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}

/// `message` with the two-octet length of a stream in front of it.
fn framed(message: &[u8]) -> Vec<u8> {
    let length = u16::try_from(message.len()).expect("a short message");
    let mut framed = length.to_be_bytes().to_vec();
    framed.extend_from_slice(message);
    framed
}

/// The messages of one stream of DoQ, read to its FIN: each with its two-octet length, and no octet
/// left over, as RFC 9250 section 4.2 frames them.
fn frames(mut stream: &[u8]) -> Vec<Vec<u8>> {
    let mut messages = Vec::new();
    while !stream.is_empty() {
        let Some((length, rest)) = stream.split_first_chunk::<2>() else {
            panic!(
                "a stray octet at the end of the stream, after {} messages",
                messages.len()
            );
        };
        let length = usize::from(u16::from_be_bytes(*length));
        assert!(
            rest.len() >= length,
            "a message of {length} octets cut at the FIN, {} octets left",
            rest.len()
        );
        let (message, after) = rest.split_at(length);
        messages.push(message.to_vec());
        stream = after;
    }
    messages
}

/// The reader of a secondary over TLS or QUIC for the query `id` of `lab.test`: padded, with
/// limits that no test reaches.
fn reader(id: u16, mode: Mode) -> Reader {
    Reader::new(
        id,
        Name::from_text("lab.test.").expect("a name").into_owned(),
        mode,
        Limits {
            records: 1_000,
            messages: 100,
            octets: 1 << 20,
        },
    )
    .padded()
}

/// Read `messages` of one stream of DoQ as a padded secondary reads them.
fn read_back(id: u16, mode: Mode, messages: &[Vec<u8>]) -> Result<Transferred, TransferError> {
    let mut reader = reader(id, mode);
    for (index, message) in messages.iter().enumerate() {
        match reader.read(message)? {
            Step::More(next) => reader = next,
            Step::Done(done) => {
                assert_eq!(
                    index + 1,
                    messages.len(),
                    "messages after the end of the transfer"
                );
                return Ok(done);
            }
        }
    }
    panic!(
        "the stream ended before the transfer: {} messages",
        messages.len()
    )
}

/// A query of `lab.test` for `qtype`, with the ID `id` and an OPT record that advertises 65,535
/// octets, as the secondary of this server sends one over TLS and QUIC.
fn query(id: u16, qtype: RecordType) -> Vec<u8> {
    let question = Question {
        name: Name::from_text("lab.test.").expect("a name"),
        qtype,
        qclass: Class::IN,
    };
    let mut query = Message::query(id, Opcode::QUERY, question);
    query.edns = Some(Edns::new(65_535));
    let mut bytes = Vec::new();
    query.write(&mut bytes).expect("the query writes");
    bytes
}

/// The SOA record of `lab.test` at `serial`, as a client sends it in its IXFR.
fn soa_record(serial: u32) -> Record<'static> {
    let name = |text: &str| Name::from_text(text).expect("a name this test writes");
    Record::new(
        name("lab.test."),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Soa(Soa {
            mname: name("ns.lab.test."),
            rname: name("admin.lab.test."),
            serial: Serial::new(serial),
            refresh: 3600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// The IXFR of `lab.test` from `serial`, with the ID `id` and an OPT record of 65,535 octets.
fn ixfr(id: u16, serial: u32) -> Vec<u8> {
    let question = Question {
        name: Name::from_text("lab.test.").expect("a name"),
        qtype: RecordType::IXFR,
        qclass: Class::IN,
    };
    let mut query = Message::query(id, Opcode::QUERY, question);
    query.edns = Some(Edns::new(65_535));
    query.authorities.push(soa_record(serial));
    let mut bytes = Vec::new();
    query.write(&mut bytes).expect("the query writes");
    bytes
}

/// `bytes` read as a message.
fn parsed(bytes: &[u8]) -> Message<'static> {
    Message::parse(bytes)
        .expect("the answer reads")
        .into_owned()
}

/// The code, the codes of the Extended DNS Errors with their texts, and the count of answer
/// records of `answer`.
fn refusal(answer: &Message<'_>) -> (Rcode, Vec<(u16, String)>, usize) {
    let errors = answer
        .edns
        .as_ref()
        .map(|edns| {
            edns.extended_errors()
                .filter_map(Result::ok)
                .map(|error| (error.code().value(), error.text().to_owned()))
                .collect()
        })
        .unwrap_or_default();
    (answer.rcode(), errors, answer.answers.len())
}

/// A REFUSED with Extended DNS Error 18, `text` and no record.
fn refused(text: &str) -> (Rcode, Vec<(u16, String)>, usize) {
    (Rcode::REFUSED, vec![(18, text.to_owned())], 0)
}

/// The answer to `message` over plain TCP from `source`.
fn over_tcp(primary: &Primary, source: Ipv4Addr, message: &[u8]) -> Message<'static> {
    let mut stream = primary
        .tcp(source, primary.listen)
        .expect("a TCP connection");
    stream
        .write_all(&framed(message))
        .expect("the query goes out");
    let mut prefix = [0u8; 2];
    stream
        .read_exact(&mut prefix)
        .expect("an answer comes back");
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut answer).expect("the whole answer");
    parsed(&answer)
}

/// The answer to `message` over UDP from `source`.
fn over_udp(primary: &Primary, source: Ipv4Addr, message: &[u8]) -> Message<'static> {
    let socket = UdpSocket::bind((source, 0)).expect("a client socket");
    socket.set_read_timeout(Some(WAIT)).expect("a read timeout");
    socket
        .send_to(message, primary.listen)
        .expect("the query goes out");
    let mut reply = [0u8; 65_535];
    let (read, _) = socket.recv_from(&mut reply).expect("an answer");
    parsed(&reply[..read])
}

/// The whole zone of three records at serial 100: its SOA, then the NS and the A record.
fn the_zone(transferred: &Result<Transferred, TransferError>) {
    whole(transferred, 2);
}

/// The whole zone at serial 100, with `count` records beside its SOA.
fn whole(transferred: &Result<Transferred, TransferError>, count: usize) {
    match transferred {
        Ok(Transferred::Whole { soa, records }) => {
            assert!(matches!(&soa.rdata, RData::Soa(soa) if soa.serial == Serial::new(100)));
            assert_eq!(records.len(), count, "a zone of {} records", records.len());
        }
        other => panic!("not the whole zone: {other:?}"),
    }
}

/// The value of the gauge `name`, which has no label, on `page`.
fn gauge(page: &str, name: &str) -> Option<f64> {
    page.lines()
        .filter_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .find_map(|value| value.trim().parse().ok())
}

/// The count of the lines of `log` that say that a transfer over `transport` was sent, with the
/// field written bare or quoted.
fn sent_lines(log: &str, transport: &str) -> usize {
    lines_with(
        log,
        &["sent a zone transfer", &format!("transport={transport}")],
    )
    .len()
        + lines_with(
            log,
            &[
                "sent a zone transfer",
                &format!("transport=\"{transport}\""),
            ],
        )
        .len()
}

/// Each message carries an OPT record and ends on a block of 468 octets, as a transfer over TLS
/// and QUIC pads under a ceiling of 65,535.
fn padded(messages: &[Vec<u8>]) {
    assert!(!messages.is_empty());
    for message in messages {
        assert!(
            parsed(message).edns.is_some(),
            "a message with no OPT record"
        );
        assert_eq!(
            message.len() % 468,
            0,
            "a message of {} octets",
            message.len()
        );
    }
}

/// The ID of each message is 0, as RFC 9250 asks of DoQ.
fn ids_are_zero(messages: &[Vec<u8>]) {
    assert!(messages.iter().all(|message| message[..2] == [0, 0]));
}

/// The one difference of `transferred`, from 100 to 101, which adds `a.lab.test.` alone.
fn one_difference(transferred: Result<Transferred, TransferError>) {
    match transferred {
        Ok(Transferred::Incremental { differences, .. }) if differences.len() == 1 => {
            let difference = &differences[0];
            assert_eq!(
                (difference.older_serial(), difference.newer_serial()),
                (Serial::new(100), Serial::new(101))
            );
            assert!(difference.deleted().is_empty());
            let added: Vec<String> = difference.added().iter().map(ToString::to_string).collect();
            assert_eq!(added.len(), 1, "{added:?}");
            assert!(added[0].starts_with("a.lab.test."), "{added:?}");
        }
        other => panic!("not one difference: {other:?}"),
    }
}

/// The lines of `log` that hold every one of `words`.
fn lines_with<'l>(log: &'l str, words: &[&str]) -> Vec<&'l str> {
    log.lines()
        .filter(|line| words.iter().all(|word| line.contains(word)))
        .collect()
}

/// The value of the counter of sent transfers of `transport` on `page`, or 0 where it has none.
fn sent_over(page: &str, transport: &str) -> f64 {
    page.lines()
        .filter(|line| line.starts_with("dns_transfers_total{"))
        .filter(|line| line.contains("outcome=\"sent\""))
        .filter(|line| line.contains(&format!("transport=\"{transport}\"")))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .sum()
}

/// The addresses of the clients of the tests. A transfer spends a start of its address and of its
/// `/24`, so the tests that ask many spread them.
const ONE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
const TWO: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const THREE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
const FOUR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(127, 0, 1, 3);

/// The TXT records of the zone that [`Primary::start_big`] makes.
const BIG: usize = 600;

/// Each address of the clients binds on this host, or the test fails first and names the missing
/// ones. Linux holds the whole of 127.0.0.0/8 on loopback, and another system may hold 127.0.0.1
/// alone.
fn sources_bind() {
    let missing: Vec<Ipv4Addr> = [ONE, TWO, THREE, FOUR, ELSEWHERE]
        .into_iter()
        .filter(|source| {
            UdpSocket::bind((*source, 0)).is_err()
                || std::net::TcpListener::bind((*source, 0)).is_err()
        })
        .collect();
    assert!(
        missing.is_empty(),
        "these addresses of loopback do not bind on this host: {missing:?}"
    );
}

/// A rule of `encrypted = true` for 127.0.0.1 sends the zone over DoT and over DoQ, padded, and
/// never over plain TCP or UDP. DoT, on TLS 1.3 with `dot`, reads the whole zone, each message
/// with an OPT record and on a block of 468, and its connection answers an SOA query after it. DoQ
/// reads it whole too, each message with ID 0, to the FIN. Plain TCP from the same address gets
/// REFUSED with code 18 and the text of a zone that transfers over TLS or QUIC alone, an IXFR over
/// UDP gets REFUSED with code 18, and the SOA over UDP answers. The log names each transport, and
/// the metrics count one sent transfer over TLS and one over QUIC, and none over TCP.
///
/// Breaks: DoT or DoQ calls `handle`; plain TCP counts as encrypted; the text of a plain channel
/// goes; no padding over TLS and QUIC; a message of DoQ with another ID than 0.
#[test]
fn an_encrypted_rule_sends_the_zone_over_dot_and_doq_and_never_over_plain_tcp_or_udp() {
    let primary =
        Primary::start("\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\nencrypted = true\n");
    let client = primary.client(&rustls::version::TLS13, Some(b"dot"), None);
    let mut dot = primary.dot(ONE, &client);
    let (over_tls, tls_messages) = dot.transfer(&query(0x7101, RecordType::AXFR), Mode::Axfr);
    let after = dot.ask(&query(0x7102, RecordType::SOA));

    let doq = primary.doq(ONE, None);
    let quic_messages = primary.ask_doq(&doq, &query(0, RecordType::AXFR));
    let over_quic = read_back(0, Mode::Axfr, &quic_messages);

    let plain = over_tcp(&primary, ONE, &query(0x7103, RecordType::AXFR));
    let datagram = over_udp(&primary, ONE, &ixfr(0x7104, 99));
    let soa = over_udp(&primary, ONE, &query(0x7105, RecordType::SOA));
    primary.eventually(
        "a line and a count of the transfers over TLS and QUIC",
        |deadline| {
            let (log, page) = (primary.log(), primary.metrics_page(deadline));
            ["tls", "quic"].iter().all(|transport| {
                sent_lines(&log, transport) > 0 && sent_over(&page, transport) > 0.0
            })
        },
    );
    let page = primary.metrics_page(Instant::now() + WAIT);
    let log = primary.log();

    the_zone(&over_tls);
    padded(&tls_messages);
    assert_eq!(after.rcode(), Rcode::NOERROR, "{log}");
    the_zone(&over_quic);
    padded(&quic_messages);
    ids_are_zero(&quic_messages);
    assert_eq!(refusal(&plain), refused(ENCRYPTED_ONLY), "{log}");
    let (code, errors, records) = refusal(&datagram);
    assert_eq!(
        (
            code,
            errors.iter().map(|(code, _)| *code).collect::<Vec<_>>(),
            records
        ),
        (Rcode::REFUSED, vec![18], 0)
    );
    assert_eq!(soa.rcode(), Rcode::NOERROR);
    assert_eq!(soa.answers.len(), 1);
    for transport in ["tls", "quic"] {
        assert_eq!(sent_lines(&log, transport), 1, "{transport}:\n{log}");
        assert_eq!(sent_over(&page, transport), 1.0, "{page}");
    }
    assert_eq!(sent_over(&page, "tcp"), 0.0, "{page}");
}

/// The gate of the transport refuses a transfer over TLS 1.2 and one with no ALPN, each with its
/// own text, before the rules, and each connection answers an SOA query after it. A client of
/// TLS 1.3 and `dot` from 127.0.0.2, which no rule names, gets REFUSED with code 18 and no text.
///
/// Breaks: the check of TLS 1.3 or of the ALPN goes.
#[test]
fn the_gate_of_tls_refuses_tls_12_no_alpn_and_strangers_and_keeps_their_answers() {
    let primary =
        Primary::start("\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\nencrypted = true\n");
    let cases = [
        (
            &rustls::version::TLS12,
            Some(&b"dot"[..]),
            ONE,
            refused(NEEDS_TLS_13),
        ),
        (&rustls::version::TLS13, None, ONE, refused(NEEDS_DOT)),
        (&rustls::version::TLS13, Some(&b"dot"[..]), TWO, refused("")),
    ];
    for (version, alpn, source, expected) in cases {
        let mut dot = primary.dot(source, &primary.client(version, alpn, None));
        let got = dot.ask(&query(0x7201, RecordType::AXFR));
        let after = dot.ask(&query(0x7202, RecordType::SOA));
        assert_eq!(
            refusal(&got),
            expected,
            "{source} {alpn:?}\n{}",
            primary.log()
        );
        assert_eq!(after.rcode(), Rcode::NOERROR);
    }
}

/// A rule of `client_certificate` sends the zone to the holder of the pinned key alone. The start
/// logs that the configurations ask for client certificates. Certificate A transfers over DoT and
/// over DoQ, and the log names its pin as `client_key`. Over TLS 1.2 the same certificate gets the
/// text of TLS 1.3, although its session holds the pin. Certificate B and no certificate get
/// REFUSED with code 18 and no text on both, and so does plain TCP.
///
/// Breaks: the offer stays off; a rule ignores its pins; DoT or DoQ reads no client key; the check
/// of TLS 1.3 is skipped where a key is there.
#[test]
fn a_pinned_rule_sends_the_zone_to_the_holder_of_the_key_alone() {
    let a = Identity::new("a.client.test");
    let b = Identity::new("b.client.test");
    let primary = Primary::start(&format!(
        "\n[[transfer.allow]]\nclient_certificate = [\"{}\"]\n",
        a.pin
    ));
    primary.wait_for_line("the configurations of DoT and DoQ now ask for client certificates");
    let axfr = query(0x7301, RecordType::AXFR);

    let with_a = primary.client(&rustls::version::TLS13, Some(b"dot"), Some(&a));
    let (over_tls, _) = primary.dot(ONE, &with_a).transfer(&axfr, Mode::Axfr);
    let doq = primary.doq(ONE, Some(&a));
    let over_quic = read_back(
        0,
        Mode::Axfr,
        &primary.ask_doq(&doq, &query(0, RecordType::AXFR)),
    );
    let old = primary.client(&rustls::version::TLS12, Some(b"dot"), Some(&a));
    let on_tls_12 = primary.dot(ONE, &old).ask(&axfr);
    let plain = over_tcp(&primary, ONE, &axfr);

    let mut others = Vec::new();
    for (identity, source) in [(Some(&b), THREE), (None, FOUR)] {
        let client = primary.client(&rustls::version::TLS13, Some(b"dot"), identity);
        others.push(primary.dot(source, &client).ask(&axfr));
        let doq = primary.doq(source, identity);
        let messages = primary.ask_doq(&doq, &query(0, RecordType::AXFR));
        assert_eq!(messages.len(), 1);
        others.push(parsed(&messages[0]));
    }
    let keyed_lines = || {
        lines_with(
            &primary.log(),
            &["sent a zone transfer", &format!("client_key={}", a.pin)],
        )
        .len()
    };
    primary.eventually("two lines of transfers that name the pin of A", |_| {
        keyed_lines() >= 2
    });
    let log = primary.log();

    the_zone(&over_tls);
    the_zone(&over_quic);
    assert_eq!(keyed_lines(), 2, "{log}");
    assert_eq!(refusal(&on_tls_12), refused(NEEDS_TLS_13), "{log}");
    assert_eq!(refusal(&plain), refused(""), "{log}");
    for answer in &others {
        assert_eq!(refusal(answer), refused(""), "{log}");
    }
}

/// A revision opens and closes zone transfers over TLS and QUIC on connections that stay open. The
/// zone names no rule, so the rules of `[zones]` in `server.toml` cover it, and the running server
/// takes that file over its socket. The zone holds [`BIG`] TXT records, so a transfer takes several
/// messages.
///
/// 1. The server starts with no rule, and does not ask for client certificates.
/// 2. C0 (DoT) and Q0 (DoQ) from 127.0.0.1 with certificate A, and C2 and Q2 from 127.0.0.2 with
///    none, each get REFUSED. The server did not ask, so C0 and Q0 hold no pin.
/// 3. A revision adds a rule of the pin of A, and one of 127.0.0.2 with `encrypted = true`.
/// 4. C2 and Q2, still open, get the whole zone: the grant reaches an open connection. C0 and Q0
///    stay REFUSED, because their sessions hold no pin.
/// 5. C1 and Q1, new connections from 127.0.1.3 with certificate A, get the whole zone. Then Q1
///    starts one more transfer, H, and reads its first message alone: a stream of Q1 gives the
///    server 16 KiB of credit, so the rest of H waits, and the gauge counts it in flight.
/// 6. A revision takes both rules away again, the pin of A among them.
/// 7. A fresh request on Q1 gets REFUSED. H then reads to its FIN as the whole zone: a revision
///    acts on the next request, and a transfer that runs ends as it started. C1, C2 and Q2, still
///    open, get REFUSED.
///
/// Breaks: a connection keeps the rules of its handshake, which fails steps 4 and 7; a connection
/// keeps its first refusal, which fails step 4; the offer stays off, which fails step 5; a
/// revision ends the transfers that run, which fails H in step 7.
#[test]
fn a_revision_opens_and_closes_xot_on_connections_that_stay_open() {
    let a = Identity::new("a.client.test");
    let primary = Primary::start_big("");
    let started = primary.revision();
    let running =
        std::fs::read_to_string(primary.dir.path().join("config/server.toml")).unwrap_or_default();
    let axfr = |id| query(id, RecordType::AXFR);
    let refused_axfr = |answer: &Message<'_>| refusal(answer) == refused("");
    let big = |transferred: &Result<Transferred, TransferError>| whole(transferred, 2 + BIG);

    let with_a = primary.client(&rustls::version::TLS13, Some(b"dot"), Some(&a));
    let bare = primary.client(&rustls::version::TLS13, Some(b"dot"), None);
    let mut c0 = primary.dot(ONE, &with_a);
    let q0 = primary.doq(ONE, Some(&a));
    let mut c2 = primary.dot(TWO, &bare);
    let q2 = primary.doq(TWO, None);
    let doq_one = |doq: &Doq| {
        let messages = primary.ask_doq(doq, &axfr(0));
        assert_eq!(messages.len(), 1, "more than one message");
        parsed(&messages[0])
    };
    assert!(refused_axfr(&c0.ask(&axfr(0x7401))), "step 2, C0");
    assert!(refused_axfr(&doq_one(&q0)), "step 2, Q0");
    assert!(refused_axfr(&c2.ask(&axfr(0x7402))), "step 2, C2");
    assert!(refused_axfr(&doq_one(&q2)), "step 2, Q2");
    assert!(!primary.log().contains("now ask for client certificates"));

    let opened = primary.apply_server(&format!(
        "{running}\n[[zones.transfer.allow]]\nclient_certificate = [\"{}\"]\n\n\
         [[zones.transfer.allow]]\nfrom = [\"127.0.0.2\"]\nencrypted = true\n",
        a.pin
    ));
    assert!(opened > started, "revision {opened} after {started}");
    primary.wait_for_line("the configurations of DoT and DoQ now ask for client certificates");

    let (on_c2, _) = c2.transfer(&axfr(0x7403), Mode::Axfr);
    big(&on_c2);
    big(&read_back(0, Mode::Axfr, &primary.ask_doq(&q2, &axfr(0))));
    assert!(refused_axfr(&c0.ask(&axfr(0x7404))), "step 4, C0");
    assert!(refused_axfr(&doq_one(&q0)), "step 4, Q0");

    let mut c1 = primary.dot(ELSEWHERE, &with_a);
    let q1 = primary.doq_with(ELSEWHERE, Some(&a), Some(16 * 1024));
    let (on_c1, _) = c1.transfer(&axfr(0x7405), Mode::Axfr);
    big(&on_c1);
    big(&read_back(0, Mode::Axfr, &primary.ask_doq(&q1, &axfr(0))));
    let held = primary.hold_doq(&q1, &axfr(0));
    primary.eventually("the held transfer in flight", |deadline| {
        gauge(&primary.metrics_page(deadline), "dns_transfers_in_flight") == Some(1.0)
    });

    let closed = primary.apply_server(&running);
    assert!(closed > opened, "revision {closed} after {opened}");
    assert!(refused_axfr(&doq_one(&q1)), "step 7, a fresh request on Q1");
    let rest = primary.finish_held(held);
    assert!(rest.len() > 2, "the zone took {} messages", rest.len());
    big(&read_back(0, Mode::Axfr, &rest));
    primary
        .wait_for_line("the configurations of DoT and DoQ no longer ask for client certificates");
    assert!(refused_axfr(&c1.ask(&axfr(0x7406))), "step 7, C1");
    assert!(refused_axfr(&c2.ask(&axfr(0x7407))), "step 7, C2");
    assert!(refused_axfr(&doq_one(&q2)), "step 7, Q2");
}

/// An IXFR from an older serial goes over DoT and DoQ, and never in clear text. An update moves the
/// zone of 24 hosts from 100 to 101. The IXFR from 100 reads one difference over DoT, padded, and
/// the connection answers an SOA query after it. Over DoQ it reads the same to the FIN, each
/// message with ID 0. Over plain TCP it gets REFUSED with code 18 and the text of a plain channel,
/// and over UDP REFUSED with code 18, both with no record.
///
/// Break: DoQ streams an AXFR alone, and answers an IXFR through `handle`.
#[test]
fn an_ixfr_from_an_older_serial_goes_over_dot_and_doq_and_never_in_clear_text() {
    let primary = Primary::start_wide(
        "\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\nencrypted = true\n\
         [[update.allow]]\nfrom = [\"127.0.0.1\"]\nnames = [\"*.lab.test\"]\ntypes = [\"A\"]\n",
    );
    let mut update = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    update.extend_from_slice(b"\x03lab\x04test\x00\x00\x06\x00\x01\x01a\x03lab\x04test\x00");
    update.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 7]);
    assert_eq!(over_tcp(&primary, ONE, &update).rcode(), Rcode::NOERROR);
    let incremental = Mode::Ixfr {
        serial: Serial::new(100),
        datagram: false,
    };

    let mut dot = primary.dot(
        ONE,
        &primary.client(&rustls::version::TLS13, Some(b"dot"), None),
    );
    let (over_tls, tls_messages) = dot.transfer(&ixfr(0x7501, 100), incremental);
    let after = dot.ask(&query(0x7502, RecordType::SOA));
    let doq = primary.doq(ONE, None);
    let quic_messages = primary.ask_doq(&doq, &ixfr(0, 100));
    let over_quic = read_back(0, incremental, &quic_messages);
    let plain = over_tcp(&primary, ONE, &ixfr(0x7503, 100));
    let datagram = over_udp(&primary, ONE, &ixfr(0x7504, 100));
    let log = primary.log();

    one_difference(over_tls);
    padded(&tls_messages);
    assert_eq!(after.rcode(), Rcode::NOERROR, "{log}");
    one_difference(over_quic);
    ids_are_zero(&quic_messages);
    assert_eq!(refusal(&plain), refused(ENCRYPTED_ONLY), "{log}");
    let (code, errors, records) = refusal(&datagram);
    assert_eq!(
        (
            code,
            errors.iter().map(|(code, _)| *code).collect::<Vec<_>>(),
            records
        ),
        (Rcode::REFUSED, vec![18], 0)
    );
}

/// What `dig` printed on both of its streams, or `None` where it is not on the path. `-r` keeps the
/// `.digrc` of the user out of the test.
fn dig(arguments: &[&str]) -> Option<String> {
    match Command::new("dig")
        .arg("-r")
        .args(arguments)
        .arg("+time=5")
        .arg("+tries=1")
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => Some(format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("dig does not run: {error}"),
    }
}

/// Skip with a line that names `why`, or fail where `TADORU_REQUIRE_DIG` is set, as CI sets it.
fn without_dig(why: &str) {
    assert!(
        std::env::var_os(REQUIRE_DIG).is_none(),
        "{REQUIRE_DIG} is set, and {why}"
    );
    println!("skipped: {why}");
}

/// `dig +tls` reads the whole zone from the DoT listener of the binary, with the authority and the
/// name of the certificate. The server refuses a transfer with no ALPN, so a whole zone shows that
/// `dig` offered `dot`. `dig axfr` over plain TCP gets `; Transfer failed.`. Where `dig` is not on
/// the path, or takes no option of TLS, the test skips and names it, and fails instead where
/// `TADORU_REQUIRE_DIG` is set.
#[test]
fn dig_transfers_a_zone_over_tls() {
    let primary =
        Primary::start("\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\nencrypted = true\n");
    let ca = format!("+tls-ca={}", primary.ca_file.display());
    let hostname = format!("+tls-hostname={HOST}");
    let port = primary.tls.port().to_string();
    let Some(printed) = dig(&[
        "+tls",
        &ca,
        &hostname,
        "-p",
        &port,
        "@127.0.0.1",
        "lab.test",
        "AXFR",
    ]) else {
        return without_dig("dig is not on the path");
    };
    // The whole name of an option that `dig` refused, before its `=`, so that `+tls-ca` is never
    // read as `+tls`.
    let refused = printed.lines().find_map(|line| {
        let option = line.split("Invalid option: ").nth(1)?;
        Some(option.split(['=', ' ']).next().unwrap_or(option).to_owned())
    });
    if let Some(option) = refused {
        return without_dig(&format!("dig takes no {option}:\n{printed}"));
    }
    let listen = primary.listen.port().to_string();
    let plain = dig(&["-p", &listen, "@127.0.0.1", "lab.test", "AXFR"]).expect("dig ran before");
    let log = primary.log();

    let soas = printed
        .lines()
        .filter(|line| !line.starts_with(';') && line.contains("\tSOA\t"))
        .count();
    assert_eq!(soas, 2, "{printed}\n{log}");
    assert!(printed.contains(";; XFR size"), "{printed}");
    assert!(plain.contains("; Transfer failed."), "{plain}");
}
