//! The fixture of the tests of zone transfers over DNS over TLS and DNS over QUIC through the built
//! binary: a server that listens on plain TCP, on DoT and on DoQ, with a certificate of a test
//! authority for `ns1.lab.test`, its clients of TLS and QUIC, a client certificate, and the helpers
//! that read a transfer back. A file under `common/`, which has a `mod.rs`, so cargo builds no test
//! target from it. A test file takes it with `#[path = "common/xot.rs"] mod xot;`, beside
//! `mod common;` and `mod witness;`.
//!
//! Each test file uses a part of it, and the compiler checks each file on its own, so a helper that
//! one file leaves out is no dead code of the others.
#![allow(dead_code)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dns_proto::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{
    Class, Edns, KeyPin, Message, Name, Opcode, Question, RData, Rcode, Record, RecordType, Serial,
    Soa, Ttl,
};
use rcgen::PublicKeyData as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use sha2::Digest as _;

use crate::witness::{a_zone_in, command, said, started_on, stop};
use crate::{common, witness};

/// The name on the certificate of the server.
pub const HOST: &str = "ns1.lab.test";

/// How long a step waits for the server: a handshake, an answer, a line of the log.
pub const WAIT: Duration = Duration::from_secs(10);

/// The text of a refusal of a plain channel to a client that a rule takes over TLS or QUIC.
pub const ENCRYPTED_ONLY: &str = "this zone transfers over TLS or QUIC alone";

/// The text of a transfer over TLS 1.2.
pub const NEEDS_TLS_13: &str = "a zone transfer over TLS needs TLS 1.3";

/// The text of a transfer over TLS with no ALPN.
pub const NEEDS_DOT: &str = "a zone transfer over TLS needs the ALPN dot";

/// A client certificate: its certificate and key, and the pin of its key.
pub struct Identity {
    certificate: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    pub pin: KeyPin,
}

impl Identity {
    /// A new self-signed client certificate with a key of its own.
    pub fn new(name: &str) -> Self {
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

    /// The certificate and its key as a client of TLS shows them, signed through the provider that
    /// the clients of this fixture use.
    pub fn shown(&self) -> Arc<CertifiedKey> {
        let key = rustls::crypto::ring::default_provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(self.key.clone_key()))
            .expect("the key of the client certificate loads");
        Arc::new(CertifiedKey::new(vec![self.certificate.clone()], key))
    }
}

/// A server of this test: the binary on the roots of `dir`, and where it listens.
pub struct Primary {
    pub dir: tempfile::TempDir,
    server: Option<witness::Server>,
    pub listen: SocketAddr,
    pub tls: SocketAddr,
    pub quic: SocketAddr,
    metrics: String,
    /// The authority of the certificate of the server, and its file.
    pub ca: CertificateDer<'static>,
    pub ca_file: PathBuf,
    /// The pin of the key of the certificate of the server: the SHA-256 digest of its
    /// SubjectPublicKeyInfo, as a secondary names it in `primary_pins`.
    pub leaf_pin: KeyPin,
    /// The runtime of the QUIC clients, and of the TCP connections from a chosen source.
    pub runtime: tokio::runtime::Runtime,
}

impl Primary {
    /// The zone `lab.test` at serial 100 with `rules` in its `zone.toml`, served by a new binary.
    pub fn start(rules: &str) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
        a_zone_in(dir.path(), "lab-test", "lab.test", rules, 100);
        Self::start_in(dir)
    }

    /// The zone `lab.test` at serial 100 with `rules`, and 24 hosts, so that a change of one record
    /// fits a difference that the server keeps.
    pub fn start_wide(rules: &str) -> Self {
        let hosts = (0..24u8).map(|host| format!("h{host:02} IN A 192.0.2.{}\n", 100 + host));
        Self::start_with(rules, &hosts.collect::<String>())
    }

    /// The zone `lab.test` at serial 100 with `rules`, and [`BIG`] TXT records of 200 octets, so
    /// that a transfer takes several messages of about 16,000 octets each.
    pub fn start_big(rules: &str) -> Self {
        let text = "x".repeat(200);
        let records = (0..BIG).map(|n| format!("t{n:04} IN TXT \"{text}\"\n"));
        Self::start_with(rules, &records.collect::<String>())
    }

    /// The zone `lab.test` at serial 100 with `rules`, and the lines `more` after its SOA, NS and A.
    pub fn start_with(rules: &str, more: &str) -> Self {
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
    pub fn start_in(dir: tempfile::TempDir) -> Self {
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
            leaf_pin: KeyPin::new(sha2::Sha256::digest(key.subject_public_key_info()).into()),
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
    pub fn wait_for_tls(&self) {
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
    pub fn log(&self) -> String {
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
    pub fn eventually(&self, what: &str, check: impl Fn(Instant) -> bool) {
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
    pub fn wait_for_line(&self, words: &str) {
        let began = Instant::now();
        while !self.log().contains(words) {
            assert!(began.elapsed() < WAIT, "no line {words:?}:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// A client of TLS that trusts the authority, speaks `version` alone, offers `alpn` and shows
    /// `identity` where the server asks.
    pub fn client(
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
    pub fn tcp(&self, source: Ipv4Addr, to: SocketAddr) -> std::io::Result<TcpStream> {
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
    pub fn try_dot(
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
    pub fn dot(&self, source: Ipv4Addr, client: &Arc<rustls::ClientConfig>) -> Dot {
        self.try_dot(source, client).expect("a DoT handshake")
    }

    /// A DoQ connection from `source` that shows `identity` where the server asks.
    pub fn doq(&self, source: Ipv4Addr, identity: Option<&Identity>) -> Doq {
        self.doq_with(source, identity, None)
    }

    /// [`Primary::doq`], whose streams give the server `window` octets of credit each where it is
    /// given, so a transfer of several messages waits for the client to read.
    pub fn doq_with(
        &self,
        source: Ipv4Addr,
        identity: Option<&Identity>,
        window: Option<u32>,
    ) -> Doq {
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
    pub fn ask_doq(&self, doq: &Doq, query: &[u8]) -> Vec<Vec<u8>> {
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
    pub fn hold_doq(&self, doq: &Doq, query: &[u8]) -> Held {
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
    pub fn finish_held(&self, mut held: Held) -> Vec<Vec<u8>> {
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
    pub fn metrics_page(&self, deadline: Instant) -> String {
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
    pub fn apply_server(&self, text: &str) -> u64 {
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
    pub fn revision(&self) -> u64 {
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
pub struct Dot(rustls::StreamOwned<rustls::ClientConnection, TcpStream>);

impl Dot {
    /// Send `message` with its length.
    pub fn send(&mut self, message: &[u8]) {
        self.0
            .write_all(&framed(message))
            .expect("the query goes out");
        self.0.flush().expect("the query is sent");
    }

    /// The next message of the connection.
    pub fn receive(&mut self) -> Vec<u8> {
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
    pub fn ask(&mut self, query: &[u8]) -> Message<'static> {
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
    pub fn transfer(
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
pub struct Held {
    recv: quinn::RecvStream,
    read: Vec<u8>,
}

/// A DoQ connection whose handshake ended, with its endpoint.
pub struct Doq {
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
pub fn framed(message: &[u8]) -> Vec<u8> {
    let length = u16::try_from(message.len()).expect("a short message");
    let mut framed = length.to_be_bytes().to_vec();
    framed.extend_from_slice(message);
    framed
}

/// The messages of one stream of DoQ, read to its FIN: each with its two-octet length, and no octet
/// left over, as RFC 9250 section 4.2 frames them.
pub fn frames(mut stream: &[u8]) -> Vec<Vec<u8>> {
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
pub fn reader(id: u16, mode: Mode) -> Reader {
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
pub fn read_back(id: u16, mode: Mode, messages: &[Vec<u8>]) -> Result<Transferred, TransferError> {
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
pub fn query(id: u16, qtype: RecordType) -> Vec<u8> {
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
pub fn soa_record(serial: u32) -> Record<'static> {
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
pub fn ixfr(id: u16, serial: u32) -> Vec<u8> {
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
pub fn parsed(bytes: &[u8]) -> Message<'static> {
    Message::parse(bytes)
        .expect("the answer reads")
        .into_owned()
}

/// The code, the codes of the Extended DNS Errors with their texts, and the count of answer
/// records of `answer`.
pub fn refusal(answer: &Message<'_>) -> (Rcode, Vec<(u16, String)>, usize) {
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
pub fn refused(text: &str) -> (Rcode, Vec<(u16, String)>, usize) {
    (Rcode::REFUSED, vec![(18, text.to_owned())], 0)
}

/// The answer to `message` over plain TCP from `source`.
pub fn over_tcp(primary: &Primary, source: Ipv4Addr, message: &[u8]) -> Message<'static> {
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
pub fn over_udp(primary: &Primary, source: Ipv4Addr, message: &[u8]) -> Message<'static> {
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
pub fn the_zone(transferred: &Result<Transferred, TransferError>) {
    whole(transferred, 2);
}

/// The whole zone at serial 100, with `count` records beside its SOA.
pub fn whole(transferred: &Result<Transferred, TransferError>, count: usize) {
    match transferred {
        Ok(Transferred::Whole { soa, records }) => {
            assert!(matches!(&soa.rdata, RData::Soa(soa) if soa.serial == Serial::new(100)));
            assert_eq!(records.len(), count, "a zone of {} records", records.len());
        }
        other => panic!("not the whole zone: {other:?}"),
    }
}

/// The value of the gauge `name`, which has no label, on `page`.
pub fn gauge(page: &str, name: &str) -> Option<f64> {
    page.lines()
        .filter_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .find_map(|value| value.trim().parse().ok())
}

/// The count of the lines of `log` that say that a transfer over `transport` was sent, with the
/// field written bare or quoted.
pub fn sent_lines(log: &str, transport: &str) -> usize {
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
pub fn padded(messages: &[Vec<u8>]) {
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
pub fn ids_are_zero(messages: &[Vec<u8>]) {
    assert!(messages.iter().all(|message| message[..2] == [0, 0]));
}

/// The one difference of `transferred`, from 100 to 101, which adds `a.lab.test.` alone.
pub fn one_difference(transferred: Result<Transferred, TransferError>) {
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
pub fn lines_with<'l>(log: &'l str, words: &[&str]) -> Vec<&'l str> {
    log.lines()
        .filter(|line| words.iter().all(|word| line.contains(word)))
        .collect()
}

/// The value of the counter of sent transfers of `transport` on `page`, or 0 where it has none.
pub fn sent_over(page: &str, transport: &str) -> f64 {
    page.lines()
        .filter(|line| line.starts_with("dns_transfers_total{"))
        .filter(|line| line.contains("outcome=\"sent\""))
        .filter(|line| line.contains(&format!("transport=\"{transport}\"")))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .sum()
}

/// The addresses of the clients of the tests. A transfer spends a start of its address and of its
/// `/24`, so the tests that ask many spread them.
pub const ONE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
pub const TWO: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
pub const THREE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
pub const FOUR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
pub const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(127, 0, 1, 3);

/// The TXT records of the zone that [`Primary::start_big`] makes.
pub const BIG: usize = 600;

/// Each address of the clients binds on this host, or the test fails first and names the missing
/// ones. Linux holds the whole of 127.0.0.0/8 on loopback, and another system may hold 127.0.0.1
/// alone.
pub fn sources_bind() {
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
