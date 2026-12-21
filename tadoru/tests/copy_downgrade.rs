//! The way back of a copy with the line of its transport: the build of the tag `v0.1.0-alpha.1`,
//! which a node runs on real copies, serves a copy of form 2 and of form 3 whose header holds the
//! line `;over=tls` or `;over=quic` of this build. It keeps the records, the serial, the primary,
//! the times, the mark, the key and the deadline, and moves nothing aside.
//!
//! Every server is the build of the tag. This build gives only the reader and the writer of the
//! copy, linked into the test, which write the new forms. The test takes the build from
//! `TADORU_ALPHA1_BINARY`, checks that it names the commit of the tag, and runs at the check of a
//! release:
//!
//! ```text
//! git -C tadoru worktree add --detach "$OLD" v0.1.0-alpha.1
//! (cd "$OLD" && TADORU_COMMIT="$(git rev-parse HEAD)" CARGO_TARGET_DIR="$OLD_TARGET" cargo build -p tadoru)
//! TADORU_ALPHA1_BINARY="$OLD_TARGET/debug/tadoru" cargo test -p tadoru --test copy_downgrade -- --ignored
//! ```
//!
//! Every wait has a deadline, and each server is killed at the end of the test, a failure included.

#![allow(clippy::expect_used, clippy::unwrap_used)]
#![cfg(target_os = "linux")]

mod common;

use std::io::{Read as _, Write as _};
use std::net::UdpSocket;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use dns_proto::{Class, Message, Name, Opcode, Question, RecordType};
use zone::ZoneId;
use zone::copy::{Copy, CopyHeader, CopyOver, StoredOver};

/// The commit of the tag `v0.1.0-alpha.1`.
const TAG: &str = "6eba3015764f4f4859776804b3a70ec3df53ff49";

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The zone of RFC 8976 Appendix A.1, whose ZONEMD of SHA-384 verifies.
const RECORDS: &str = include_str!("../../crates/zone/tests/data/zonemd/a1-example.zone");

/// Its serial.
const SERIAL: u64 = 2_018_031_900;

/// The key of the transfers of the secondary that signs, and its secret.
const KEY: &str = "xfr.example";
const SECRET: &str = "bWFyay03Yi1zdGFydC1zZWNyZXQtb2N0ZXRzLTAxMjM=";

/// The build of the tag, which `TADORU_ALPHA1_BINARY` names. A test that runs without it fails.
fn tag_binary() -> PathBuf {
    PathBuf::from(
        std::env::var_os("TADORU_ALPHA1_BINARY")
            .expect("TADORU_ALPHA1_BINARY names the build of v0.1.0-alpha.1"),
    )
}

/// A node: its roots under a directory of its own, and the address that it listens on.
struct Node {
    dir: tempfile::TempDir,
    listen: String,
}

impl Node {
    /// The roots of a node with the zone `example` of `meta`, `records.zone` where some, and the
    /// key file of [`KEY`] where `keyed`. `node.toml` is written once, so each start of the node
    /// listens on the same port.
    fn new(meta: &str, records: Option<&str>, keyed: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let zone = dir.path().join("config/zones/example");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), meta).unwrap();
        if let Some(records) = records {
            std::fs::write(zone.join("records.zone"), records).unwrap();
        }
        std::fs::create_dir_all(dir.path().join("run")).unwrap();
        let listen = format!("127.0.0.1:{}", common::port());
        std::fs::write(
            dir.path().join("config/node.toml"),
            format!(
                "listen = [\"{listen}\"]\nmetrics_listen = \"\"\nconsole_listen = []\n\
                 api_listen = []\nclock_grace_minutes = 0\n"
            ),
        )
        .unwrap();
        if keyed {
            let tsig = dir.path().join("state/secrets/tsig");
            std::fs::create_dir_all(&tsig).unwrap();
            for directory in [tsig.parent().unwrap(), &tsig] {
                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            let path = tsig.join("keys.toml");
            std::fs::write(
                &path,
                format!(
                    "version = 1\n\n[[key]]\nname = \"{KEY}\"\nalgorithm = \"hmac-sha256\"\n\
                     secret = \"{SECRET}\"\ncreated_at = 1796032800\nmade = false\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        Self { dir, listen }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The copy of the zone on the disk.
    fn copy_file(&self) -> PathBuf {
        self.path().join("state/zones/example/secondary.zone")
    }

    fn damaged_file(&self) -> PathBuf {
        self.path()
            .join("state/zones/example/secondary.zone.damaged")
    }

    /// A run of the build of the tag over the roots of this node, with `args`.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(tag_binary())
            .arg("--data-dir")
            .arg(self.path())
            .arg("--runtime-dir")
            .arg(self.path().join("run"))
            .args(args)
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .output()
            .unwrap()
    }

    /// Start the build of the tag over this node, with its output in `server.log`, and wait until
    /// `tadoru health` answers, for 60 seconds at most. The start writes no file of the roots.
    fn start(&self) -> Server {
        let log = std::fs::File::create(self.path().join("server.log")).unwrap();
        let mut server = Server(
            Command::new(tag_binary())
                .arg("--data-dir")
                .arg(self.path())
                .arg("--runtime-dir")
                .arg(self.path().join("run"))
                .env_remove("TADORU_LOG")
                .env_remove("TADORU_LOG_FORMAT")
                .env_remove("RUST_LOG")
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone().unwrap()))
                .stderr(log)
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = server.0.try_wait().unwrap() {
                panic!("the server stopped with {status}:\n{}", self.log());
            }
            if self.run(&["health"]).status.success() {
                return server;
            }
            assert!(
                Instant::now() < deadline,
                "no health in 60 seconds:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path().join("server.log")).unwrap_or_default()
    }

    /// The body of `GET path` on the socket of the API, where it answers 200.
    fn get(&self, path: &str) -> Option<serde_json::Value> {
        let mut stream = UnixStream::connect(self.path().join("run/api.sock")).ok()?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .ok()?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        )
        .ok()?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).ok()?;
        let (head, body) = answer.split_once("\r\n\r\n")?;
        head.contains(" 200 ")
            .then(|| serde_json::from_str(body).ok())?
    }

    /// The `secondary` of the read of the zone, once `done` holds of it.
    fn secondary_once(
        &self,
        what: &str,
        done: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let began = Instant::now();
        loop {
            if let Some(read) = self.get("/api/zones/example")
                && done(&read["secondary"])
            {
                return read["secondary"].clone();
            }
            assert!(began.elapsed() < LIMIT, "{what}:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The listing of the serial witness, with the server stopped. It must hold a row of
    /// `example.` that serves [`SERIAL`] and holds a digest, which the listing names as `digest`.
    fn witness(&self) -> String {
        let listed = self.run(&["zone", "witness", "list"]);
        assert!(listed.status.success(), "{listed:?}");
        let text = String::from_utf8(listed.stdout).unwrap();
        let serial = format!("serial {SERIAL}, served, digest,");
        let row = text
            .lines()
            .any(|line| line.starts_with("example.: ") && line.contains(&serial));
        assert!(
            row,
            "no served row of example. at {SERIAL} with a digest: {text}"
        );
        text
    }

    /// The answer of the node to the query of `qtype` at `example.` over UDP: whether it holds the
    /// authority bit, and its answers.
    fn ask(&self, qtype: RecordType) -> (bool, Vec<String>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let question = Question {
            name: Name::from_text("example.").unwrap(),
            qtype,
            qclass: Class::IN,
        };
        let mut query = Vec::new();
        Message::query(0x2e13, Opcode::QUERY, question)
            .write(&mut query)
            .unwrap();
        socket.send_to(&query, &self.listen).unwrap();
        let mut reply = [0u8; 4096];
        let (read, _) = socket.recv_from(&mut reply).expect("an answer");
        let reply = Message::parse(&reply[..read]).unwrap();
        let answers = reply.answers.iter().map(ToString::to_string).collect();
        (reply.flags.authoritative(), answers)
    }
}

/// A server of the build of the tag, killed when it drops.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Server {
    /// Stop the server cleanly, with SIGINT, and wait for it, for 30 seconds at most. The server
    /// must exit with success, so a crash at the stop fails the test before it reads the files.
    fn stop(mut self) {
        let pid = self.0.id().to_string();
        Command::new("kill").args(["-INT", &pid]).status().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the server did not stop in 30 seconds"
            );
            std::thread::sleep(Duration::from_millis(100));
        };
        assert!(status.success(), "the server stopped with {status}");
    }
}

/// The fields of `copy` that a start must keep: the serial, the primary, the transfer and the
/// deadline.
fn copy_fields(secondary: &serde_json::Value) -> serde_json::Value {
    let copy = &secondary["copy"];
    serde_json::json!([
        copy["serial"],
        copy["from"],
        copy["transferred"],
        copy["expires"]
    ])
}

/// The text of `text`, a copy of form 2 or form 3, written again by this build over `over`, with
/// the fields of its header. It is the text with one line more after the last line of its form.
fn with_transport(text: &str, over: CopyOver) -> String {
    let apex = Name::from_text("example.").unwrap();
    let (header, copy) = Copy::read(ZoneId::new("example").unwrap(), apex, text).unwrap();
    let written = copy.to_text_keyed(
        header.from(),
        header.transferred(),
        header.expires(),
        header.mark().expect("a copy of form 2 or form 3"),
        header.key(),
        over,
    );
    let after = if header.key().is_some() { 7 } else { 6 };
    let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
    let line = format!(";over={}\n", over.word());
    lines.insert(after, &line);
    assert_eq!(
        written,
        lines.concat(),
        "the writer adds the one line alone"
    );
    assert_eq!(
        CopyHeader::read(&written).unwrap().over(),
        StoredOver::Known(over)
    );
    written
}

/// Run 1: a primary of the zone of RFC 8976 A.1, a secondary with no key and one with a key,
/// each with `zonemd = "require"`, all the build of the tag, load the zone over TCP. Then this build
/// writes each copy again with the line of its transport, TLS for form 2 and QUIC for form 3, and
/// run 2 starts the two secondaries over them with the primary down. Each serves the zone, with the
/// fields of its copy, a verified ZONEMD and its witness row as before, moves nothing aside, and
/// stops with the bytes of the new form on its disk. A run with the first line changed to form 4
/// moves the copy aside, so the asserts can fail.
#[test]
#[ignore = "needs the build of v0.1.0-alpha.1, named by TADORU_ALPHA1_BINARY"]
fn a_build_of_v0_1_0_alpha_1_serves_a_copy_with_the_line_of_its_transport() {
    let version = Command::new(tag_binary())
        .arg("--version")
        .output()
        .unwrap();
    let version = String::from_utf8(version.stdout).unwrap();
    assert!(
        version.contains("0.1.0-alpha.1") && version.contains(TAG),
        "TADORU_ALPHA1_BINARY is not the build of the tag: {version}"
    );

    let primary = Node::new(
        "name = \"example\"\nkind = \"primary\"\n\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\n\n\
         [[transfer.allow]]\nkey = [\"xfr.example\"]\n",
        Some(RECORDS),
        true,
    );
    let secondary = |key: &str| {
        format!(
            "name = \"example\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\nzonemd = \"require\"\n{key}",
            primary.listen
        )
    };
    let plain = Node::new(&secondary(""), None, false);
    let keyed = Node::new(
        &secondary(&format!("primary_key = \"{KEY}\"\n")),
        None,
        true,
    );

    // Run 1: the copies over TCP.
    let serving = primary.start();
    let loaded = |secondary: &serde_json::Value| {
        secondary["last_try"]["outcome"] == "loaded" && secondary["copy"]["serial"] == SERIAL
    };
    let mut fields = Vec::new();
    for node in [&plain, &keyed] {
        let server = node.start();
        let read = node.secondary_once("no copy loaded", loaded);
        assert_eq!(read["verification"]["outcome"], "verified", "{read}");
        fields.push(copy_fields(&read));
        server.stop();
    }
    serving.stop();
    let texts: Vec<String> = [&plain, &keyed]
        .map(|node| std::fs::read_to_string(node.copy_file()).unwrap())
        .into();
    assert!(
        texts[0].starts_with(";tadoru secondary copy, form 2\n"),
        "{}",
        texts[0]
    );
    assert_eq!(
        texts[0].split_inclusive('\n').nth(5),
        Some(";zonemd=verified 1 1\n")
    );
    assert!(
        texts[1].starts_with(";tadoru secondary copy, form 3\n"),
        "{}",
        texts[1]
    );
    assert_eq!(
        texts[1].split_inclusive('\n').nth(6),
        Some(";tsig=xfr.example.\n")
    );
    let witnesses = [plain.witness(), keyed.witness()];

    // The new forms, by the writer of this build.
    let written = [
        with_transport(&texts[0], CopyOver::Tls),
        with_transport(&texts[1], CopyOver::Quic),
    ];
    for (node, text) in [&plain, &keyed].into_iter().zip(&written) {
        std::fs::write(node.copy_file(), text).unwrap();
    }

    // Run 2: the build of the tag over the new forms, with the primary down.
    for ((node, text), (before, witness)) in [&plain, &keyed]
        .into_iter()
        .zip(&written)
        .zip(fields.iter().zip(&witnesses))
    {
        let server = node.start();
        let read = node.secondary_once("the copy of the disk does not serve", |secondary| {
            secondary["copy"]["serial"] == SERIAL && !secondary["verification"].is_null()
        });
        assert_eq!(&copy_fields(&read), before, "{read}");
        assert_eq!(read["verification"]["outcome"], "verified", "{read}");
        let (authoritative, answers) = node.ask(RecordType::SOA);
        assert!(authoritative, "{answers:?}");
        assert!(
            answers
                .iter()
                .any(|answer| answer.contains(&SERIAL.to_string())),
            "{answers:?}"
        );
        let (_, answers) = node.ask(RecordType::ZONEMD);
        assert!(
            answers.iter().any(|answer| answer.contains("ZONEMD")),
            "{answers:?}"
        );
        assert!(!node.damaged_file().exists(), "{}", node.log());
        assert!(
            !node.log().contains("does not read"),
            "a copy moved aside:\n{}",
            node.log()
        );
        server.stop();
        assert_eq!(&std::fs::read_to_string(node.copy_file()).unwrap(), text);
        assert_eq!(&node.witness(), witness);
    }
}
