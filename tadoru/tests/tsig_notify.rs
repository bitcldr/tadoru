//! The built binary signs the NOTIFY of a zone that names a held key in `notify_key`, and sends no
//! NOTIFY for a zone whose key the server does not hold. Two fake secondaries on `127.0.0.1` judge
//! each request with the check of the server side, `tadoru_core::tsig::judge`, against the same
//! key. The denial comes first. Every wait has a deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dns_proto::Name;
use dns_proto::notify::Received;
use tadoru_core::tsig::{Judged, Replays, judge};
use tadoru_core::{Transport, TsigAlgorithm, TsigKey, TsigKeys};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The base64 of the secret of the key file.
const SECRET: &str = "bWFyay03Yi1zdGFydC1zZWNyZXQtb2N0ZXRzLTAxMjM=";

/// The name of the key of the key file.
const KEY: &str = "notify.lab.test";

/// A server this test started, killed when the test ends if it still runs.
struct Running {
    process: Child,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs()
}

/// The key set of the fake secondaries: the key of the key file.
fn held() -> TsigKeys {
    let secret = base64::engine::general_purpose::STANDARD
        .decode(SECRET)
        .expect("the secret reads");
    let name = Name::from_text(KEY).expect("the key name");
    let mut keys = TsigKeys::new();
    keys.add(TsigKey::new(&name, TsigAlgorithm::HmacSha256, &secret).expect("the key"))
        .expect("the set takes it");
    keys
}

/// The first NOTIFY that `socket` gets within `wait`, with the address that sent it.
fn notify_within(socket: &UdpSocket, wait: Duration) -> Option<(Vec<u8>, SocketAddr)> {
    socket.set_read_timeout(Some(wait)).expect("a read timeout");
    let mut buffer = [0u8; 1232];
    let (read, from) = socket.recv_from(&mut buffer).ok()?;
    Some((buffer[..read].to_vec(), from))
}

/// The reply NOERROR to the request `request`, which holds no TSIG record: its header with QR and
/// AA, and its question.
fn reply(request: &[u8]) -> Vec<u8> {
    let mut end = 12;
    while let Some(&len) = request.get(end)
        && len != 0
    {
        end += 1 + usize::from(len);
    }
    let mut wire = request[..end + 5].to_vec();
    wire[2..4].copy_from_slice(&[0xa4, 0x00]);
    wire[6..12].fill(0);
    wire
}

/// The roots of the test: the zone `lab.test` that signs with the held key, the zone `gone.test`
/// that names a key that the server does not hold, each notifying its own fake, and a key file of
/// one key.
fn roots(signed: SocketAddr, unheld: SocketAddr) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let records =
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n";
    for (id, apex, meta) in [
        (
            "lab-test",
            "lab.test",
            format!("notify = [\"{signed}\"]\nnotify_key = \"{KEY}\"\n"),
        ),
        (
            "gone-test",
            "gone.test",
            format!("notify = [\"{unheld}\"]\nnotify_key = \"gone.lab.test\"\n"),
        ),
    ] {
        let zone = dir.path().join("config/zones").join(id);
        std::fs::create_dir_all(&zone).expect("the zone directory");
        std::fs::write(zone.join("zone.toml"), format!("name = \"{apex}\"\n{meta}"))
            .expect("zone.toml");
        std::fs::write(zone.join("records.zone"), records).expect("records.zone");
    }
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
    let listen = format!("127.0.0.1:{}", port());
    let metrics = format!("127.0.0.1:{}", port());
    std::fs::write(
        dir.path().join("config/node.toml"),
        format!(
            "listen = [\"{listen}\"]\nmetrics_listen = \"{metrics}\"\nclock_grace_minutes = 0\n"
        ),
    )
    .expect("node.toml");
    let tsig = dir.path().join("state/secrets/tsig");
    std::fs::create_dir_all(&tsig).expect("secrets/tsig");
    for directory in [tsig.parent().expect("secrets"), &tsig] {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            .expect("the mode of a directory");
    }
    let file = tsig.join("keys.toml");
    std::fs::write(
        &file,
        format!(
            "version = 1\n\n[[key]]\nname = \"{KEY}\"\nalgorithm = \"hmac-sha256\"\n\
             secret = \"{SECRET}\"\ncreated_at = 1796032800\nmade = false\n"
        ),
    )
    .expect("the key file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
        .expect("the mode of the key file");
    (dir, metrics)
}

fn log_of(dir: &tempfile::TempDir) -> String {
    std::fs::read_to_string(dir.path().join("server.log")).unwrap_or_default()
}

/// Start the server of `dir`, with its output in `server.log`.
fn start(dir: &tempfile::TempDir) -> Running {
    let log = std::fs::File::create(dir.path().join("server.log")).expect("the log");
    let runtime: PathBuf = dir.path().join("run");
    Running {
        process: Command::new(BINARY)
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--runtime-dir")
            .arg(runtime)
            .env_remove("TADORU_LOG")
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().expect("the log twice")))
            .stderr(log)
            .spawn()
            .expect("the server starts"),
    }
}

/// The page of `/metrics` at `address`, once it answers.
fn metrics(address: &str, dir: &tempfile::TempDir) -> String {
    let began = Instant::now();
    loop {
        if let Ok(mut stream) = TcpStream::connect(address) {
            stream
                .set_read_timeout(Some(LIMIT))
                .expect("a read timeout");
            stream
                .write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")
                .expect("the request goes");
            let mut page = String::new();
            if stream.read_to_string(&mut page).is_ok() && page.contains("200") {
                return page;
            }
        }
        assert!(began.elapsed() < LIMIT, "no metrics:\n{}", log_of(dir));
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The start round of each zone. The denial first: the zone whose key the server does not hold
/// sends nothing to its secondary, counts `failed`, and the revision warns of its key. Then the
/// zone of the held key sends a NOTIFY that the secondary judges signed by the key, and the signed
/// reply ends its round, counted `answered`. Break: the binary that serves no key set to the
/// configuration, and the NOTIFY of the held key goes out nowhere.
#[test]
fn a_zone_signs_its_notify_with_its_key_and_one_without_its_key_sends_nothing() {
    let signed = UdpSocket::bind("127.0.0.1:0").expect("a secondary");
    let unheld = UdpSocket::bind("127.0.0.1:0").expect("a secondary");
    let (dir, metrics_at) = roots(
        signed.local_addr().expect("its address"),
        unheld.local_addr().expect("its address"),
    );
    let _server = start(&dir);
    let warning = "zone gone-test names the key gone.lab.test for its NOTIFY, which this server \
                   does not hold, so it sends no NOTIFY";
    let began = Instant::now();
    while !log_of(&dir).contains(warning) {
        assert!(began.elapsed() < LIMIT, "no warning:\n{}", log_of(&dir));
        std::thread::sleep(Duration::from_millis(100));
    }

    let keys = held();
    let (request, from) =
        notify_within(&signed, LIMIT).unwrap_or_else(|| panic!("no NOTIFY:\n{}", log_of(&dir)));
    // Both start rounds began together, so a NOTIFY of the zone of the missing key would be here by
    // now, or within the jitter of a second and the first wait of two.
    assert!(
        notify_within(&unheld, Duration::from_secs(4)).is_none(),
        "a zone whose key the server does not hold sent a NOTIFY"
    );
    let read = Received::read(&request).expect("a NOTIFY that reads");
    assert!(read.signed(), "the NOTIFY carries a TSIG record");
    let Judged::Signed(judged) = judge(&request, &keys, &Replays::new(), Transport::Udp, now())
    else {
        panic!("the NOTIFY is not signed by the key");
    };
    let mut answer = reply(judged.request());
    judged.sign(&mut answer, now()).expect("the reply signs");
    signed.send_to(&answer, from).expect("the reply goes");

    let began = Instant::now();
    loop {
        let page = metrics(&metrics_at, &dir);
        if page.contains("dns_notify_rounds_total{outcome=\"answered\"} 1")
            && page.contains("dns_notify_rounds_total{outcome=\"failed\"} 1")
            && page.contains("dns_tsig_replies_total{outcome=\"valid\"} 1")
        {
            break;
        }
        assert!(began.elapsed() < LIMIT, "{page}\n{}", log_of(&dir));
        std::thread::sleep(Duration::from_millis(200));
    }
}
