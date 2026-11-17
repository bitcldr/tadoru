//! A start that the password of its PKCS #12 file stops, and the way out with the server stopped,
//! through the built binary (`11-console-parity/07-web-service.md`, task 15d, review PS-P-005):
//! the start refuses and names the command, `tadoru secret set` writes the password, and the next
//! start serves the certificate of the file over DNS over TLS. Every wait has a deadline.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod common;
use common::port;

/// The binary this test built.
const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of each wait. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// A process of this test, killed when the test ends if it still runs.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Running {
    /// Its status, within [`LIMIT`].
    fn ended(&mut self) -> std::process::ExitStatus {
        let began = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait().expect("a status") {
                return status;
            }
            assert!(began.elapsed() < LIMIT, "the process did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The files that `tests/fixtures/tls/make.sh` writes, in a directory that the test owns.
fn fixtures() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory for the fixtures");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls/make.sh");
    let output = Command::new("sh")
        .arg(script)
        .current_dir(dir.path())
        .output()
        .expect("make.sh runs");
    assert!(
        output.status.success(),
        "make.sh needs OpenSSL 3 and python3: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    dir
}

/// The binary on the data directory `data`.
fn command(data: &Path) -> Command {
    let mut command = Command::new(BINARY);
    command
        .arg("--data-dir")
        .arg(data)
        .arg("--runtime-dir")
        .arg(data.join("run"))
        .env_remove("TADORU_LOG")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG");
    command
}

/// Start the server on `data`, with its output in `server.log`.
fn spawn(data: &Path) -> Running {
    let log = std::fs::File::create(data.join("server.log")).expect("the log");
    Running(
        command(data)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().expect("the log twice")))
            .stderr(log)
            .spawn()
            .expect("the server starts"),
    )
}

fn log(data: &Path) -> String {
    std::fs::read_to_string(data.join("server.log")).unwrap_or_default()
}

/// The leaf that a DNS over TLS handshake at `address` presents, by a client that trusts `ca`,
/// within [`LIMIT`].
fn leaf_at(address: std::net::SocketAddr, ca: &[u8]) -> Vec<u8> {
    use rustls::pki_types::pem::PemObject as _;
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls::pki_types::CertificateDer::pem_slice_iter(ca) {
        roots
            .add(certificate.expect("the CA is PEM"))
            .expect("the CA");
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("dns.example.test").expect("a name");
    let began = Instant::now();
    loop {
        if let Ok(mut socket) = std::net::TcpStream::connect(address) {
            socket.set_read_timeout(Some(LIMIT)).expect("a timeout");
            let mut client = rustls::ClientConnection::new(Arc::new(config.clone()), name.clone())
                .expect("a client");
            if client.complete_io(&mut socket).is_ok()
                && let Some(leaf) = client.peer_certificates().and_then(|chain| chain.first())
            {
                return leaf.to_vec();
            }
        }
        assert!(began.elapsed() < LIMIT, "no handshake at {address}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A start that the password of its PKCS #12 file stops names the command that sets it. The
/// command writes it with the server stopped, and the next start serves the leaf of the file over
/// DNS over TLS.
/// Break: leave the hint out of the refusal of the MAC.
#[test]
fn a_start_that_the_password_stops_has_a_way_out() {
    let made = fixtures();
    let data = tempfile::tempdir().expect("a data directory");
    let data = data.path();
    std::fs::create_dir_all(data.join("config")).expect("the config root");
    std::fs::create_dir_all(data.join("run")).expect("the runtime root");
    let file: PathBuf = data.join("server.p12");
    std::fs::copy(made.path().join("p256.p12"), &file).expect("the file is placed");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("its mode");
    let tls = std::net::SocketAddr::from(([127, 0, 0, 1], port()));
    std::fs::write(
        data.join("config/node.toml"),
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n\
             tls_listen = [\"{tls}\"]\ntls_pkcs12_file = {:?}\n",
            port(),
            file.display().to_string()
        ),
    )
    .expect("node.toml can be written");

    let status = spawn(data).ended();
    assert!(!status.success(), "a start with no password started");
    let refused = log(data);
    assert!(
        refused.contains("tls_pkcs12_file names") && refused.contains("does not open"),
        "{refused}"
    );
    assert!(
        refused.contains("tadoru secret set tls_pkcs12_password"),
        "{refused}"
    );

    let mut set = command(data)
        .args(["secret", "set", "tls_pkcs12_password"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the command starts");
    set.stdin
        .take()
        .expect("its input")
        .write_all(b"secret\n")
        .expect("the value is written");
    let mut set = Running(set);
    assert!(set.ended().success(), "tadoru secret set failed");

    let _server = spawn(data);
    let leaf = leaf_at(
        tls,
        &std::fs::read(made.path().join("ca.crt")).expect("the CA"),
    );
    let expected = {
        use rustls::pki_types::pem::PemObject as _;
        let chain = std::fs::read(made.path().join("p256.crt")).expect("the chain");
        rustls::pki_types::CertificateDer::pem_slice_iter(&chain)
            .next()
            .expect("a leaf")
            .expect("PEM")
            .to_vec()
    };
    assert_eq!(
        leaf, expected,
        "the start did not serve the leaf of the file"
    );
}
