//! A start of the binary on a config root whose `blocking.toml` names a list file under a name that
//! the walk of the config root skips. The running revision is one that the build before wrote, made
//! here with the hook of `config` that takes such a path, so the test needs debug assertions. The
//! start refuses, and names the file. The way through of the manual follows: `tadoru config edit`
//! with the server stopped, the rename of the file, and a start that serves the list. A list under the name
//! of the file that says how people sign in is refused the same way.

#![cfg(debug_assertions)]
#![allow(clippy::expect_used)]

mod common;

use std::io::Read as _;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The name of the list, as it goes on the wire.
const NAME: &[u8] = b"\x03ads\x07example\x03com\x00";

/// A server this test started, killed when the test ends if it still runs.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start the binary on the data directory `dir`.
fn start(dir: &Path) -> Server {
    let runtime = dir.join("run");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    let process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(&runtime)
        .env("TADORU_LOG", "warn")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the server starts");
    Server(process)
}

/// Whether `ads.example.com` gets the blocked answer of the mode `zero`: one A record of
/// `0.0.0.0`.
fn blocked(listen: &str) -> bool {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("a read timeout");
    let mut query = vec![0x51, 0x7a, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(NAME);
    query.extend_from_slice(&[0, 1, 0, 1]);
    socket.send_to(&query, listen).expect("the query goes out");
    let mut reply = [0u8; 512];
    let Ok((read, _)) = socket.recv_from(&mut reply) else {
        return false;
    };
    read >= 16
        && reply[..2] == [0x51, 0x7a]
        && reply[3] & 0x0f == 0
        && u16::from_be_bytes([reply[6], reply[7]]) == 1
        && reply[read - 4..read] == [0, 0, 0, 0]
}

/// What a stopped start wrote to standard error, or a panic where it did not stop in 60 seconds.
fn refusal(mut server: Server) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = server.0.try_wait().expect("the status of the server") {
            break status;
        }
        assert!(Instant::now() < deadline, "the start did not stop");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success(), "the start stopped with success");
    let mut stderr = String::new();
    server
        .0
        .stderr
        .take()
        .expect("standard error is piped")
        .read_to_string(&mut stderr)
        .expect("standard error reads");
    stderr
}

/// The data directory `dir` of a server that runs a revision of the build before, whose one list has the
/// source `path`, and that revision. No file of the list is there.
fn upgraded(dir: &Path, listen: &str, path: &str) -> (config::Roots, Revision) {
    let decided = |name: &str| config::Decided {
        path: dir.join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    let config = roots.config.path.clone();
    std::fs::create_dir_all(&config).expect("the config root can be made");
    std::fs::write(
        config.join("node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\n"),
    )
    .expect("node.toml can be written");
    // An upstream that answers nothing, so a name that no list holds never gets an address.
    std::fs::write(
        config.join("server.toml"),
        format!("forwarders = [\"127.0.0.1:{}\"]\n", common::port()),
    )
    .expect("server.toml can be written");
    let source = |path: &str| format!("[[source]]\nid = \"home\"\npath = \"{path}\"\n");
    config::prepare(&roots).expect("the roots are prepared");
    // The build before wrote no such file.
    std::fs::remove_file(config.join(settings::sign_in::FILE)).expect("the default file goes");
    state::testing::state_file(&roots.state.path).expect("the state file is made");
    let before = {
        let manager = config::ConfigManager::open(&roots).expect("the manager opens");
        assert_eq!(
            manager.adopt(UnixSeconds::new(100)).expect("the adoption"),
            Some(Revision::new(1))
        );
        let written = config::Command {
            id: config::CommandId::new("before").expect("an id"),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: PathBuf::from("blocking.toml"),
                content: source(path),
            },
        };
        settings::without_list_path_refusals(|| manager.submit(written, UnixSeconds::new(200)))
            .expect("the build before")
            .revision
    };
    (roots, before)
}

#[test]
fn a_start_refuses_a_list_file_that_the_walk_skips_and_serves_it_after_the_way_through() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let listen = format!("127.0.0.1:{}", common::port());
    let (roots, before) = upgraded(dir.path(), &listen, ".local-list");
    let config = roots.config.path.clone();
    std::fs::write(config.join(".local-list"), "ads.example.com\n").expect("the list");

    let stderr = refusal(start(dir.path()));
    assert!(stderr.contains("blocking.toml"), "{stderr}");
    assert!(stderr.contains("source home names .local-list"), "{stderr}");
    assert!(
        stderr.contains("Rename the file, and change path to the new name"),
        "{stderr}"
    );

    // The way through, with the service stopped: `tadoru config edit blocking.toml`, then the
    // rename of the file.
    let editor = dir.path().join("editor.sh");
    std::fs::write(
        &editor,
        "#!/bin/sh\nprintf '[[source]]\\nid = \"home\"\\npath = \"blocklists/local.txt\"\\n' > \"$1\"\n",
    )
    .expect("the editor can be written");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755))
            .expect("the editor can be run");
    }
    let edited = Command::new(BINARY)
        .args(["config", "edit", "blocking.toml"])
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(&roots.runtime.path)
        .env("EDITOR", &editor)
        .output()
        .expect("the edit runs");
    assert!(
        edited.status.success(),
        "the edit was refused: {}{}",
        String::from_utf8_lossy(&edited.stdout),
        String::from_utf8_lossy(&edited.stderr)
    );
    std::fs::create_dir_all(config.join("blocklists")).expect("the directory of the lists");
    std::fs::rename(
        config.join(".local-list"),
        config.join("blocklists/local.txt"),
    )
    .expect("the rename");

    let mut served = start(dir.path());
    let deadline = Instant::now() + Duration::from_secs(60);
    while !blocked(&listen) {
        if let Some(status) = served.0.try_wait().expect("the status of the server") {
            let mut stderr = String::new();
            if let Some(mut pipe) = served.0.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("the start after the way through stopped with {status}: {stderr}");
        }
        assert!(
            Instant::now() < deadline,
            "the first pass did not serve the list in 60 seconds"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(served);

    // A revision after the one of the build before holds the renamed file.
    let manager = config::ConfigManager::open(&roots).expect("the manager opens");
    let running = manager
        .generations()
        .current()
        .expect("the pointer reads")
        .expect("a revision runs");
    assert!(running > before, "revision {running}");
    let list = manager
        .file_of(running, Path::new("blocklists/local.txt"))
        .expect("the file reads")
        .expect("the running revision holds the renamed file");
    assert_eq!(list, b"ads.example.com\n");
}

/// A build before the file `sign-in.toml` had a meaning took a list at that name. The start refuses it in each
/// spelling, says to move the list, and says the same where the file is gone. Break: refuse such a source only
/// while its file is there, or only in a new revision.
#[test]
fn a_start_refuses_a_list_at_the_name_of_the_sign_in_file() {
    for path in ["Sign-In.toml", "sign-in.toml", "SIGN-IN.TOML/ads.txt"] {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let listen = format!("127.0.0.1:{}", common::port());
        let (roots, _) = upgraded(dir.path(), &listen, path);
        for there in [false, true] {
            if there && path == "Sign-In.toml" {
                std::fs::write(roots.config.path.join(path), "ads.example.com\n")
                    .expect("the list");
            }
            let stderr = refusal(start(dir.path()));
            for part in [
                "blocking.toml",
                &format!("home names {path}, "),
                "how people sign in",
                "Move the list to another name",
            ] {
                assert!(stderr.contains(part), "{path}, {there}: {stderr}");
            }
        }
    }
}
