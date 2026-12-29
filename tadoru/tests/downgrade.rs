//! The way back to an older build, through the binaries. Each test takes an older build from a
//! variable and runs at the check of a release:
//!
//! - `TADORU_OLD_BINARY`: a build before schema 24 of the ledger, such as one of schema 23.
//!   The way back of the lists needs
//!   it to be from before the key `action` of a source too, such as the parent of `b6dc7bf9c`,
//!   which is before schema 24 as well, so one build serves both.
//! - `TADORU_OLD_BINARY_BEFORE_T24`: a build of schema 24 from before the merge of a zone file.
//! - `TADORU_OLD_BINARY_BEFORE_SIGNING`: a build with the part `serials` at version 7, such as the
//!   releases v0.1.0-alpha.5 and v0.1.0-alpha.6.
//!
//! Build one with `git worktree add <dir> <commit>` and `cargo build -p tadoru` there. Each test
//! runs one server at a time on a port that no other test holds, and kills it at its end, a failure
//! included. The way back of a signed zone runs a second one, its secondary.

#![allow(clippy::expect_used, clippy::unwrap_used)]
#![cfg(target_os = "linux")]

mod common;
mod lists;

use std::io::{Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use tadoru_core::{Revision, UnixSeconds};

use dns_proto::Serial;
#[cfg(debug_assertions)]
use dns_proto::{Class, Message, Name, Opcode, Question, RData, RecordType};

/// This build.
const NEW: &str = env!("CARGO_BIN_EXE_tadoru");

/// The version of the part `serials` of the state file in this build.
const SERIALS: i64 = 14;

/// The version of the part `auth` of the state file in this build.
const AUTH: i64 = 10;

/// The records of the zone `home` of `home.arpa`.
const RECORDS: &str = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\n";

/// The older build that `variable` names. A test that runs without it fails, as the tests of
/// `crates/acme/tests/pebble.rs` do.
fn old_binary(variable: &str) -> PathBuf {
    PathBuf::from(
        std::env::var_os(variable).unwrap_or_else(|| panic!("{variable} names an older build")),
    )
}

/// A run of `binary` with the roots under `dir`, and `args`.
fn run(binary: &Path, dir: &Path, args: &[&str]) -> Output {
    Command::new(binary)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .args(args)
        // An older build reads no such variable, and only a debug build of this one does.
        .env("TADORU_TEST_SIGNING", "1")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .output()
        .expect("the binary runs")
}

/// A server of `binary` over the roots under `dir`, killed when it drops.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Server {
    /// Start `binary` on `dir`, with a `node.toml` that listens on a port of its own, and wait
    /// until `tadoru health` answers, for 60 seconds at most.
    fn start(binary: &Path, dir: &Path) -> Self {
        Self::start_on(binary, dir, common::port(), "")
    }

    /// [`Server::start`] on `port`, with `lines` in `node.toml` too.
    fn start_on(binary: &Path, dir: &Path, port: u16, lines: &str) -> Self {
        let config = dir.join("config");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::create_dir_all(dir.join("run")).unwrap();
        std::fs::write(
            config.join("node.toml"),
            format!(
                "listen = [\"127.0.0.1:{port}\"]\nmetrics_listen = \"\"\nconsole_listen = []\n\
                 api_listen = []\n{lines}"
            ),
        )
        .unwrap();
        let mut server = Self(
            Command::new(binary)
                .arg("--data-dir")
                .arg(dir)
                .arg("--runtime-dir")
                .arg(dir.join("run"))
                .env("TADORU_TEST_SIGNING", "1")
                .env_remove("TADORU_LOG_FORMAT")
                .env_remove("RUST_LOG")
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("the server starts"),
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = server.0.try_wait().unwrap() {
                let mut stderr = String::new();
                if let Some(mut pipe) = server.0.stderr.take() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                panic!(
                    "the server of {} stopped with {status}: {stderr}",
                    binary.display()
                );
            }
            if run(binary, dir, &["health"]).status.success() {
                return server;
            }
            assert!(
                Instant::now() < deadline,
                "the server did not answer in 60 seconds"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Stop the server cleanly, with SIGINT, and wait for it, for 30 seconds at most.
    fn stop(mut self) {
        let pid = self.0.id().to_string();
        Command::new("kill").args(["-INT", &pid]).status().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.0.try_wait().unwrap().is_none() {
            assert!(
                Instant::now() < deadline,
                "the server did not stop in 30 seconds"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The roots under `dir`, made by a first start of `binary`, with the zones `home` and `other`.
fn node_with_a_zone(binary: &Path, dir: &Path) {
    Server::start(binary, dir).stop();
    for (id, apex) in [("home", "home.arpa"), ("other", "other.arpa")] {
        let records = dir.join(format!("{id}.zone"));
        std::fs::write(&records, RECORDS).unwrap();
        let imported = run(
            binary,
            dir,
            &[
                "zone",
                "import",
                id,
                "--name",
                apex,
                records.to_str().unwrap(),
            ],
        );
        assert!(
            imported.status.success(),
            "{}",
            String::from_utf8_lossy(&imported.stderr)
        );
    }
}

/// The digest of each file under `root`, by its path.
fn digests(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    let mut walk = vec![root.to_path_buf()];
    while let Some(at) = walk.pop() {
        for entry in std::fs::read_dir(&at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk.push(path);
            } else if path.is_file() {
                found.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    found
}

/// Copy the tree `from` to `to`, as `cp -a` does.
fn copied(from: &Path, to: &Path) {
    let status = Command::new("cp")
        .arg("-a")
        .arg(from)
        .arg(to)
        .status()
        .unwrap();
    assert!(status.success());
}

/// The files under `state` whose name begins with a name of `state::older_build::FILES`, which are
/// the files of an older build and their side files, with their octets.
fn older_files(state: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    digests(state)
        .into_iter()
        .filter(|(path, _)| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            state::older_build::FILES
                .iter()
                .any(|older| name.starts_with(older))
        })
        .collect()
}

/// The way back from this build. No older build is started on the root that this build started
/// on: nothing makes it refuse that root, so the supported way back is the archive of the older
/// build, restored into a fresh root.
///
/// The older build makes a node with a zone and an archive. A copy of the node, without the
/// `owner.sqlite` that the older build leaves, which stops this build at its start by design, is
/// started by this build. This build keeps `tadoru health` at exit 0 there, though its witness
/// of the serials found no file of the older build to read, and leaves each file of
/// `state::older_build::FILES`, and each side file of one, byte for byte. The older build then
/// restores its archive into a fresh root and starts on it. Break: this build that opens, writes
/// or deletes a file of an older build.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs an older build, named by TADORU_OLD_BINARY"]
fn the_way_back_takes_an_archive_of_the_older_build_and_a_fresh_root() {
    let old = old_binary("TADORU_OLD_BINARY");
    let dir = tempfile::tempdir().unwrap();
    let older = dir.path().join("older");
    node_with_a_zone(&old, &older);
    let archive = dir.path().join("older.tar.gz");
    let made = run(
        &old,
        &older,
        &["backup", "--output", archive.to_str().unwrap()],
    );
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );

    // The copy that this build can start on: the lock of an older build is no file of the node.
    let upgraded = dir.path().join("upgraded");
    copied(&older, &upgraded);
    std::fs::remove_file(upgraded.join("state").join(state::owner::OLDER)).unwrap();
    let before = older_files(&upgraded.join("state"));
    assert!(
        before
            .keys()
            .any(|path| path.ends_with(state::older_build::CONTROL)),
        "the older build left no ledger file: {before:?}"
    );
    let server = Server::start(Path::new(NEW), &upgraded);
    let health = run(Path::new(NEW), &upgraded, &["health"]);
    assert!(
        health.status.success(),
        "{}",
        String::from_utf8_lossy(&health.stdout)
    );
    server.stop();
    assert_eq!(
        older_files(&upgraded.join("state")),
        before,
        "this build changed a file of an older build"
    );

    // The way back: the archive of the older build, into a fresh root.
    let fresh = dir.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    let restored = run(
        &old,
        &fresh,
        &["restore", "--yes", archive.to_str().unwrap()],
    );
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let server = Server::start(&old, &fresh);
    let health = run(&old, &fresh, &["health"]);
    assert!(
        health.status.success(),
        "{}",
        String::from_utf8_lossy(&health.stdout)
    );
    server.stop();
}

/// Each table of the part `serials` from before the signing, with its columns and with each row as
/// text.
type SerialTables = Vec<(String, Vec<String>, Vec<String>)>;

/// The version of the part `serials` of the state file under `dir`, and every column of every row of
/// its tables. With `like`, the tables and the columns are those of `like`.
fn serials(dir: &Path, like: Option<&SerialTables>) -> (i64, SerialTables) {
    let file = rusqlite::Connection::open_with_flags(
        dir.join("state").join(state::STATE_FILE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let version = file
        .query_row(
            "SELECT version FROM schema_parts WHERE part = 'serials'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let names = [
        "store",
        "witness",
        "applied",
        "quarantine",
        "uncovered",
        "rekey_pending",
    ];
    let tables = names.into_iter().enumerate().map(|(at, table)| {
        let columns = match like {
            Some(like) => like[at].1.clone(),
            None => file
                .prepare(&format!("SELECT * FROM {table}"))
                .unwrap()
                .column_names()
                .map(str::to_owned)
                .collect(),
        };
        let mut statement = file
            .prepare(&format!(
                "SELECT {} FROM {table} ORDER BY 1",
                columns.join(", ")
            ))
            .unwrap();
        let rows = statement
            .query_map([], |row| {
                let cells = (0..columns.len()).map(|at| format!("{:?}", row.get_ref(at).unwrap()));
                Ok(cells.collect::<Vec<_>>().join(", "))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        (table.to_owned(), columns, rows)
    });
    (version, tables.collect())
}

/// The version of the part `auth` of the state file under `dir`.
fn auth(dir: &Path) -> i64 {
    let file = rusqlite::Connection::open_with_flags(
        dir.join("state").join(state::STATE_FILE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let version = "SELECT version FROM schema_parts WHERE part = 'auth'";
    file.query_row(version, [], |row| row.get(0)).unwrap()
}

/// The number of the rows of the witness in `tables`.
fn witness_rows(tables: &SerialTables) -> usize {
    tables
        .iter()
        .find(|(table, ..)| table == "witness")
        .map_or(0, |(.., rows)| rows.len())
}

/// The words of `binary` on `dir` where it refuses to start, within 60 seconds.
fn refused(binary: &Path, dir: &Path) -> String {
    let mut server = Server(
        Command::new(binary)
            .arg("--data-dir")
            .arg(dir)
            .arg("--runtime-dir")
            .arg(dir.join("run"))
            .env_remove("TADORU_LOG_FORMAT")
            .env_remove("RUST_LOG")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the binary runs"),
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the older build started");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(!status.success(), "{status}");
    let mut said = String::new();
    let mut pipe = server.0.stderr.take().unwrap();
    pipe.read_to_string(&mut said).unwrap();
    said
}

/// The parts `serials` and `auth` of a build from before the tables of the signing, up and back. This
/// build starts on a copy of the node of that build: each of the two parts gets the new version, and
/// each column of each row of the older tables of `serials` stays. The older build then refuses that
/// root with both versions, and changes no octet of the state file. This build also restores the
/// archive of the older build into a fresh root, and the parts there have the new versions. The way
/// back is the same archive in the older build, as for each other step of a schema. The older build
/// refuses an archive of this build before it puts a file in place. Breaks: a migration that changes a
/// row, and a step of the signing with no version of its own, which the older build starts on.
#[test]
#[ignore = "needs an older build, named by TADORU_OLD_BINARY_BEFORE_SIGNING"]
fn a_build_before_the_signing_refuses_the_part_that_this_build_moved() {
    let old = old_binary("TADORU_OLD_BINARY_BEFORE_SIGNING");
    let dir = tempfile::tempdir().unwrap();
    let older = dir.path().join("older");
    node_with_a_zone(&old, &older);
    // The zones came in with the server stopped, so this start writes their rows.
    Server::start(&old, &older).stop();
    let (version, rows) = serials(&older, None);
    assert_eq!(
        version, 7,
        "TADORU_OLD_BINARY_BEFORE_SIGNING is no such build"
    );
    assert_eq!(witness_rows(&rows), 2, "{rows:?}");
    let accounts = auth(&older);
    assert!(accounts < AUTH, "{accounts}");
    let archive = dir.path().join("older.tar.gz");
    let archive = archive.to_str().unwrap();
    let made = run(&old, &older, &["backup", "--output", archive]);
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );

    let upgraded = dir.path().join("upgraded");
    copied(&older, &upgraded);
    let server = Server::start(Path::new(NEW), &upgraded);
    server.stop();
    assert_eq!(serials(&upgraded, Some(&rows)), (SERIALS, rows));
    assert_eq!(auth(&upgraded), AUTH);
    let newer = dir.path().join("newer.tar.gz");
    let newer = newer.to_str().unwrap();
    let made = run(Path::new(NEW), &upgraded, &["backup", "--output", newer]);
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    // The archive of a node with a key and a damaged witness has no part `serials`, so another
    // entry of it is what the older build refuses.
    let damaged = dir.path().join("damaged");
    copied(&upgraded, &damaged);
    std::fs::create_dir_all(damaged.join("state/secrets/dnssec/home")).unwrap();
    std::fs::write(damaged.join("state/secrets/dnssec/home/keys.toml"), "a key").unwrap();
    rusqlite::Connection::open(damaged.join("state").join(state::STATE_FILE))
        .unwrap()
        .execute_batch("DROP TABLE served_signed")
        .unwrap();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    let passphrase = passphrase.to_str().unwrap();
    let lost = dir.path().join("lost.tar.gz");
    let lost = lost.to_str().unwrap();
    let with_passphrase = ["--passphrase-file", passphrase];
    let backup = [&["backup", "--output", lost], &with_passphrase[..]].concat();
    let made = run(Path::new(NEW), &damaged, &backup);
    let said = String::from_utf8_lossy(&made.stderr);
    assert_eq!(made.status.code(), Some(3), "{said}");
    for (archive, why, with) in [
        (newer, None, &[][..]),
        (lost, Some("parts/signing-lost"), &with_passphrase),
        (lost, Some("parts/signing-lost"), &[]),
    ] {
        let fresh = tempfile::tempdir().unwrap();
        let answer = run(
            &old,
            fresh.path(),
            &[&["restore", "--yes", archive], with].concat(),
        );
        let said = String::from_utf8_lossy(&answer.stderr);
        assert!(!answer.status.success(), "{said}");
        let is_known = why.is_some_and(|why| said.contains(why));
        assert!(is_known || names_a_later_part(&said), "{said}");
        let root = fresh.path().join("state");
        assert!(!root.join(state::STATE_FILE).exists(), "{said}");
        assert!(!root.join("generations").exists(), "{said}");
    }

    let file = upgraded.join("state").join(state::STATE_FILE);
    let before = std::fs::read(&file).unwrap();
    let said = refused(&old, &upgraded);
    assert!(names_a_later_part(&said), "{said}");
    assert_eq!(std::fs::read(&file).unwrap(), before, "{said}");

    for binary in [Path::new(NEW), &old] {
        let fresh = tempfile::tempdir().unwrap();
        let restored = run(binary, fresh.path(), &["restore", "--yes", archive]);
        assert!(
            restored.status.success(),
            "{}: {}",
            binary.display(),
            String::from_utf8_lossy(&restored.stderr)
        );
        let (version, rows) = serials(fresh.path(), None);
        assert_eq!(version, if binary == old { 7 } else { SERIALS });
        assert_eq!(
            auth(fresh.path()),
            if binary == old { accounts } else { AUTH }
        );
        assert_eq!(witness_rows(&rows), 2, "{rows:?}");
        Server::start(binary, fresh.path()).stop();
    }
}

/// Whether an older build says that a part of the state is from a later build. It names the first such
/// part that it meets, and that is not always `serials`.
fn names_a_later_part(said: &str) -> bool {
    said.contains("is at schema version") && said.contains("this build knows")
}

/// [`run`] of a command that works, and what it says.
#[cfg(debug_assertions)]
fn runs(binary: &Path, dir: &Path, args: &[&str]) -> String {
    let output = run(binary, dir, args);
    let words = lists::said(&output);
    assert!(output.status.success(), "{args:?}: {words}");
    words
}

/// The one SOA serial and the number of DNSKEY and of RRSIG records that `port` gives at `home.arpa`.
/// No serial where the zone does not answer.
#[cfg(debug_assertions)]
fn apex_at(port: u16) -> (Option<u32>, usize, usize) {
    let ask = |qtype| {
        let question = Question {
            name: Name::from_text("home.arpa").unwrap(),
            qtype,
            qclass: Class::IN,
        };
        let mut wire = Vec::new();
        Message::query(0x4a11, Opcode::QUERY, question)
            .write(&mut wire)
            .unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket.send_to(&wire, ("127.0.0.1", port)).unwrap();
        let mut answer = vec![0; 65_535];
        let read = socket.recv(&mut answer).expect("an answer");
        Message::parse(&answer[..read])
            .unwrap()
            .into_owned()
            .answers
    };
    let serial = ask(RecordType::SOA)
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Soa(soa) => Some(soa.serial.value()),
            _ => None,
        });
    let count = |qtype| {
        ask(qtype)
            .iter()
            .filter(|record| record.record_type() == qtype)
            .count()
    };
    (serial, count(RecordType::DNSKEY), count(RecordType::RRSIG))
}

/// Wait until `port` answers as `wanted` says, for 20 seconds at most.
#[cfg(debug_assertions)]
fn comes(port: u16, wanted: impl Fn((Option<u32>, usize, usize)) -> bool) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let found = apex_at(port);
        if wanted(found) {
            return found.0.expect("a serial");
        }
        assert!(Instant::now() < deadline, "{found:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Add `lines` to the `zone.toml` of `home` under `dir`, as a hand edit before a start.
#[cfg(debug_assertions)]
fn edit_home(dir: &Path, lines: &str) {
    let path = dir.join("config/zones/home/zone.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(path, format!("{text}\n{lines}")).unwrap();
}

/// Let this build sign `home.arpa` on the node of `dir`: its table and its key file.
#[cfg(debug_assertions)]
fn signs_home(dir: &Path) {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    edit_home(dir, "[signing]\nenabled = true\n");
    let (octets, _) = config::key_file_for_tests(&Name::from_text("home.arpa").unwrap());
    let keys = dir.join("state/secrets/dnssec/home");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&keys)
        .unwrap();
    std::fs::write(keys.join("keys.toml"), octets).unwrap();
    let mode = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(keys.join("keys.toml"), mode).unwrap();
}

/// The files of a node that signs a zone, and its archive, under a build from before the signing. The
/// older build refuses the state root and changes no file of it, so the signed version and the key stay
/// there. It refuses the archive, with the passphrase and without it, before it puts a file in place. It
/// also refuses the config root on a new state root while the table `[signing]` is there. The page of the
/// backup says the same.
/// Breaks: the archive is the one of the older build. The table is taken out of `zone.toml`.
#[cfg(debug_assertions)]
#[test]
#[ignore = "needs an older build, named by TADORU_OLD_BINARY_BEFORE_SIGNING"]
fn a_build_before_the_signing_refuses_a_node_that_signs() {
    let old = old_binary("TADORU_OLD_BINARY_BEFORE_SIGNING");
    let dir = tempfile::tempdir().unwrap();
    let node = dir.path().join("node");
    node_with_a_zone(&old, &node);
    signs_home(&node);
    let clock = tempfile::NamedTempFile::new().unwrap();
    let clock = format!("clock_synchronized_file = {:?}\n", clock.path());
    let port = common::port();
    let server = Server::start_on(Path::new(NEW), &node, port, &clock);
    comes(port, |(_, keys, signatures)| keys == 1 && signatures > 0);
    server.stop();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    let sealed = ["--passphrase-file", passphrase.to_str().unwrap()];
    let archive = dir.path().join("signed.tar.gz");
    let archive = archive.to_str().unwrap();
    let backup = [&["backup", "--output", archive], &sealed[..]].concat();
    runs(Path::new(NEW), &node, &backup);

    let state = node.join("state");
    let before = digests(&state);
    for name in ["zones/home/signed.zone", "secrets/dnssec/home/keys.toml"] {
        assert!(
            before.contains_key(&state.join(name)),
            "no {name}: {:?}",
            before.keys()
        );
    }
    let said = refused(&old, &node);
    assert!(names_a_later_part(&said), "{said}");
    let after = digests(&state);
    for (path, octets) in &before {
        assert!(
            after.get(path) == Some(octets),
            "{} changed",
            path.display()
        );
    }

    for with in [&sealed[..], &[]] {
        let fresh = tempfile::tempdir().unwrap();
        let restore = [&["restore", "--yes", archive], with].concat();
        let answer = run(&old, fresh.path(), &restore);
        let said = lists::said(&answer);
        assert!(!answer.status.success(), "{said}");
        assert!(names_a_later_part(&said), "{said}");
        let placed = digests(fresh.path());
        let is_placed = |path: &PathBuf| {
            let text = path.to_string_lossy();
            [
                "keys.toml",
                "signed.zone",
                "/generations/",
                "/config/",
                state::STATE_FILE,
            ]
            .iter()
            .any(|name| text.contains(name))
        };
        let placed: Vec<_> = placed.keys().filter(|path| is_placed(path)).collect();
        assert!(placed.is_empty(), "{placed:?}: {said}");
    }

    let fresh = dir.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    copied(&node.join("config"), &fresh.join("config"));
    let said = refused(&old, &fresh);
    assert!(said.contains("signing"), "{said}");

    let page = include_str!("../../docs/server/backup.md");
    let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
    let words = "Versions 0.1.0-alpha.5 and 0.1.0-alpha.6 keep the ledger in `state.sqlite` too. They refuse \
                 the state root of this build and an archive of this build, also of a node that signed a \
                 zone. They change and place no file.";
    assert!(
        page.contains(words),
        "the page of the backup says something else"
    );
}

/// What the node of `dir`, a secondary of `home.arpa`, says of a try that a person asks for, once
/// `wanted` holds for its answers. The try ended before.
#[cfg(debug_assertions)]
fn secondary_after_a_try(
    dir: &Path,
    clock: &str,
    wanted: impl Fn((Option<u32>, usize, usize)) -> bool,
) -> (u32, String) {
    let port = common::port();
    let server = Server::start_on(Path::new(NEW), dir, port, clock);
    let socket = dir.join("run/api.sock");
    let json = [("Content-Type", "application/json")];
    let deadline = Instant::now() + Duration::from_secs(20);
    let outcome = loop {
        lists::request(&socket, "POST", "/api/zones/home/refresh", &json, b"{}");
        let (_, _, row) = lists::request(&socket, "GET", "/api/zones/home", &json, b"");
        if let Some(outcome) = lists::json(&row)["secondary"]["last_try"]["outcome"].as_str() {
            break outcome.to_owned();
        }
        assert!(Instant::now() < deadline, "{row}");
        std::thread::sleep(Duration::from_millis(100));
    };
    let serial = comes(port, wanted);
    server.stop();
    (serial, outcome)
}

#[cfg(debug_assertions)]
fn witness_line(clock: &tempfile::NamedTempFile) -> String {
    format!("clock_synchronized_file = {:?}\n", clock.path())
}

/// Whether answers carry one key and its signatures.
#[cfg(debug_assertions)]
fn signed((_, keys, signatures): (Option<u32>, usize, usize)) -> bool {
    keys == 1 && signatures > 0
}

/// A node of `old` that this build signs, the archive of the node from before, and a secondary with the
/// signed copy of `home.arpa` at the serial `last`. The primary of `upgraded` listens on `port`.
#[cfg(debug_assertions)]
struct SignedWithSecondary {
    port: u16,
    last: u32,
    upgraded: PathBuf,
    copy: PathBuf,
    archive: PathBuf,
    clock: tempfile::NamedTempFile,
}

#[cfg(debug_assertions)]
fn signed_with_a_secondary(old: &Path, dir: &Path) -> SignedWithSecondary {
    let (older, port) = (dir.join("older"), common::port());
    node_with_a_zone(old, &older);
    edit_home(&older, "[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\n");
    Server::start_on(old, &older, port, "").stop();
    let archive = dir.join("older.tar.gz");
    runs(
        old,
        &older,
        &["backup", "--output", archive.to_str().unwrap()],
    );

    let clock = tempfile::NamedTempFile::new().unwrap();
    let lines = witness_line(&clock);
    let copy = dir.join("copy");
    std::fs::create_dir_all(copy.join("config/zones/home")).unwrap();
    std::fs::write(
        copy.join("config/zones/home/zone.toml"),
        format!(
            "name = \"home.arpa\"\nkind = \"secondary\"\nprimaries = [\"127.0.0.1:{port}\"]\n\
             zonemd = \"off\"\n"
        ),
    )
    .unwrap();
    let upgraded = dir.join("upgraded");
    copied(&older, &upgraded);
    signs_home(&upgraded);
    let server = Server::start_on(Path::new(NEW), &upgraded, port, &lines);
    let last = comes(port, signed);
    let (serial, _) = secondary_after_a_try(&copy, &lines, signed);
    assert_eq!(serial, last);
    server.stop();

    SignedWithSecondary {
        port,
        last,
        upgraded,
        copy,
        archive,
        clock,
    }
}

/// The way back from a build that signs, for a zone with a secondary: the older build, new roots, its own
/// archive from before the signing, and a raise to the serial that the secondary has. The secondary then
/// takes the zone with no key and no signature. Control: with `accept` in place of the raise, the zone
/// comes back behind the signed copy, and the secondary keeps that copy.
/// This test does not turn the signing off first, so it says nothing of a DS record at the parent.
/// Break: the secondary refuses an unsigned copy after a signed one.
#[cfg(debug_assertions)]
#[test]
#[ignore = "needs an older build, named by TADORU_OLD_BINARY_BEFORE_SIGNING"]
fn a_secondary_of_a_signed_zone_follows_the_way_back() {
    let old = old_binary("TADORU_OLD_BINARY_BEFORE_SIGNING");
    let dir = tempfile::tempdir().unwrap();
    let SignedWithSecondary {
        port,
        last,
        upgraded: _,
        copy,
        archive,
        clock,
    } = signed_with_a_secondary(&old, dir.path());
    let (archive, clock) = (archive.to_str().unwrap(), witness_line(&clock));

    for (command, follows) in [
        (vec!["zone", "witness", "accept"], false),
        (
            vec!["zone", "witness", "raise", "home.arpa", &last.to_string()],
            true,
        ),
    ] {
        let fresh = tempfile::tempdir().unwrap();
        runs(&old, fresh.path(), &["restore", "--yes", archive]);
        runs(&old, fresh.path(), &command);
        let server = Server::start_on(&old, fresh.path(), port, "");
        let served = comes(port, |(serial, ..)| serial.is_some());
        assert_eq!(served > last, follows, "{command:?}: {served} {last}");
        let (serial, outcome) = match follows {
            true => secondary_after_a_try(&copy, &clock, |found| found == (Some(served), 0, 0)),
            false => secondary_after_a_try(&copy, &clock, signed),
        };
        let wanted = if follows {
            (served, "loaded")
        } else {
            (last, "failed")
        };
        assert_eq!((serial, outcome.as_str()), wanted, "{command:?}");
        server.stop();
    }
}

/// Whether answers with no key and no signature have a serial past `after`.
#[cfg(debug_assertions)]
fn unsigned(after: u32) -> impl Fn((Option<u32>, usize, usize)) -> bool {
    move |found| matches!(found, (Some(serial), 0, 0) if serial > after)
}

/// The way back as the manual gives it for a signed zone: the signing ends first, here with `--leave`, and
/// the table `[signing]` goes. The secondary has the unsigned zone before the binary changes. Then the
/// older build, new roots, its own archive, and the raise to the serial of the secondary.
/// Breaks: the end of the signing keeps the serial. The raise is left out.
#[cfg(debug_assertions)]
#[test]
#[ignore = "needs an older build, named by TADORU_OLD_BINARY_BEFORE_SIGNING"]
fn a_zone_whose_signing_ended_follows_the_way_back() {
    let old = old_binary("TADORU_OLD_BINARY_BEFORE_SIGNING");
    let dir = tempfile::tempdir().unwrap();
    let SignedWithSecondary {
        port,
        last,
        upgraded,
        copy,
        archive,
        clock,
    } = signed_with_a_secondary(&old, dir.path());
    let clock = witness_line(&clock);

    let server = Server::start_on(Path::new(NEW), &upgraded, port, &clock);
    let leave = [
        "zone",
        "signing",
        "override",
        "home.arpa",
        "--leave",
        "--confirm",
        "home.arpa",
    ];
    runs(Path::new(NEW), &upgraded, &leave);
    let ended = comes(port, unsigned(last));
    let (serial, outcome) = secondary_after_a_try(&copy, &clock, unsigned(last));
    assert_eq!((serial, outcome.as_str()), (ended, "loaded"));
    server.stop();
    let keys = upgraded.join("state/secrets/dnssec/home/keys.toml");
    assert!(!keys.exists(), "the key file is in its place");
    let meta = upgraded.join("config/zones/home/zone.toml");
    let text = std::fs::read_to_string(&meta).unwrap();
    let (kept, _) = text.split_once("[signing]").expect("the table");
    std::fs::write(&meta, kept).unwrap();
    let server = Server::start_on(Path::new(NEW), &upgraded, port, &clock);
    assert_eq!(comes(port, unsigned(last)), ended);
    server.stop();

    let fresh = tempfile::tempdir().unwrap();
    runs(
        &old,
        fresh.path(),
        &["restore", "--yes", archive.to_str().unwrap()],
    );
    let raise = ["zone", "witness", "raise", "home.arpa", &ended.to_string()];
    runs(&old, fresh.path(), &raise);
    runs(&old, fresh.path(), &["zone", "witness", "accept"]);
    let server = Server::start_on(&old, fresh.path(), port, "");
    let served = comes(port, |(serial, ..)| serial.is_some());
    assert_eq!(served, ended + 1);
    let (serial, outcome) = secondary_after_a_try(&copy, &clock, unsigned(ended));
    assert_eq!((serial, outcome.as_str()), (served, "loaded"));
    server.stop();

    let page = include_str!("../../docs/server/signing.md");
    let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
    let words =
        "1. Turn signing off with this build, and remove the `[signing]` table from `zone.toml`.";
    assert!(
        page.contains(words),
        "the page of the signing says something else"
    );
}

/// The uid of this process, as the socket of a server tells it to the server.
fn uid() -> u32 {
    let probe = tempfile::NamedTempFile::new().unwrap();
    probe.as_file().metadata().unwrap().uid()
}

/// A POST of `body` to `path` over the API socket under `dir`, with the idempotency key `key`: the
/// status and the body of the answer.
fn post(dir: &Path, path: &str, key: &str, body: &str) -> (u16, String) {
    let mut stream = std::os::unix::net::UnixStream::connect(dir.join("run/api.sock")).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Idempotency-Key: {key}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let status = answer
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("no status in {answer}"));
    let body = answer
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    (status, body)
}

/// The row of a merge that this build writes under the key `key` of the socket's caller, with the
/// start `start`, and the settlement `settle` where it is pending first.
fn seeded(
    state_root: &Path,
    key: &str,
    start: impl FnOnce(&state::RecordKey) -> state::RecordStart,
    settle: Option<state::RecordSettlement>,
) {
    use config::command::record_change::{CallerId, IdempotencyKey, key_id};
    let caller = format!("uid:{}", uid());
    let key = key_id(
        &CallerId::new(caller.clone()).unwrap(),
        &IdempotencyKey::new(key).unwrap(),
    );
    let store = state::state_file::testing::control(state_root).unwrap();
    // The running revision, which the pointer of the generations names.
    let revision: u64 = std::fs::read_to_string(state_root.join("generations/current"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let request = state::RecordRequest {
        key,
        caller: &caller,
        fingerprint: [0x24; 32],
        precondition: None,
        revision: Revision::new(revision),
        zone: "home",
        user: &caller,
        by: &tadoru_core::Acting::server(),
        counts_shared_quotas: false,
        kind: state::RecordKind::Import,
        summary: "merge a file into the records of zone home",
    };
    let wide = std::num::NonZeroU64::MAX;
    let limits = state::RecordLimits {
        caller_journal: wide,
        caller_quiet: wide,
        zone_journal: wide,
        server_journal: wide,
        audit_rows: wide,
        audit_seconds: wide,
        zone_pinned: wide,
        server_pinned: wide,
    };
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let started = store
        .start_record_change(
            &request,
            &limits,
            &state::JournalBases::new(Revision::new(revision)),
            UnixSeconds::new(now),
            |_| start(&key),
        )
        .unwrap();
    let state::RecordStarted::New(command) = started else {
        panic!("{started:?}")
    };
    if let Some(settlement) = settle {
        store
            .settle_record_change(&key, &command, UnixSeconds::new(now), |_| settlement)
            .unwrap();
    }
}

fn counts(added: u32, removed: u32) -> state::RecordOutcomes {
    state::RecordOutcomes::counted(
        state::RecordCounts {
            added,
            removed,
            in_effect: 1,
            skipped: 0,
        },
        Serial::new(2),
    )
}

fn body() -> state::AnswerBody {
    state::AnswerBody::new(b"{}".to_vec()).unwrap()
}

/// The journal of zone `home` under `state_root` and its highest sequence, as the ledger holds
/// them.
fn journal_of(state_root: &Path) -> ([u8; 16], u64) {
    let connection = rusqlite::Connection::open(state_root.join(state::STATE_FILE)).unwrap();
    let journal: Vec<u8> = connection
        .query_row(
            "SELECT journal FROM journals WHERE zone = 'home' ORDER BY recorded DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let highest: i64 = connection
        .query_row(
            "SELECT coalesce(max(sequence), 0) FROM journal_highest WHERE journal = ?1",
            [&journal],
            |row| row.get(0),
        )
        .unwrap();
    (journal.try_into().unwrap(), u64::try_from(highest).unwrap())
}

/// A row of a merge under the key `key`, pending at the next place of the journal of `home`, and
/// settled with `settle` where it gives one: the row that a crash before the append leaves, and
/// the result that a start gives it.
fn seeded_at_the_next_place(state_root: &Path, key: &str, settle: Option<state::RecordSettlement>) {
    let (journal, highest) = journal_of(state_root);
    let place = state::RecordPlace::new(state::JournalPlace {
        journal,
        sequence: highest + 1,
    })
    .unwrap();
    seeded(
        state_root,
        key,
        |_| state::RecordStart::Pending {
            place,
            outcomes: counts(1, 0),
        },
        settle,
    );
}

/// What the older build does over `root`: what its health report says, and the status and the
/// body of a repeat of the key of each of `keys`, a change of records whose key names a merge.
fn met_by(old: &Path, root: &Path, keys: &[&str]) -> (String, Vec<(u16, String)>) {
    let server = Server::start(old, root);
    let health = run(old, root, &["health"]);
    let said = String::from_utf8_lossy(&health.stdout).into_owned()
        + &String::from_utf8_lossy(&health.stderr);
    let change = r#"{"add": ["x.home.arpa. 300 IN A 192.0.2.9"]}"#;
    let answers = keys
        .iter()
        .map(|key| post(root, "/api/zones/home/records", key, change))
        .collect();
    server.stop();
    (said, answers)
}

/// A build of schema 24 from before the merge of a zone file opens the root of this build, and
/// reads a row of kind `import` as a change. The rows are those of real merges through the route of
/// this build, and a pending, a failed and an unknown row at the next place of the journal of the
/// zone, as a crash before the append and the start after it leave them. Asserted:
///
/// - a pending or an applied merge, which has no outcomes, does not read in the scan of the placed
///   rows at the start, so the zone stops, and a change of it is `503` `unsettled`;
/// - with the other rows alone the zone serves: a repeat of the key of an unchanged merge, or of a
///   refused one, whose list is `file`, is `500` `row-unread`, after which that run holds every zone
///   until a start reads the ledger; and the rows with no outcomes and no line, not held, failed
///   and unknown, read, so a change under their key is `key-reused`.
///
/// The way back is a fresh state root, as the test above takes it. Break: this build in place of
/// the older one, which reads each row.
#[test]
#[ignore = "needs an older build of schema 24, named by TADORU_OLD_BINARY_BEFORE_T24"]
fn a_build_before_the_merge_of_a_file_cannot_read_its_rows() {
    let old = old_binary("TADORU_OLD_BINARY_BEFORE_T24");
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    node_with_a_zone(Path::new(NEW), &base);
    let merge = |root: &Path, zone: &str, key: &str, text: &str| {
        post(
            root,
            &format!("/api/zones/{zone}/records/import"),
            key,
            text,
        )
    };
    // A journal of the zone, from one change of records that lands, which any build reads.
    let server = Server::start(Path::new(NEW), &base);
    let (status, said) = post(
        &base,
        "/api/zones/home/records",
        "first",
        r#"{"add": ["w.home.arpa. 300 IN A 192.0.2.50"]}"#,
    );
    assert_eq!(status, 200, "{said}");
    server.stop();

    // The rows that leave the zone serving.
    let serving = dir.path().join("serving");
    copied(&base, &serving);
    let server = Server::start(Path::new(NEW), &serving);
    for (zone, key, text, expected) in [
        ("home", "unchanged", "w 300 IN A 192.0.2.50\n", 200),
        ("home", "refused", "ns 600 IN A 192.0.2.7\n", 422),
        ("gone", "not-held", "w 300 IN A 192.0.2.50\n", 404),
    ] {
        let (status, said) = merge(&serving, zone, key, text);
        assert_eq!(status, expected, "{key}: {said}");
    }
    server.stop();
    let problem = state::ProblemStatus::new(500).unwrap();
    seeded_at_the_next_place(
        &serving.join("state"),
        "failed",
        Some(state::RecordSettlement::Failed {
            status: problem,
            problem: String::from("a test"),
            body: body(),
        }),
    );
    seeded_at_the_next_place(
        &serving.join("state"),
        "unknown",
        Some(state::RecordSettlement::Unknown {
            problem: String::from("a test"),
            body: body(),
        }),
    );
    // One start of the older build for each key: a row that does not read under the lock holds
    // every zone of that run until a start reads the ledger, so a second key would meet that hold.
    for key in ["unchanged", "refused", "not-held", "failed", "unknown"] {
        let after = format!("after-{key}");
        let (health, answers) = met_by(&old, &serving, &[key, &after]);
        assert!(!health.contains("stopped"), "{key}: {health}");
        let (status, said) = &answers[0];
        let status = *status;
        match key {
            "unchanged" | "refused" => {
                assert!(
                    status == 500 && said.contains("row-unread"),
                    "{key}: {status} {said}"
                );
                // That run then holds every zone, so a change under a new key waits too.
                let (status, said) = &answers[1];
                assert!(
                    *status == 503 && said.contains("of a change of records does not read"),
                    "after {key}: {status} {said}"
                );
            }
            _ => assert!(
                status == 422 && said.contains("key-reused"),
                "{key}: {status} {said}"
            ),
        }
    }

    // A pending or an applied merge stops every zone at the start of the older build, the zone
    // `other` too, which no merge names.
    for key in ["pending", "applied"] {
        let root = dir.path().join(key);
        copied(&base, &root);
        match key {
            "pending" => seeded_at_the_next_place(&root.join("state"), key, None),
            _ => {
                let server = Server::start(Path::new(NEW), &root);
                let (status, said) = merge(&root, "home", key, "a 300 IN A 192.0.2.51\n");
                assert_eq!(status, 200, "{said}");
                server.stop();
            }
        }
        let (health, answers) = met_by(&old, &root, &["another"]);
        assert!(health.contains("2 zones stopped"), "{key}: {health}");
        let (status, said) = &answers[0];
        assert!(
            *status == 503 && said.contains("of a change of records does not read"),
            "{key}: {status} {said}"
        );
    }
}

/// A list file past the 4 MiB that an older build holds a file of the config root to, and under
/// the 16 MiB of an upload: about 22,000 names of 192 octets, with `big.example.org` first.
fn large_list() -> String {
    let label = "x".repeat(55);
    let mut text = String::from("big.example.org\n");
    let mut at = 0u32;
    while text.len() <= 4 * 1024 * 1024 + 64 * 1024 {
        text.push_str(&format!(
            "{at:07}-{label}.{label}.{label}.big.example.org\n"
        ));
        at += 1;
    }
    text
}

/// The way back of a downgrade, through the binaries. First the premise: the older build refuses to
/// start on a fresh root that holds `action` of a source, `enabled`, or a list file past 4 MiB, so
/// a variable that names a build that knows them fails here rather than passing on nothing.
///
/// Then this build runs a block list with `ads.example.com` and `tracker.example.com`, an allow
/// source that holds `ads.example.com`, a list past 4 MiB with `big.example.org`, and
/// `enabled = true`. The way back, through the routes while this build runs: the delete of the
/// allow source with its file, the delete of the large list with its file, and one `PATCH` that
/// writes `ads.example.com` as an `[[allow]]` entry, the nearest form that the older build has, and
/// sends `enabled` as `null`, which leaves its line as a comment. An older build is before schema
/// 24 of the ledger too, and nothing makes it refuse the state root of this build. So the older build
/// starts on a copy of the config root that this build wrote, with a fresh state root, as a first
/// start, as "Going back to an older build" of `docs/server/backup.md` says. It blocks
/// `tracker.example.com`, answers `ads.example.com` and `big.example.org` normally, and names no
/// source of a removed file. Breaks:
/// the way back without the delete of the large list, which the older build refuses to start on,
/// and the `PATCH` without the `[[allow]]` entry, after which the older build blocks the name.
#[test]
#[ignore = "needs an older build, named by TADORU_OLD_BINARY"]
fn the_way_back_of_the_lists_starts_the_older_build_with_no_allow_source() {
    let old = old_binary("TADORU_OLD_BINARY");
    let dir = tempfile::tempdir().unwrap();
    let forwarder = lists::upstream();
    let large = large_list();
    let premises = [
        (
            "action",
            "[[source]]\nid = \"fixes\"\npath = \"blocklists/fixes.txt\"\naction = \"allow\"\n",
            Some(("blocklists/fixes.txt", "ads.example.com\n")),
            "unknown field `action`",
        ),
        (
            "enabled",
            "enabled = true\n",
            None,
            "unknown field `enabled`",
        ),
        (
            "large",
            "[[source]]\nid = \"big\"\npath = \"blocklists/big.txt\"\n",
            Some(("blocklists/big.txt", large.as_str())),
            "one configuration file holds 4194304",
        ),
    ];
    for (name, blocking, file, named) in premises {
        let node = lists::Node::new(&dir.path().join(format!("premise-{name}")), &forwarder);
        node.write("blocking.toml", blocking);
        if let Some((path, text)) = file {
            node.write(path, text);
        }
        let said = node.refused_by(&old, 1);
        assert!(said.contains(named), "the refusal of {name}: {said}");
    }

    let node = lists::Node::new(&dir.path().join("new"), &forwarder);
    node.write(
        "blocking.toml",
        "enabled = true\n\n[[source]]\nid = \"ads\"\npath = \"blocklists/ads.txt\"\n",
    );
    node.write(
        "blocklists/ads.txt",
        "ads.example.com\ntracker.example.com\n",
    );
    node.add_account();
    let mut server = node.start(Path::new(lists::NEW), 1);
    server.until("the block list blocked", || {
        lists::blocked(&node.listen, "tracker.example.com")
    });
    let session = node.session();
    session.upload("fixes", "?action=allow", b"ads.example.com\n");
    session.upload("big", "", large.as_bytes());
    server.until("the allow source and the large list served", || {
        lists::normal(&node.listen, "ads.example.com")
            && lists::blocked(&node.listen, "big.example.org")
    });

    // The way back, while this build runs, so that it takes each step as a revision.
    session.delete_list("fixes");
    session.delete_list("big");
    let (status, head, body) = session.send(
        "PATCH",
        "/api/blocking",
        Some("application/json"),
        b"{\"allow\": [{\"name\": \"ads.example.com\"}], \"enabled\": null}",
    );
    assert_eq!(status, 200, "{head}\n{body}");
    // The write of `null` leaves the line of `enabled` as a comment, which the older build reads.
    let checkout = node.config();
    server.until("the checkout of the way back", || {
        let text = std::fs::read_to_string(checkout.join("blocking.toml")).unwrap_or_default();
        !checkout.join("blocklists/big.txt").exists()
            && !checkout.join("blocklists/fixes.txt").exists()
            && text.contains("[[allow]]\nname = \"ads.example.com\"")
            && !text.lines().any(|line| {
                let line = line.trim_start();
                line.starts_with("enabled") || line.starts_with("action")
            })
    });
    server.until("the way back served on this build", || {
        lists::normal(&node.listen, "ads.example.com")
            && lists::normal(&node.listen, "big.example.org")
    });
    server.stop();

    // The older build, on a fresh state root and a copy of the config root of this build.
    let older = lists::Node::at(&dir.path().join("older"), &node.listen);
    copied(&checkout, &older.config());
    let mut server = older.start(&old, 1);
    server.until("the older build blocked the block list", || {
        lists::blocked(&older.listen, "tracker.example.com")
    });
    assert_eq!(
        lists::address_of(&older.listen, "ads.example.com"),
        Some(lists::UPSTREAM),
        "the allow entry"
    );
    assert_eq!(
        lists::address_of(&older.listen, "big.example.org"),
        Some(lists::UPSTREAM),
        "the name of the removed list"
    );
    let status = older.run(&old, &["blocklist", "status"]);
    assert!(status.status.success(), "{}", lists::said(&status));
    // Each source is a block of lines, whose first line starts with its id and its state.
    let listed = String::from_utf8_lossy(&status.stdout).into_owned();
    let ids: Vec<&str> = listed
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with(' '))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(ids, ["ads"], "{listed}");
    server.stop();
}
