//! Tests of what the commands share, the fixtures that the tests of more than one command read,
//! and the test files that are the children of this module.

use super::config_command::submit;
use super::config_validate::validate;
use tadoru_core::{Revision, UnixSeconds};
/// A server on a socket in `runtime` that answers each request with what `answer` gives for its
/// method, and keeps the text of each request. A connection that sends nothing, as the probe
/// of `answering` does, is passed over.
pub(super) fn fake_server(
    runtime: &Path,
    answer: fn(&str) -> String,
) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    fake_server_of(runtime, move |request| {
        answer(request.split_whitespace().next().unwrap_or_default())
    })
}

/// The same, where `answer` reads the whole text of each request, its path included.
pub(super) fn fake_server_of(
    runtime: &Path,
    answer: impl Fn(&str) -> String + Send + 'static,
) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    use std::io::{Read as _, Write as _};
    let listener =
        std::os::unix::net::UnixListener::bind(runtime.join(crate::socket::SOCKET)).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 4096];
            let request = loop {
                let Ok(read) = stream.read(&mut chunk) else {
                    break None;
                };
                if read == 0 {
                    break None;
                }
                bytes.extend_from_slice(&chunk[..read]);
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let Some(end) = text.find("\r\n\r\n") else {
                    continue;
                };
                let length = text[..end]
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if bytes.len() >= end + 4 + length {
                    break Some(text);
                }
            };
            let Some(request) = request else { continue };
            let answered = answer(&request);
            kept.lock().unwrap().push(request);
            let _ = stream.write_all(answered.as_bytes());
        }
    });
    seen
}

/// An answer of the fake server, with this status line, these headers and this body.
pub(super) fn http(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// A problem document of the fake server.
pub(super) fn problem(status: &str, kind: &str, detail: &str) -> String {
    http(
        status,
        "Content-Type: application/problem+json\r\n",
        &serde_json::json!({"type": format!("/problems/{kind}"), "title": "t", "detail": detail})
            .to_string(),
    )
}

/// The claim of the state root at `state_root`, as a fixture takes it, tried again for a moment
/// while another process holds it ([`state::owner::testing`]).
pub(super) fn owned(state_root: &Path) -> state::Owner {
    state::owner::testing::take(state_root).expect("the test takes the state root")
}

/// The claim of the state root at `state_root`, held in place of a running server: a command of the
/// same thread is refused with no second try ([`state::owner::testing::Held`]).
pub(super) fn held_as_server(state_root: &Path) -> state::owner::testing::Held {
    state::owner::testing::hold(state_root).expect("the test takes the state root")
}

/// `attempt`, tried again for a moment while another process holds the lock of the state root
/// ([`state::owner::testing::retried`]).
pub(super) fn retried<T>(attempt: impl FnMut() -> Result<T, String>) -> Result<T, String> {
    state::owner::testing::retried(attempt)
}

/// The roots of a test whose runtime directory is `dir`, where the fake server listens.
pub(super) fn fake_roots(dir: &Path) -> Roots {
    let decided = |path: &Path| config::Decided {
        path: path.to_path_buf(),
        source: Source::Flag,
    };
    Roots {
        config: decided(&dir.join("config")),
        state: decided(&dir.join("state")),
        runtime: decided(dir),
    }
}

/// The revision of an entity tag is the number before its dot, or the whole of a bare
/// revision, and nothing for a tag that does not start with one.
#[test]
fn the_revision_of_a_tag_is_its_number() {
    assert_eq!(
        super::revision_of_tag("5.0123456789abcdef0123456789abcdef"),
        Some(5)
    );
    assert_eq!(super::revision_of_tag("5"), Some(5));
    // As the `ETag` header carries it, in its quotes, which is how the read keeps it.
    assert_eq!(
        super::revision_of_tag("\"5.0123456789abcdef0123456789abcdef\""),
        Some(5)
    );
    for none in ["", ".0123", "x.0123", "five"] {
        assert_eq!(super::revision_of_tag(none), None, "{none}");
    }
}

/// The `Idempotency-Key` of a request the fake server kept, lowercased.
pub(super) fn key_of(request: &str) -> Option<String> {
    request
        .to_ascii_lowercase()
        .lines()
        .find_map(|line| line.strip_prefix("idempotency-key: ").map(str::to_owned))
}

/// The server that answers on the socket of the fake roots in `dir`.
pub(super) fn fake_running(dir: &Path) -> crate::socket::Running {
    super::answering(&fake_roots(dir))
        .unwrap()
        .expect("the fake server answers")
}

use super::*;
use config::{Decided, Source};

/// `zone import` with no serial scheme, as every test of the import before `--serial` runs it.
pub(super) fn import_zone(
    roots: &Roots,
    zone: &str,
    name: Option<&str>,
    from: &str,
) -> Result<(), String> {
    super::zone_command::import_zone(roots, zone, name, None, from)
}

/// The hold of the lock of the prune by a backup beside a server and by a restore. Its hooks exist
/// only with debug assertions.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod archive_held;
/// The watch of the state root by a backup.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod archive_moved;
/// A backup takes the query log only from the state root.
mod backup_query_log;
/// A backup reports its wait for the store of the certificate that the node makes.
mod backup_self_signed;
/// `blocklist import` against a running server, and the choice of the path.
mod blocklist_import;
/// The options of `zone change` that replace a set and set the notes of a record.
mod change_notes;
mod change_run;
/// `config apply`, `edit` and `validate` of `blocking.toml` and `clients.toml`.
mod config_files;
/// `zone import --name --serial`.
mod import_serial;
/// The journal commands over a place of the journal that cannot be read, refused without a wait.
mod journal_place;
/// `zone import --merge`.
mod merge_run;
/// The claim of the state root against a forked child of another test that holds its lock.
mod owner_lock_fork;
/// The routes of `server.toml` in `config check`, `apply` and `edit`.
mod proxy_routes;
/// A restore against the commands that can run beside it.
#[cfg(target_os = "linux")]
mod restore_accounts;
/// The list of what comes back with an archive.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_after;
/// A restore on its build, with the files of the node kept until the mark.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_build;
#[cfg(target_os = "linux")]
mod restore_copies;
/// What a restore leaves of the sessions of its archive.
#[cfg(target_os = "linux")]
mod restore_credentials;
/// The era of record changes that a restore moves.
#[cfg(target_os = "linux")]
mod restore_era;
/// The frozen journals here held to the rows of the serial witness after a restore.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_frozen;
/// The archive and the passphrase file of a restore, which are no files of a root.
#[cfg(target_os = "linux")]
mod restore_inputs;
/// A place of a journal here that cannot be read, which refuses a restore without a wait.
#[cfg(target_os = "linux")]
mod restore_journal_place;
/// The key files of the signed zones in a backup and a restore.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_keys;
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_ledger;
/// A restore and the MAC of its archive.
#[cfg(target_os = "linux")]
mod restore_mac;
/// The names and the pointer of an archive at a restore, and their way out under a mark. Its
/// archives are made by a fixture of `state` that only a build with debug assertions has.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_names;
/// The key of the second factors through a backup and a restore.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_seeds;

#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_pkcs12;

/// The list of the redactions inside the mark. Its seams exist only with debug assertions.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_mark_list;
/// The watch of the state root by a restore.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_moved;
/// The notes of records and the zone clock over a backup and a restore.
#[cfg(target_os = "linux")]
mod restore_notes;
/// The restore of an archive with a forwarder under onion that an older build took.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_onion;
/// The order of the report of a restore against its steps, and of its refusals before the mark.
#[cfg(target_os = "linux")]
mod restore_order;
/// The record of the lists that a pass owes, which a restore deletes, and its way out.
#[cfg(target_os = "linux")]
mod restore_pending;
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_pkcs12_paths;
/// The pointer of the restored configuration, durable before the mark goes.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_pointer;
/// Its hooks exist only with debug assertions, so a release build of the tests leaves it out.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_query_log;
/// A restore takes the query log only into the state root.
#[cfg(target_os = "linux")]
mod restore_query_log_place;
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_replace;
/// The serial witness of a restore after the call: the dry run, the limit, and a stop at each
/// step.
#[cfg(target_os = "linux")]
mod restore_runs;
/// The serial witness of a restore over each kind of archive and of node, in one run and in a run
/// again after a stop at the first publication.
#[cfg(target_os = "linux")]
mod restore_serials;
/// The shared secrets of this node at a restore. Its stop exists only with debug assertions.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_shared;
/// The side files of a database that an archive must not hold.
#[cfg(target_os = "linux")]
mod restore_side_files;
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_stub;
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_takeover;
/// The refusals for a thaw that no start appends while the facts of the signing are lost.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod restore_thaw_facts;
/// The times of records that a restore deletes and a backup leaves out.
#[cfg(target_os = "linux")]
mod restore_times;
/// The tree of the query log in a backup and a restore.
#[cfg(target_os = "linux")]
mod restore_tree;
/// The frozen journals that the dry run of a restore leaves unjudged past a refusal of the run.
#[cfg(target_os = "linux")]
mod restore_unjudged;
/// The serial witness of a restore: the ledger that it puts in place, and the claim of its dry
/// run.
#[cfg(target_os = "linux")]
mod restore_witness;
/// A rollback with the server stopped over a damaged `zone.toml` of the running revision.
#[cfg(target_os = "linux")]
mod rollback_damaged;
/// `config rollback` with the server stopped, over the first updates of a zone.
#[cfg(target_os = "linux")]
mod rollback_serials;
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod saved;
/// A staged password of a change of the PKCS #12 file stops a backup, a restore over it, a restore
/// of an archive that holds one, and `tadoru secret` with the server stopped until a settle.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod stage_archive;
/// The commands of `tadoru zone witness` and `zone journal settle-freeze`.
mod witness_commands;
/// The crashes of an audited command of the witness. Its seam exists only with debug
/// assertions, so a release build of the tests leaves it out.
#[cfg(debug_assertions)]
#[cfg(target_os = "linux")]
mod witness_crashes;

/// In a test build, `Held::open` names the state root by a descriptor number of 7 or more,
/// whatever other threads hold, because a test sandbox refuses a file made under
/// `/proc/self/fd/5` and `/proc/self/fd/6`. Break: take the `fcntl_dupfd_cloexec` out of
/// `Held::open`. The test then fails when it runs alone (`--exact`), where the root is the
/// first free number, 3 or 4. In a run of many tests the plain number can be 7 or more by
/// chance, so only the run alone shows the break.
#[test]
fn a_held_root_is_named_by_a_descriptor_of_seven_or_more() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    // The roots and the state file that a start makes.
    config::make_roots(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let held = Held::open(&roots).unwrap();
    let name = held.roots.state.path.display().to_string();
    let number: i32 = name
        .strip_prefix("/proc/self/fd/")
        .unwrap()
        .parse()
        .unwrap();
    assert!(number >= 7, "{name}");
}

/// Each path under `root`, a directory with no bytes, a file with its bytes, in order.
fn tree_of(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                left.push(path.clone());
                found.push((path, Vec::new()));
            } else {
                found.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
    }
    found.sort();
    found
}

/// A command with the server stopped refuses a state root that no start made, before it makes a
/// root: the shared open of the manager, `Held::open`, `config apply`, `zone import`, `backup`, and
/// the two commands that `Held::open` serves, `acme rotate-key` and the pass over a list. On roots that do
/// not stand, each refuses and no directory is made. On a state root with the lock of the state
/// root and no state file, as after a stop of a start before its file, each refuses where it opens
/// the manager, with the words that say to start the server once, and no file changes. Breaks:
/// make the roots before the look for the state file, in the shared open, in `Held::open` and in
/// `backup`.
#[test]
fn a_stopped_command_refuses_a_root_that_no_start_made_and_makes_nothing() {
    let input = tempfile::tempdir().unwrap();
    let file = zone_file(&input, "records.zone", ZONE);
    let server = input.path().join("server.toml");
    std::fs::write(&server, "").unwrap();
    let server = server.to_str().unwrap().to_string();
    let id = blocklist::SourceId::new("ours").unwrap();
    for lock in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        if lock {
            config::prepare(&roots).unwrap();
            drop(owned(&roots.state.path));
        }
        let before = tree_of(dir.path());
        // Each command runs alone, right before the look at the tree, so a refusal that made a
        // root is named by its own command.
        type Run<'a> = Box<dyn Fn() -> Result<(), String> + 'a>;
        let archive = dir.path().join("backup.tar.gz");
        let commands: [(&str, Run); 7] = [
            ("open", Box::new(|| open(&roots).map(drop))),
            ("Held::open", Box::new(|| Held::open(&roots).map(drop))),
            (
                "config apply",
                Box::new(|| super::config_command::apply(&roots, &server, Some("server.toml"))),
            ),
            (
                "zone import",
                Box::new(|| import_zone(&roots, "home-arpa", Some("home.arpa"), &file)),
            ),
            (
                "backup",
                Box::new(|| {
                    super::archive::backup(&roots, Some(archive.clone()), false, None, "0.1.0")
                        .map(drop)
                }),
            ),
            (
                "acme rotate-key",
                Box::new(|| super::acme_command::rotate_account_key(&roots)),
            ),
            (
                "the pass over a list",
                Box::new(|| {
                    super::blocklist_status::pass_over_offline(&roots, &id, None).map(drop)
                }),
            ),
        ];
        for (command, run) in commands {
            let refused = run();
            let refused = refused.expect_err(command);
            // Where the lock stands, the claim passes and the look for the state file refuses.
            // Where nothing stands, a command that takes the lock first refuses there.
            let words = match lock {
                true => "no server made it yet. Start the server once",
                false if matches!(command, "open" | "Held::open" | "backup") => {
                    "no server made it yet. Start the server once"
                }
                false => "",
            };
            assert!(refused.contains(words), "{lock} {command}: {refused}");
            assert_eq!(tree_of(dir.path()), before, "{lock} {command}: {refused}");
        }
    }
}

/// A data directory with one adopted generation, the way a first start
/// leaves it.
pub(super) fn adopted() -> (tempfile::TempDir, Roots) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    // A start makes the lock of the state root, and the commands take it with no create.
    drop(crate::cli::tests::owned(&roots.state.path));
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    manager.adopt(UnixSeconds::new(100)).unwrap();
    (dir, roots)
}

/// A `blocking.toml` change with the setting `enabled` as given, submitted as the filesystem.
pub(super) fn blocking_revision(manager: &ConfigManager, id: &str, enabled: bool, at: i64) -> u64 {
    let command = config::Command {
        id: config::CommandId::new(id).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from("blocking.toml"),
            content: format!("enabled = {enabled}\n"),
        },
    };
    (manager
        .submit(command, UnixSeconds::new(at))
        .unwrap()
        .revision)
        .value()
}

/// The preflight of the command line refuses an encrypted primary that names no pin where the trust
/// store gave no root, and passes it with a store that holds a root, and with no encrypted zone.
/// Break: `StoppedChecks` leaves the encrypted zones out of the check of the trust store.
#[test]
fn the_checks_of_the_command_line_refuse_an_unpinned_primary_with_no_root() {
    use config::command::Preflight as _;
    let snapshot = |copies| {
        settings::Snapshot::new(
            Revision::new(2),
            settings::Node::default(),
            settings::Server::default(),
            settings::Blocking::default(),
            settings::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
        .with_encrypted_secondaries(std::sync::Arc::new(copies))
    };
    let empty = StoppedChecks {
        root: PathBuf::from("/etc/tadoru"),
        trust: crate::trust_store::TrustStore::Empty {
            unparsed: 0,
            errors: Vec::new(),
        },
    };
    let unpinned = || crate::trust_store::tests::copies(&[("corp", "")]);
    match empty.preflight(&snapshot(unpinned())) {
        Err(config::MachineRefusal::TrustStore(words)) => {
            assert!(
                words.starts_with("zones/corp/zone.toml: primaries[0]"),
                "{words}"
            );
        }
        other => panic!("not a refusal of the trust store: {other:?}"),
    }
    empty.preflight(&snapshot(Default::default())).unwrap();
    let rooted = StoppedChecks {
        root: PathBuf::from("/etc/tadoru"),
        trust: crate::trust_store::tests::rooted(),
    };
    rooted.preflight(&snapshot(unpinned())).unwrap();
}

/// The preflight of the command line refuses an outbound address that the machine does not
/// hold as a refusal of the node, and an encrypted forwarder where the trust store gave no root
/// as a refusal of the trust store. A revision with neither passes. The offline rollback below
/// shows that the command line installs it. Break: swap the variants of `StoppedChecks`.
#[test]
fn the_checks_of_the_command_line_refuse_by_cause() {
    let checks = StoppedChecks {
        root: PathBuf::from("/etc/tadoru"),
        trust: crate::trust_store::TrustStore::Empty {
            unparsed: 0,
            errors: Vec::new(),
        },
    };
    let snapshot = |node: &str, server: &str| {
        let node: settings::raw::Node = toml::from_str(node).unwrap();
        let server: settings::raw::Server = toml::from_str(server).unwrap();
        settings::Snapshot::new(
            Revision::new(2),
            settings::Node::validate(node, Path::new("node.toml")).unwrap(),
            settings::Server::validate(server, Path::new("server.toml")).unwrap(),
            settings::Blocking::default(),
            settings::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    };
    use config::command::Preflight as _;
    match checks.preflight(&snapshot("outbound_addresses = [\"192.0.2.1\"]\n", "")) {
        Err(config::MachineRefusal::Node(words)) => assert!(
            words.starts_with(
                "node.toml: outbound_addresses names 192.0.2.1, and this machine cannot \
                 send from it: "
            ),
            "{words}"
        ),
        other => panic!("not a refusal of the node: {other:?}"),
    }
    match checks.preflight(&snapshot(
        "",
        "forwarders = [\"tls://dns.quad9.net (9.9.9.9)\"]\n",
    )) {
        Err(config::MachineRefusal::TrustStore(words)) => assert_eq!(
            words,
            "server.toml: forwarders[0] is encrypted, and the trust store of this machine \
             holds no certificate this build can use, so no certificate of a forwarder can be \
             checked. Certificates that did not parse: 0. Install the CA bundle of the \
             system, such as the ca-certificates package, and restart the server"
        ),
        other => panic!("not a refusal of the trust store: {other:?}"),
    }
    assert_eq!(checks.preflight(&snapshot("", "")), Ok(()));
}

/// `blocking.toml` with this text, through the write path, so the config root and the
/// configuration hold the same file.
pub(super) fn applied(roots: &Roots, text: &str) {
    submitted(roots, settings::blocking::FILE, text);
}

/// The words clap hands over, as the two forms read them.
pub(super) fn words(said: &[&str]) -> Vec<String> {
    said.iter().map(|word| (*word).to_string()).collect()
}

/// One config file through the write path, so the generation holds it.
pub(super) fn submitted(roots: &Roots, name: &str, text: &str) {
    let manager = open(roots).unwrap();
    submit(&manager, name, text.to_string()).unwrap();
}

/// A script that stands in for `$EDITOR`, writing `text` into whatever file
/// it is given.
pub(super) fn editor_writing(dir: &Path, text: &str) -> PathBuf {
    let path = dir.join(format!("editor-{}.sh", text.len()));
    std::fs::write(&path, format!("#!/bin/sh\nprintf '%s' '{text}' > \"$1\"\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

/// The body of a request that the fake server kept.
pub(super) fn body_of(request: &str) -> &str {
    request
        .find("\r\n\r\n")
        .map_or("", |end| &request[end + 4..])
}

/// A socket file that nobody listens on, left by a server that stopped, or a regular file
/// of that name, reads the file alone and names the reason.
#[test]
fn validate_reads_alone_beside_a_stale_socket() {
    let dir = tempfile::tempdir().unwrap();
    let roots = fake_roots(dir.path());
    let socket = dir.path().join(crate::socket::SOCKET);
    blocklist_import::stale_socket(&socket);
    assert!(socket.exists());
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "max_retries = 900\n").unwrap();
    let problem = validate(&file, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(
        problem.ends_with(&format!(
            "was read alone, because no server answers on {}",
            socket.display()
        )),
        "{problem}"
    );

    std::fs::remove_file(&socket).unwrap();
    std::fs::write(&socket, b"not a socket").unwrap();
    let problem = validate(&file, &roots, false, false)
        .problem()
        .unwrap_or_default();
    assert!(problem.contains("max_retries"), "{problem}");
    // `ECONNREFUSED` or `ENOTSOCK`, by the platform: no server, or one that cannot be asked.
    assert!(
        problem.contains(&format!(
            "read alone, because no server answers on {}",
            socket.display()
        )) || problem.contains("read alone, because the running server could not be asked"),
        "{problem}"
    );
}

/// The sha-256 of each file under `root`, by its path, to show that nothing was written.
pub(super) fn digests_under(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(at) = stack.pop() {
        for entry in std::fs::read_dir(&at).unwrap().flatten() {
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                stack.push(path);
            } else {
                found.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    found
}

/// The records of the zones these tests import, in the layout an operator writes.
pub(super) const ZONE: &str = "$TTL 300\n; the house\n@    IN SOA ns admin ( 1 3600 600 604800 300 )\n\
                    @    IN NS  ns\nns   IN A   192.168.1.1\nnas  IN A   192.168.1.10\n";

/// A master file in the directory of the test, to import.
pub(super) fn zone_file(dir: &tempfile::TempDir, name: &str, text: &str) -> String {
    let path = dir.path().join(name);
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_string()
}

/// An archive at `archive` of `roots` that carries the ledger and no copy of the serial witness:
/// the parts of the state file of `roots` as the first snapshot of a backup copies them, and the
/// generations. An older build kept the ledger in a file of its own and wrote such archives of a
/// root with no state file. `tadoru backup` copies the witness wherever its part stands.
pub(super) fn archive_with_no_witness(roots: &Roots, archive: &Path) {
    let revision = config::Generations::new(&roots.state.path)
        .current()
        .unwrap()
        .expect("an adopted revision");
    let what = state::backup::What {
        state_root: roots.state.path.clone(),
        carry: state::backup::Carry::Everything,
        telemetry: false,
        passphrase: None,
        revision,
        version: String::from("0.1.0"),
        witness: false,
    };
    let backed = state::backup::write(&what, archive).unwrap();
    let entries: Vec<&Path> = backed
        .manifest
        .entries
        .iter()
        .map(|entry| entry.path.as_path())
        .collect();
    let witness = std::ffi::OsStr::new(state::state_file::WITNESS_ENTRY_NAME);
    assert!(
        entries.contains(&state::backup::ledger_entry().as_path())
            && !entries
                .iter()
                .any(|entry| entry.file_name() == Some(witness)),
        "{entries:?}"
    );
}

/// [`adopted`] of a config root that holds the zone `home-arpa` at `home.arpa`, with no update
/// rule and with `records` as its `records.zone`, as a first boot takes it.
pub(super) fn adopted_with_zone(records: &str) -> (tempfile::TempDir, Roots) {
    adopted_with_zones(&[("home.arpa", "")], records)
}

/// [`adopted_with_zone`] for each zone of `zones`, by its name and the rest of its `zone.toml`.
pub(super) fn adopted_with_zones(
    zones: &[(&str, &str)],
    records: &str,
) -> (tempfile::TempDir, Roots) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    // A start makes the lock of the state root, and the commands take it with no create.
    drop(crate::cli::tests::owned(&roots.state.path));
    for (name, rest) in zones {
        let zone = roots.config.path.join("zones").join(name.replace('.', "-"));
        std::fs::create_dir_all(&zone).unwrap();
        let meta = format!("name = \"{name}\"\nkind = \"primary\"\n{rest}");
        std::fs::write(zone.join("zone.toml"), meta).unwrap();
        std::fs::write(zone.join("records.zone"), records).unwrap();
    }
    let adopted = ConfigManager::open(&roots)
        .unwrap()
        .adopt(UnixSeconds::new(100))
        .unwrap();
    assert_eq!(
        adopted,
        Some(Revision::new(1)),
        "a first boot takes such a file"
    );
    (dir, roots)
}

/// The words of the refusal of a new text that ends in a backslash that escapes nothing.
pub(super) const DANGLING: &str = "the file ends in a backslash that escapes nothing. Remove it if it was \
                        not meant, or write \"\" for an empty word or \\\\ for a backslash";

/// What the active revision holds at `path`, as text.
pub(super) fn held(roots: &Roots, path: &str) -> Option<String> {
    let manager = open(roots).unwrap();
    running_bytes(&manager, path)
        .unwrap()
        .map(|bytes| String::from_utf8(bytes).unwrap())
}

/// The zone `id` of the name `name`, with a policy and three updates in its journal, as a
/// started server would leave it.
pub(super) fn journaled(roots: &Roots, id: &str, name: &str) {
    let manager = dynamic(roots, id, name);
    for (text, label, last) in [("u1", "a", 1u8), ("u2", "b", 2), ("u3", "c", 3)] {
        one_update(&manager, (id, name), text, label, last);
    }
}

/// The zone `id` of the name `name`, with an update policy and no update. Gives the manager that
/// made it.
pub(super) fn dynamic(roots: &Roots, id: &str, name: &str) -> ConfigManager {
    let live = std::sync::Arc::new(settings::Live::starting());
    let manager = open(roots).unwrap().with_live(live);
    let files = |file: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{file}")),
        content: content.into(),
    };
    manager
        .submit(
            config::Command {
                id: config::CommandId::new(format!("{id}-add-zone")).unwrap(),
                origin: config::ChangeOrigin::Filesystem,
authority: tadoru_core::rights::Authority::Server,
acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    files(
                        "zone.toml",
                        &format!(
                            "name = \"{name}\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\n\
                             from = [\"192.0.2.1\"]\nnames = [\"*.{name}\"]\ntypes = [\"A\"]\n"
                        ),
                    ),
                    files("records.zone", ZONE),
                ]),
            },
            UnixSeconds::new(150),
        )
        .unwrap();
    manager
}

/// The update `text` of the zone `id` of the name `name`, which adds the address 192.0.2.`last` at the
/// `label` of one octet and moves the serial by one.
pub(super) fn one_update(
    manager: &ConfigManager,
    (id, name): (&str, &str),
    text: &str,
    label: &str,
    last: u8,
) {
    let mut wire = Vec::new();
    for label in name.split('.') {
        wire.push(u8::try_from(label.len()).unwrap());
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(&wire);
    bytes.extend_from_slice(&[0, 6, 0, 1, 1]);
    bytes.extend_from_slice(label.as_bytes());
    bytes.extend_from_slice(&wire);
    bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]);
    let update = dns_proto::Update::parse(&bytes).unwrap().into_owned();
    manager
        .zones()
        .submit_update(
            config::Command {
                id: config::CommandId::new(format!("{id}-{text}")).unwrap(),
                origin: config::ChangeOrigin::DynamicUpdate { zone: id.into() },
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ZoneUpdate {
                    zone: zone::ZoneId::new(id).unwrap(),
                    update,
                    sender: zone::Sender::new(
                        std::net::IpAddr::from([192, 0, 2, 1]),
                        zone::Transport::Stream,
                    ),
                    transport: tadoru_core::Transport::Tcp,
                },
            },
            UnixSeconds::new(200),
        )
        .unwrap();
}

/// The header `name` of the request `request`, as the fake server kept it.
pub(super) fn header_of(request: &str, name: &str) -> Option<String> {
    request.lines().find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

/// A journal of three updates for the zone `id` of the name `name`, the last frame damaged.
/// A manager with a live pointer serves the zone, as a started server would.
pub(super) fn damaged_journal(roots: &Roots, id: &str, name: &str) {
    journaled(roots, id, name);
    let journal = roots.state.path.join(format!("zones/{id}/updates.jnl"));
    let mut bytes = std::fs::read(&journal).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&journal, &bytes).unwrap();
}
