//! `tadoru debug-bundle` of the built binary, with the server running and stopped: what the archive
//! holds, that no text of the operator is in it, and that the command opens no secret, changes no
//! root and writes over no file.

#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use witness::{BINARY, a_zone_at, a_zone_in, command, said, started, stop};

/// A piece of each text of the operator below. None is in the archive, in any case.
const MARKERS: [&str; 9] = [
    "marker",
    "lab.test",
    "lab-test",
    "192.0.2",
    "198.51.100",
    "192.168.77",
    "2001:db8",
    "correct horse",
    "admin",
];

/// A data directory with markers in every configuration file. `node.toml` comes from the start.
fn configured() -> tempfile::TempDir {
    let dir = a_zone_at(1);
    let path = dir.path();
    a_zone_in(
        path,
        "marker-lan",
        "marker-lan.test",
        "query_from = [\"192.168.77.0/24\"]\n",
        1,
    );
    let config = path.join("config");
    for (name, text) in [
        (
            "server.toml",
            "forwarders = [\"tls://a.marker.example (198.51.100.7)\", \"tls://b.marker.example (198.51.100.8)\"]\n\
             # a marker of a comment\n",
        ),
        (
            "blocking.toml",
            "mode = \"nxdomain\"\n[[block]]\nname = \"ads.marker.example\"\nnote = \"a marker\"\n",
        ),
        (
            "clients.toml",
            "[[group]]\nname = \"marker-kids\"\nsources = \"all\"\n\
             [[client]]\nname = \"marker-tv\"\naddresses = [\"192.168.77.20\"]\n\
             group = \"marker-kids\"\n",
        ),
    ] {
        std::fs::write(config.join(name), text).expect("a file of the config root");
    }
    dir
}

/// `configured`, run once with a TSIG key and a secret of the node, and stopped.
fn stopped() -> tempfile::TempDir {
    let dir = configured();
    let (server, _) = started(dir.path(), 1);
    with_secrets(dir.path());
    stop(server);
    dir
}

/// Give the server of `dir` a TSIG key and the password of a PKCS #12 file.
fn with_secrets(dir: &Path) {
    let secret = dir.join("marker.key");
    std::fs::write(&secret, "marker correct horse battery\n").expect("the secret of the key");
    let secret = secret.to_str().expect("a path of text").to_owned();
    let made = command(
        dir,
        &["tsig", "add", "marker-xfr", "--secret-text-file", &secret],
    );
    assert!(made.status.success(), "{}", said(&made));
    let set = Command::new(BINARY)
        .args(["secret", "set", "tls_pkcs12_password", "--data-dir"])
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .stdin(Stdio::from(
            std::fs::File::open(dir.join("marker.key")).expect("the value"),
        ))
        .output()
        .expect("the command runs");
    assert!(set.status.success(), "{}", said(&set));
}

/// Write a report of `dir` to `name` beside its roots.
fn report(dir: &Path, name: &str) -> (PathBuf, Output) {
    let path = dir.join(name);
    let output = command(
        dir,
        &[
            "debug-bundle",
            "--output",
            path.to_str().expect("a path of text"),
        ],
    );
    (path, output)
}

/// The files of the archive at `path` by their names in its folder.
fn unpacked(path: &Path) -> BTreeMap<String, String> {
    let into = tempfile::tempdir().expect("a folder for the archive");
    let done = Command::new("tar")
        .arg("-xzf")
        .arg(path)
        .arg("-C")
        .arg(into.path())
        .status()
        .expect("tar runs");
    assert!(done.success(), "tar reads the archive");
    let mut folders = std::fs::read_dir(into.path()).expect("the folder");
    let folder = folders.next().expect("one folder").expect("an entry");
    assert!(folders.next().is_none(), "one folder");
    let name = folder.file_name().into_string().expect("a name of text");
    assert!(name.starts_with("tadoru-debug-"), "{name}");
    std::fs::read_dir(folder.path())
        .expect("the files")
        .map(|entry| {
            let entry = entry.expect("an entry");
            let text = std::fs::read_to_string(entry.path()).expect("each file is text");
            (entry.file_name().into_string().expect("text"), text)
        })
        .collect()
}

fn parsed(files: &BTreeMap<String, String>, name: &str) -> Value {
    serde_json::from_str(&files[name]).expect("the file is JSON")
}

fn assert_no_marker(text: &str) {
    let lower = text.to_ascii_lowercase();
    for marker in MARKERS {
        assert!(!lower.contains(marker), "{marker} is in {text}");
    }
}

/// The mode, the inode, the two times with their fractions, and the bytes.
type Entry = (u32, u64, [i64; 4], Vec<u8>);

/// Everything under `root`: the kind, the mode, the times and the bytes of each entry by its path.
/// The time of the last read is not here, because a read is what the command does.
fn everything(root: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut found = BTreeMap::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for path in std::fs::read_dir(&folder)
            .expect("a folder")
            .map(|entry| entry.expect("an entry").path())
            .chain([folder.clone()])
        {
            let meta = std::fs::symlink_metadata(&path).expect("an entry");
            if meta.is_dir() && path != folder {
                folders.push(path);
                continue;
            }
            let bytes = if meta.is_file() {
                std::fs::read(&path).expect("a file")
            } else {
                Vec::new()
            };
            let entry = (
                meta.mode(),
                meta.ino(),
                [
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec(),
                ],
                bytes,
            );
            found.insert(path, entry);
        }
    }
    found
}

/// The archive of a running server and of the same server stopped: the files, the words, and no text
/// of the operator. Breaks: a path kept in the manifest, the state named `running` always, a name of
/// a zone kept.
#[test]
fn the_archive_says_what_runs_and_names_nothing() {
    let dir = configured();
    let (server, _) = started(dir.path(), 1);
    with_secrets(dir.path());
    let (live, output) = report(dir.path(), "live.tar.gz");
    assert!(output.status.success(), "{}", said(&output));
    let printed = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(printed.contains("read it before you share it"), "{printed}");
    assert!(printed.contains("  config.json, "), "{printed}");
    stop(server);
    let (still, output) = report(dir.path(), "stopped.tar.gz");
    assert!(output.status.success(), "{}", said(&output));

    for (path, state) in [(&live, "running"), (&still, "stopped")] {
        let mode = std::fs::metadata(path).expect("the archive").permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
        let files = unpacked(path);
        let names: Vec<_> = files.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "README.txt",
                "config.json",
                "manifest.json",
                "versions.json"
            ]
        );
        for text in files.values() {
            assert_no_marker(text);
        }

        let manifest = parsed(&files, "manifest.json");
        assert_eq!(manifest["format"], json!(1));
        assert_eq!(manifest["server"], json!(state));
        assert_eq!(manifest["log_text"], json!(false));
        let missing = [
            "server version",
            "health",
            "counters",
            "log places",
            "revisions",
        ]
        .map(|part| json!({"part": part, "why": "not_in_this_version"}));
        assert_eq!(manifest["missing"], json!(missing));
        for held in manifest["files"].as_array().expect("a list") {
            let text = &files[held["name"].as_str().expect("a name")];
            assert_eq!(held["bytes"], json!(text.len()));
        }

        let versions = parsed(&files, "versions.json");
        assert_eq!(versions["command"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(versions["system"]["os"], std::env::consts::OS);
        assert!(versions["free_bytes"]["state"].as_u64().is_some());

        let config = parsed(&files, "config.json");
        let settings = &config["settings"];
        assert_eq!(settings["from"], json!("running"));
        assert!(settings["revision"].as_u64().is_some(), "{settings}");
        let shown = settings["files"].as_array().expect("a list");
        let kinds: Vec<_> = shown.iter().map(|file| &file["file"]).collect();
        assert_eq!(
            kinds,
            [
                "node.toml",
                "server.toml",
                "blocking.toml",
                "clients.toml",
                "zone.toml",
                "zone.toml"
            ]
        );
        assert!(shown.iter().all(|file| file["read"] == json!("read")));
        assert_eq!(
            shown[1]["settings"]["forwarders"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(shown[2]["settings"]["block"], json!(1));
        let checks = config["config_root"]["files"].as_array().expect("a list");
        assert!(
            checks
                .iter()
                .all(|file| file["same_as_running"] == json!(true) && file["refused"].is_null()),
            "{checks:?}"
        );
        assert_eq!(config["config_root"]["only_in_running"], json!(0));
    }
}

/// With the server stopped, the command changes no root and opens no file but those that hold the
/// configuration. Breaks: a file made in the state root, the lock taken, the keys of TSIG read, an
/// unknown file of the config root read.
#[test]
#[cfg(target_os = "linux")]
fn the_command_changes_no_root_and_opens_no_secret() {
    let dir = stopped();
    let config = dir.path().join("config");
    let state = dir.path().join("state");
    std::fs::write(config.join("marker.pem"), "a marker of a key").expect("a file beside");
    std::fs::write(config.join("zones/lab-test/marker.key"), "a marker").expect("a stray file");
    let before = [everything(&config), everything(&state)];
    let secrets: Vec<_> = before[1]
        .keys()
        .filter(|path| path.starts_with(state.join("secrets")) && path.is_file())
        .collect();
    assert!(secrets.len() >= 2, "the key and the password: {secrets:?}");

    let watch = Opens::of(&[&config, &state]);
    let (path, output) = report(dir.path(), "report.tar.gz");
    assert!(output.status.success(), "{}", said(&output));
    let opened = watch.seen();
    for file in &opened {
        let name = file.file_name().expect("a name").to_string_lossy();
        assert!(
            [
                "current",
                "node.toml",
                "server.toml",
                "blocking.toml",
                "clients.toml",
                "zone.toml"
            ]
            .contains(&&*name)
                || name.ends_with(".zone"),
            "the command opened {}",
            file.display()
        );
    }
    assert!(opened.contains(&config.join("server.toml")), "{opened:?}");
    assert_eq!(before, [everything(&config), everything(&state)]);

    // The watch sees the open of a secret, so its silence above says something.
    let watch = Opens::of(&[&config, &state]);
    std::fs::read(secrets[0]).expect("the secret");
    assert_eq!(watch.seen(), BTreeSet::from([secrets[0].clone()]));

    let files = unpacked(&path);
    let root = &parsed(&files, "config.json")["config_root"];
    assert_eq!(root["not_opened"], json!(1));
    let stray = root["files"]
        .as_array()
        .expect("a list")
        .iter()
        .find(|file| file["read"] == json!("not_opened"))
        .expect("the stray file");
    assert_eq!(stray["file"], json!("stray"));
    assert_eq!(stray["same_as_running"], json!(false));
    for text in files.values() {
        assert_no_marker(text);
    }
}

/// The files opened under some folders since this began.
#[cfg(target_os = "linux")]
struct Opens {
    queue: std::os::fd::OwnedFd,
    folders: BTreeMap<i32, PathBuf>,
}

#[cfg(target_os = "linux")]
impl Opens {
    fn of(roots: &[&Path]) -> Self {
        use rustix::fs::inotify;

        let queue = inotify::init(inotify::CreateFlags::NONBLOCK).expect("a queue of events");
        let mut folders = BTreeMap::new();
        let mut waiting: Vec<_> = roots.iter().map(|root| root.to_path_buf()).collect();
        while let Some(folder) = waiting.pop() {
            for entry in std::fs::read_dir(&folder).expect("a folder") {
                let entry = entry.expect("an entry");
                if entry.file_type().expect("a kind").is_dir() {
                    waiting.push(entry.path());
                }
            }
            let watch = inotify::add_watch(&queue, &folder, inotify::WatchFlags::OPEN)
                .expect("a watch of a folder");
            folders.insert(watch, folder);
        }
        Self { queue, folders }
    }

    /// The files, and not the folders, which a listing opens.
    fn seen(self) -> BTreeSet<PathBuf> {
        use rustix::fs::inotify;

        let mut buffer = [std::mem::MaybeUninit::uninit(); 65_536];
        let mut events = inotify::Reader::new(&self.queue, &mut buffer);
        let mut seen = BTreeSet::new();
        loop {
            match events.next() {
                Ok(event) => {
                    assert!(!event.events().contains(inotify::ReadFlags::QUEUE_OVERFLOW));
                    if event.events().contains(inotify::ReadFlags::ISDIR) {
                        continue;
                    }
                    let name = event.file_name().expect("the name of a file");
                    let name = name.to_str().expect("a name of text");
                    seen.insert(self.folders[&event.wd()].join(name));
                }
                Err(rustix::io::Errno::AGAIN) => return seen,
                Err(error) => panic!("the queue of events: {error}"),
            }
        }
    }
}

/// The command writes over nothing and into no root, and it leaves the file that is there as it is.
/// Break: an open that truncates, a check of the roots left out.
#[test]
fn the_output_is_a_new_file_outside_the_roots() {
    let dir = configured();
    let path = dir.path().join("report.tar.gz");
    std::fs::write(&path, "a file of the operator").expect("a file");
    let (_, output) = report(dir.path(), "report.tar.gz");
    assert!(!output.status.success());
    assert!(
        said(&output).contains("is there already"),
        "{}",
        said(&output)
    );
    assert_eq!(
        std::fs::read(&path).expect("the file"),
        b"a file of the operator"
    );
    std::os::unix::fs::symlink("elsewhere", dir.path().join("link.tar.gz")).expect("a link");
    let (_, output) = report(dir.path(), "link.tar.gz");
    assert!(!output.status.success());
    assert!(!dir.path().join("elsewhere").exists());

    let (inside, output) = report(dir.path(), "config/zones/report.tar.gz");
    assert!(!output.status.success());
    assert!(
        said(&output).contains("a root that the server runs on"),
        "{}",
        said(&output)
    );
    assert!(!inside.exists());
}

/// A server that never started has a config root alone, and a report then holds its files. The state
/// root stays absent. Breaks: the state root made, no settings where no revision runs.
#[test]
fn a_server_that_never_started_has_a_report() {
    let dir = configured();
    std::fs::write(dir.path().join("config/server.toml"), "forwarders = 7\n").expect("a file");
    let (path, output) = report(dir.path(), "report.tar.gz");
    assert!(output.status.success(), "{}", said(&output));
    assert!(!dir.path().join("state").exists());
    let files = unpacked(&path);
    let manifest = parsed(&files, "manifest.json");
    assert_eq!(manifest["server"], json!("stopped"));
    assert_eq!(
        manifest["missing"][0],
        json!({"part": "running configuration", "why": "no_revision"})
    );
    let config = parsed(&files, "config.json");
    assert_eq!(config["settings"]["from"], json!("config_root"));
    assert_eq!(config["settings"]["revision"], json!(null));
    assert_eq!(config["settings"]["files"][0]["read"], json!("absent"));
    assert_eq!(config["settings"]["files"][1]["settings"], json!(null));
    let checks = config["config_root"]["files"].as_array().expect("a list");
    let server = checks
        .iter()
        .find(|file| file["file"] == json!("server.toml"))
        .expect("server.toml");
    assert!(!server["refused"].is_null(), "{server}");
    assert_eq!(server["same_as_running"], json!(null));

    let empty = tempfile::tempdir().expect("a folder");
    let (path, output) = report(empty.path(), "report.tar.gz");
    assert!(!output.status.success());
    assert!(
        said(&output).contains("there is no config root"),
        "{}",
        said(&output)
    );
    assert!(!path.exists());
}

/// A `bootstrap.toml` that does not read can be the bug, so it stops no report, and the lines of the
/// command are where its text shows. Break: the command stops there.
#[test]
fn a_damaged_bootstrap_stops_no_report() {
    let dir = configured();
    std::fs::write(dir.path().join("config/bootstrap.toml"), "marker = [\n").expect("a file");
    let (path, output) = report(dir.path(), "report.tar.gz");
    assert!(output.status.success(), "{}", said(&output));
    assert!(
        said(&output).contains("bootstrap.toml"),
        "{}",
        said(&output)
    );
    for text in unpacked(&path).values() {
        assert_no_marker(text);
    }
}

/// With no path, the archive goes to the current directory under a name with the time.
#[test]
fn the_archive_has_a_name_of_its_own() {
    let dir = configured();
    let into = tempfile::tempdir().expect("a folder");
    let output = Command::new(BINARY)
        .args(["debug-bundle", "--data-dir"])
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(dir.path().join("run"))
        .current_dir(into.path())
        .output()
        .expect("the command runs");
    assert!(output.status.success(), "{}", said(&output));
    let made: Vec<_> = std::fs::read_dir(into.path())
        .expect("the folder")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("text")
        })
        .collect();
    assert_eq!(made.len(), 1);
    assert!(
        made[0].starts_with("tadoru-debug-") && made[0].ends_with(".tar.gz"),
        "{made:?}"
    );
}

/// The running revision is judged as the start judges it, and the config root as a change. A
/// forwarder under `onion` with addresses is served with a warning, and no change takes it. The
/// warning names the host, and no stream of the command shows it. Break: one judge for both.
#[test]
fn a_running_revision_shows_what_no_change_is_taken_for() {
    let dir = stopped();
    let revision = witness::revision(dir.path());
    let running = dir
        .path()
        .join("state/generations")
        .join(revision.trim())
        .join("server.toml");
    assert!(running.exists(), "{}", running.display());
    let text = "forwarders = [\"tls://marker.onion (198.51.100.7)\"]\n";
    for file in [running, dir.path().join("config/server.toml")] {
        std::fs::write(file, text).expect("server.toml");
    }
    let (path, output) = report(dir.path(), "report.tar.gz");
    assert!(output.status.success(), "{}", said(&output));
    assert_no_marker(&said(&output));
    let config = parsed(&unpacked(&path), "config.json");
    assert_no_marker(&config.to_string());
    let shown = &config["settings"]["files"][1];
    assert_eq!(shown["file"], json!("server.toml"));
    assert!(shown["settings"]["forwarders"].is_array(), "{shown}");
    let checks = config["config_root"]["files"].as_array().expect("a list");
    let server = checks
        .iter()
        .find(|file| file["file"] == json!("server.toml"))
        .expect("server.toml");
    assert_eq!(server["refused"]["setting"], json!("forwarders[0]"));
    assert_eq!(server["same_as_running"], json!(true));
}

/// Another user is refused before the command reads a root or makes the file. `/` is the state root
/// of root here, so the test says nothing where root runs it. Break: the owner not looked at.
#[test]
fn another_user_has_no_report() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = configured();
    let path = dir.path().join("report.tar.gz");
    let output = Command::new(BINARY)
        .args(["debug-bundle", "--state-dir", "/", "--config-dir"])
        .arg(dir.path().join("config"))
        .arg("--output")
        .arg(&path)
        .output()
        .expect("the command runs");
    assert!(!output.status.success());
    assert!(
        said(&output).contains("belongs to the user 0"),
        "{}",
        said(&output)
    );
    assert!(!path.exists());
}
