//! The exit tests of allow and block lists, through the built binary and its routes (task 29 of
//! `11-console-parity/02-allow-and-block-lists.md`). An uploaded list blocks its names after the
//! pass of its revision. An allow source over a block source answers its name normally, for the
//! groups that use it. A backup carries an uploaded list, and a restore onto a fresh root serves it
//! with no network. The way back of "A downgrade" is in `downgrade.rs`, with the older builds.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod lists;

use std::path::Path;

use lists::*;

/// The names of the uploaded list.
const LIST: &str = "ads.example.com\ntracker.example.com\nanalytics.example.org\n";

/// An upload, then a query for each of its names: each answers normally before the upload, and is
/// blocked after the pass that its revision wakes. `GET /api/blocking/sources` then names the
/// source as uploaded, blocking and serving the three rules, and the list reads back as it was
/// sent. A second list, written by hand, serves from the start, so the lists are tested before the
/// upload too. Break: the upload with `action=allow`, whose names are then never blocked.
#[test]
fn an_uploaded_list_blocks_its_names_after_the_pass_of_its_revision() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let node = Node::new(dir.path(), &upstream());
    node.write(
        "blocking.toml",
        "[[source]]\nid = \"other\"\npath = \"blocklists/other.txt\"\n",
    );
    node.write("blocklists/other.txt", "other.example.net\n");
    node.add_account();
    let mut server = node.start(Path::new(NEW), 1);
    server.until("the hand-written list blocked", || {
        blocked(&node.listen, "other.example.net")
    });
    for name in LIST.lines() {
        assert_eq!(
            address_of(&node.listen, name),
            Some(UPSTREAM),
            "{name} before the upload"
        );
    }
    let session = node.session();
    assert_eq!(session.source("home"), None);
    let before = running(&node.state());

    let answer = json(&session.upload("home", "", LIST.as_bytes()));
    assert_eq!(answer["source"], "home", "{answer}");
    assert_eq!(answer["created"], true, "{answer}");
    assert_eq!(answer["counts"]["candidates"], 3, "{answer}");
    let revision = answer["revision"].as_u64().expect("a revision");
    assert!(revision > before, "{answer}");
    assert_eq!(running(&node.state()), revision);

    server.until("the uploaded list blocked", || {
        LIST.lines().all(|name| blocked(&node.listen, name))
    });
    assert!(blocked(&node.listen, "other.example.net"));
    let row = session.source("home").expect("the uploaded source");
    assert_eq!(row["uploaded"], true, "{row}");
    assert_eq!(row["action"], "block", "{row}");
    assert_eq!(row["state"], "ok", "{row}");
    assert_eq!(row["origin"], "blocklists/home.txt", "{row}");
    assert_eq!(row["serving"]["rules"], 3, "{row}");
    let (status, head, body) = session.send("GET", "/api/blocking/sources/home/list", None, b"");
    assert_eq!(status, 200, "{head}\n{body}");
    assert_eq!(body, LIST);
    server.stop();
}

/// An allow source over a block source (`02-allow-and-block-lists.md`, "An allow source"): the
/// block list holds `ads.example.com` and `tracker.example.com`, and an upload with
/// `action=allow` holds `ads.example.com`. After the pass of its revision, the group `default`,
/// which uses every source, gets the answer of the upstream for `ads.example.com`, and still the
/// blocked answer for `tracker.example.com`. On Linux, a client at 127.0.0.2 in a group that uses
/// the block source alone still gets the blocked answer for `ads.example.com`. The row of the
/// source says that it allows and serves. Break: `Source::scope` of `crates/config` gives an allow
/// source the scope of its `exceptions`, so its rules cancel no block of the other list.
#[test]
fn an_allow_source_over_a_block_source_answers_its_name_normally() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let node = Node::new(dir.path(), &upstream());
    node.write(
        "blocking.toml",
        "[[source]]\nid = \"ads\"\npath = \"blocklists/ads.txt\"\n",
    );
    node.write(
        "blocklists/ads.txt",
        "ads.example.com\ntracker.example.com\n",
    );
    // Every address of 127.0.0.0/8 binds on Linux alone, so the second client is there alone.
    let second = cfg!(target_os = "linux");
    if second {
        node.write(
            "clients.toml",
            "[[group]]\nname = \"strict\"\nsources = [\"ads\"]\n\n\
             [[client]]\nname = \"second\"\naddresses = [\"127.0.0.2\"]\ngroup = \"strict\"\n",
        );
    }
    node.add_account();
    let mut server = node.start(Path::new(NEW), 1);
    server.until("the block list blocked", || {
        blocked(&node.listen, "ads.example.com")
    });
    if second {
        assert_eq!(
            address_from("127.0.0.2", &node.listen, "ads.example.com"),
            Some(ZERO)
        );
    }
    let session = node.session();

    let answer = json(&session.upload("fixes", "?action=allow", b"ads.example.com\n"));
    assert_eq!(answer["created"], true, "{answer}");
    server.until(
        "the allow source answered the name normally",
        || match address_of(&node.listen, "ads.example.com") {
            Some(UPSTREAM) => true,
            Some(ZERO) | None => false,
            Some(other) => panic!("ads.example.com got {other:?}"),
        },
    );
    assert!(blocked(&node.listen, "tracker.example.com"));
    if second {
        assert_eq!(
            address_from("127.0.0.2", &node.listen, "ads.example.com"),
            Some(ZERO),
            "the group of the block source alone"
        );
    }
    let row = session.source("fixes").expect("the allow source");
    assert_eq!(row["action"], "allow", "{row}");
    assert_eq!(row["state"], "ok", "{row}");
    assert_eq!(row["serving"]["rules"], 1, "{row}");
    server.stop();
}

/// The backup boundary (`02-allow-and-block-lists.md`, "The backup boundary"): an archive of a
/// node with an uploaded list carries the file in the generation that runs, and leaves out the
/// compiled set that the state root holds. A restore onto a fresh data directory writes the file
/// into its config root, and the server there blocks the names of the list from its first pass.
/// The forwarder of the node answers nothing, so no answer comes from the network, and the fresh
/// state root holds no compiled set before the start. Break: a backup that skips each file under
/// `blocklists/` of a generation.
#[test]
fn a_restore_onto_a_fresh_root_serves_an_uploaded_list_with_no_network() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    // A port that this process leases and nothing binds: a query to it gets no answer.
    let nowhere = format!("127.0.0.1:{}", common::port());
    let node = Node::new(&dir.path().join("first"), &nowhere);
    node.add_account();
    let mut server = node.start(Path::new(NEW), 1);
    assert_eq!(address_of(&node.listen, "ads.example.com"), None);
    let session = node.session();
    let revision = revision_of(&session.upload("home", "", LIST.as_bytes()));
    server.until("the uploaded list blocked", || {
        LIST.lines().all(|name| blocked(&node.listen, name))
    });
    server.stop();
    assert!(
        node.state().join("blocklists/home.bin").is_file(),
        "the compiled set of the list"
    );

    let archive = dir.path().join("backup.tar.gz");
    let backed = node.run(
        Path::new(NEW),
        &["backup", "--output", archive.to_str().expect("a path")],
    );
    assert!(backed.status.success(), "{}", said(&backed));
    let staged = state::backup::stage(&archive, env!("CARGO_PKG_VERSION"), None)
        .expect("the archive stages");
    assert_eq!(staged.manifest.revision, revision);
    let paths: Vec<&Path> = staged
        .manifest
        .entries
        .iter()
        .map(|entry| entry.path.as_path())
        .collect();
    let file = format!("generations/{revision}/blocklists/home.txt");
    assert!(paths.contains(&Path::new(&file)), "{paths:?}");
    assert_eq!(
        std::fs::read(staged.directory.path().join("state").join(&file)).expect("the staged list"),
        LIST.as_bytes()
    );
    assert!(
        !paths.iter().any(|path| path.starts_with("blocklists")),
        "a compiled set in the archive: {paths:?}"
    );

    let fresh = Node::at(&dir.path().join("fresh"), &node.listen);
    let restored = fresh.run(
        Path::new(NEW),
        &["restore", archive.to_str().expect("a path"), "--yes"],
    );
    assert!(restored.status.success(), "{}", said(&restored));
    // The restore makes a revision of its own, whose generation holds the list file.
    let current = running(&fresh.state());
    assert_eq!(
        std::fs::read_to_string(
            fresh
                .state()
                .join(format!("generations/{current}/blocklists/home.txt"))
        )
        .expect("the list in the generation that runs"),
        LIST
    );
    assert_eq!(
        std::fs::read_to_string(fresh.config().join("blocklists/home.txt"))
            .expect("the list in the config root"),
        LIST
    );
    assert!(!fresh.state().join("blocklists/home.bin").exists());
    let mut server = fresh.start(Path::new(NEW), 1);
    server.until("the restored list blocked", || {
        LIST.lines().all(|name| blocked(&fresh.listen, name))
    });
    assert_eq!(address_of(&fresh.listen, "other.example.net"), None);
    server.stop();
}
