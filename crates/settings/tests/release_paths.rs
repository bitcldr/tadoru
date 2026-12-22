//! The paths of production code that cross the test hooks of `settings`, in a build of the crate
//! with neither `cfg(test)` nor debug assertions, where each hook is its fallback. CI runs it as
//! `cargo test --release -p settings --test release_paths`, with the feature `test-support` off
//! and on: a test of the crate itself builds it with `cfg(test)` and runs the real hooks. Each
//! test takes an ordinary path through one module `hooks` and checks the ordinary result, so a
//! fallback that turns a hook on fails it.

#![cfg(not(debug_assertions))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use settings::clients::Checked;
use settings::file_set::{FileSet, Scope};
use settings::{Blocking, Live, Node, Server, Snapshot};
use tadoru_core::Revision;

/// A snapshot of `revision` with every file at its default.
fn snapshot(revision: u64) -> Snapshot {
    Snapshot::new(
        Revision::new(revision),
        Node::default(),
        Server::default(),
        Blocking::default(),
        Checked::default(),
        BTreeMap::new(),
        Arc::default(),
    )
}

/// A list of proxies that trusts a whole family is refused in the generation that runs, in each of
/// the three settings that hold such a list.
/// Break: a fallback `whole_family_unchecked` of `node` that gives `true` lets each list through.
#[test]
fn a_list_that_trusts_a_whole_family_is_refused() {
    for setting in ["api_trust", "http_trust", "proxy_protocol_from"] {
        let text = format!("{setting} = [\"0.0.0.0/0\"]");
        let raw: settings::raw::Node = toml::from_str(&text).unwrap();
        let error = Node::validate(raw, Path::new("node.toml")).expect_err(&text);
        assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
    }
}

/// The path of a source that names no file is refused in the generation that runs, and a rollback
/// to a generation whose source path the walk skips, or names a file of the set in another case,
/// is refused.
/// Break: a fallback `skipped_paths_taken` of `blocking` that gives `true` takes the path and lets
/// each rollback through.
#[test]
fn a_source_path_that_the_walk_skips_is_refused() {
    let text = "[[source]]\nid = \"one\"\npath = \".\"\n";
    let error = Blocking::from_text(text, Path::new("/etc/tadoru/blocking.toml"))
        .expect_err("a path of the config root alone");
    assert!(
        error
            .to_string()
            .contains("names no file, only the config root"),
        "{error}"
    );
    let set = |blocking: &str, lists: &[&str]| -> FileSet {
        let mut files = FileSet::new();
        files.insert(
            PathBuf::from("blocking.toml"),
            (blocking.as_bytes().to_vec(), Scope::Shared),
        );
        for name in lists {
            files.insert(PathBuf::from(name), (Vec::new(), Scope::Shared));
        }
        files
    };
    let skipped = set("[[source]]\nid = \"one\"\npath = \"home.tmp\"\n", &[]);
    assert!(settings::blocking::rollback_refusal(&skipped, Revision::new(3)).is_some());
    let alias = set("[[source]]\nid = \"one\"\npath = \"a.txt\"\n", &["A.TXT"]);
    assert!(settings::blocking::rollback_refusal(&alias, Revision::new(3)).is_some());
}

/// A listed forwarder under `onion` is refused in a new generation, and passes in one of the
/// history.
/// Break: a fallback `older_build` of `cross_file::routes` that gives `true` lets the first through.
#[test]
fn a_listed_onion_forwarder_is_refused_in_a_new_generation() {
    let root = Path::new("generations/3");
    let onion = [(
        "server.toml",
        "forwarders = [\"tls://resolver.onion (192.0.2.1)\"]\n",
    )];
    let error = settings::check_set(root, &onion).expect_err("a listed onion entry");
    assert_eq!(error.setting.as_deref(), Some("forwarders[0]"));
    settings::check_set_of_history(root, &onion).unwrap();
}

/// A publish activates the snapshot once, stores it, and a second one does the same: no step of a
/// test runs before the activation or after the store.
/// Break: a fallback `before_activate` or `after_store` of `live` that panics fails the publish.
#[test]
fn a_publish_runs_no_step_of_a_test() {
    let live = Live::starting();
    for revision in [1, 2] {
        let mut activated = Vec::new();
        live.publish_after(snapshot(revision), |snapshot| {
            activated.push(snapshot.revision);
        });
        assert_eq!(activated, [revision]);
        assert_eq!(live.load().revision, revision);
    }
}
