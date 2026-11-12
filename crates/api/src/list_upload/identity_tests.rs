//! The tests of the identity of an upload. Each digest is the one that `sha256sum` gives, and each
//! command id is the literal of this build, so a change of the encoding fails here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use blocklist::{Action, Checksum, SourceId};

use super::*;

/// `sha256sum` of `a.example\n`.
const A_SHA256: &str = "2f12e4454293b6e04d2e50ed2620c003be8942f7a3adc5f0d6930b3385b70368";

fn asked(id: &str, action: Option<Action>, accept: Option<Checksum>) -> Asked {
    Asked {
        source: SourceId::new(id).unwrap(),
        action,
        accept,
    }
}

fn text(body: &str) -> ListText {
    ListText::new(String::from(body))
}

/// The command id of `identity` under the key `k` of the caller `1`.
fn command(identity: &config::Payload) -> String {
    config::command_id_for_key("api", "1:k", identity).to_string()
}

#[test]
fn the_digest_is_the_sha256_of_the_text() {
    let read = text("a.example\n");
    let hex: String = read.digest().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, A_SHA256);
    assert_eq!(read.text().as_str(), "a.example\n");
}

#[test]
fn into_content_gives_the_text_back_alone_or_shared() {
    assert_eq!(text("a.example\n").into_content(), "a.example\n");
    let read = text("b.example\n");
    let held = Arc::clone(read.text());
    assert_eq!(read.into_content(), "b.example\n");
    assert_eq!(held.as_str(), "b.example\n");
}

#[test]
fn the_identity_names_the_place_the_digest_the_action_and_the_accept() {
    let accept = Checksum::parse(&"ab".repeat(32)).unwrap();
    let identity = identity_of(
        &asked("home", Some(Action::Allow), Some(accept)),
        &text("a.example\n"),
    );
    assert_eq!(
        identity,
        config::Payload::Batch(vec![
            config::Payload::ReplaceFile {
                path: PathBuf::from("blocklists/home.txt"),
                content: format!("sha256:{A_SHA256}"),
            },
            config::Payload::Set {
                path: PathBuf::from("blocking.toml"),
                setting: String::from("action"),
                value: String::from("\"allow\""),
            },
            config::Payload::Set {
                path: PathBuf::from("blocklists/home.txt"),
                setting: String::from("accept"),
                value: format!("\"{}\"", "ab".repeat(32)),
            },
        ])
    );
    // With neither, the list file alone.
    assert_eq!(
        identity_of(&asked("home", None, None), &text("a.example\n")),
        config::Payload::Batch(vec![config::Payload::ReplaceFile {
            path: PathBuf::from("blocklists/home.txt"),
            content: format!("sha256:{A_SHA256}"),
        }])
    );
}

/// Each form of a request is its own command, pinned to the literal id of this build: a later
/// change of the encoding turns a keyed retry across an upgrade into a new command, so it fails
/// here first.
#[test]
fn each_part_of_the_request_is_another_command() {
    let accept = Checksum::parse(&"ab".repeat(32)).unwrap();
    let a = text("a.example\n");
    let forms = [
        (asked("home", None, None), "api:bd1bc3c420b2e26a3d055e7b"),
        (
            asked("home", Some(Action::Block), None),
            "api:7e516bac6e8c1dfd9f2a4872",
        ),
        (
            asked("home", Some(Action::Allow), None),
            "api:9e3976efa510b8944ffb6b82",
        ),
        (
            asked("home", None, Some(accept)),
            "api:e724bc7a8b301a209a1960cd",
        ),
        (asked("work", None, None), "api:ea594616bab4b0e01a20f96b"),
    ];
    let mut seen = BTreeMap::new();
    for (form, literal) in &forms {
        let id = command(&identity_of(form, &a));
        assert_eq!(&id, literal, "{form:?}");
        assert!(seen.insert(id, form.clone()).is_none(), "{form:?}");
    }
    let other = command(&identity_of(
        &asked("home", None, None),
        &text("b.example\n"),
    ));
    assert!(!seen.contains_key(&other));
}

/// Every request of four ids, four texts, three actions and three accepts names its own command,
/// and the same request again names the same one (review UP-P-005).
#[test]
fn distinct_requests_name_distinct_commands() {
    let actions = [None, Some(Action::Block), Some(Action::Allow)];
    let accepts = [None, Some("01".repeat(32)), Some("02".repeat(32))];
    let mut seen = BTreeMap::new();
    for id in ["s0", "s1", "s2", "s3"] {
        for body in [
            "n0.example\n",
            "n1.example\n",
            "n2.example\n",
            "n3.example\n",
        ] {
            for action in actions {
                for accept in &accepts {
                    let request = asked(
                        id,
                        action,
                        accept.as_deref().map(|hex| Checksum::parse(hex).unwrap()),
                    );
                    let named = command(&identity_of(&request, &text(body)));
                    assert_eq!(named, command(&identity_of(&request, &text(body))));
                    let before = seen.insert(named, (id, body, action, accept.clone()));
                    assert!(before.is_none(), "{before:?} and {request:?}");
                }
            }
        }
    }
    assert_eq!(seen.len(), 144);
}

/// The checksum of a text is its blake3, the form of `last_attempt.refused`: the literal of
/// `names("a", 0..99)` that the tests of the check hold too.
#[test]
fn the_checksum_is_the_blake3_of_the_text() {
    let names: String = (0..99).map(|at| format!("a{at}.example.com\n")).collect();
    assert_eq!(
        text(&names).checksum().to_string(),
        "9654ea8ced00e545926e961405f60214c4f3fcdc04d1439a6a6e28829337fb65"
    );
}
