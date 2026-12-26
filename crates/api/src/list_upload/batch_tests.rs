//! The tests of the change of an upload. Each snapshot is a `blocking.toml` written out here and
//! read under a `tempfile` config root, each manifest a map written by hand, and each payload and
//! TOML text a literal.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::Duration;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use blocklist::{Action, Exceptions, SourceId};
use config::Payload;
use config::generation::Digests;
use settings::blocking::Blocking;

use super::*;
use crate::list_upload::owner::owner_of;

const SHA_A: [u8; 32] = [7; 32];

fn later() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(20)
}

fn parsed(root: &Path, text: &str) -> Blocking {
    Blocking::from_text(text, &root.join("blocking.toml")).unwrap()
}

fn asked(id: &str, action: Option<Action>) -> Asked {
    Asked {
        source: SourceId::new(id).unwrap(),
        action,
        accept: None,
    }
}

/// The plan of `asked` into `text`, under the config root `root`.
fn plan(root: &Path, text: &str, asked: &Asked) -> Result<Planned, Problem> {
    let blocking = parsed(root, text);
    let owner = owner_of(&blocking, &asked.source).unwrap();
    planned(&blocking, owner, asked, root, later())
}

/// A manifest that holds the place of source `id`, with `digest`.
fn holding(id: &str, digest: [u8; 32]) -> Digests {
    Digests::from([(PathBuf::from(format!("blocklists/{id}.txt")), digest)])
}

fn list(body: &str) -> ListText {
    ListText::new(String::from(body))
}

fn set(value: &str) -> Payload {
    Payload::Set {
        path: PathBuf::from("blocking.toml"),
        setting: String::from("source"),
        value: String::from(value),
    }
}

fn create(id: &str, body: &str) -> Payload {
    Payload::CreateFile {
        path: PathBuf::from(format!("blocklists/{id}.txt")),
        content: String::from(body),
    }
}

fn replace(id: &str, body: &str) -> Payload {
    Payload::ReplaceFile {
        path: PathBuf::from(format!("blocklists/{id}.txt")),
        content: String::from(body),
    }
}

const URL_B: &str = "[[source]]\nid = \"b\"\nurl = \"https://lists.example/b.txt\"\n\n";
const OWN_A: &str = "[[source]]\nid = \"a\"\npath = \"blocklists/a.txt\"\n\n";
/// The entry of `URL_B` as the array of a `Set` writes it: every key that the checked source holds,
/// in the order of their names. The applier writes the keys in the order of the manual.
const ENTRY_B: &str = "{ exceptions = \"source\", format = \"auto\", id = \"b\", subtree = true, \
                       url = \"https://lists.example/b.txt\" }";

/// A new source is the file and the source at the end of the array, with `id` and `path` alone,
/// and `action` only for an allow source.
#[test]
fn a_new_source_is_a_file_and_the_source_at_the_end() {
    let root = tempfile::tempdir().unwrap();
    for (action, entry) in [
        (None, "{ id = \"a\", path = \"blocklists/a.txt\" }"),
        (
            Some(Action::Block),
            "{ id = \"a\", path = \"blocklists/a.txt\" }",
        ),
        (
            Some(Action::Allow),
            "{ action = \"allow\", id = \"a\", path = \"blocklists/a.txt\" }",
        ),
    ] {
        let planned = plan(root.path(), URL_B, &asked("a", action)).unwrap();
        assert_eq!(planned.source().action(), action.unwrap_or(Action::Block));
        let built = planned.batch(list("a.example\n"), &Digests::new());
        assert_eq!(
            built,
            Built {
                batch: Payload::Batch(vec![
                    create("a", "a.example\n"),
                    set(&format!("[{ENTRY_B}, {entry}]")),
                ]),
                created: true,
            },
            "{action:?}"
        );
    }
}

/// A new version of an uploaded list is the file alone, with the source and the limits of the
/// revision. The same text is the same batch, which the applier answers as no change, and a
/// revision that lacks the file makes it.
#[test]
fn a_new_version_is_the_file_alone() {
    let root = tempfile::tempdir().unwrap();
    let text = format!("max_source_bytes = 2000000\n{OWN_A}");
    let blocking = parsed(root.path(), &text);
    for action in [None, Some(Action::Block)] {
        let planned = plan(root.path(), &text, &asked("a", action)).unwrap();
        assert_eq!(planned.source(), &blocking.sources()[0]);
        assert_eq!(planned.limits().bytes, 2_000_000);
        assert_eq!(
            planned
                .clone()
                .batch(list("a.example\n"), &holding("a", SHA_A)),
            Built {
                batch: Payload::Batch(vec![replace("a", "a.example\n")]),
                created: false,
            }
        );
        assert_eq!(
            planned.batch(list("a.example\n"), &Digests::new()).batch,
            Payload::Batch(vec![create("a", "a.example\n")])
        );
    }
    // The control: another action changes the array too.
    let turned = plan(root.path(), &text, &asked("a", Some(Action::Allow))).unwrap();
    let Payload::Batch(members) = turned
        .batch(list("a.example\n"), &holding("a", SHA_A))
        .batch
    else {
        panic!("a batch");
    };
    assert_eq!(members.len(), 2);
}

/// A turn to allow takes `exceptions` out and keeps every other key. The source of the plan is
/// the allow source, with the global scope and other inputs, so the check meets no set of the
/// block source. A turn back to block takes `action` out.
#[test]
fn a_change_to_allow_takes_exceptions_out() {
    let root = tempfile::tempdir().unwrap();
    let text = format!(
        "{URL_B}[[source]]\nid = \"a\"\npath = \"./blocklists/a.txt\"\nsubtree = false\n\
         exceptions = \"global\"\nmin_rules = 5\n"
    );
    let before = parsed(root.path(), &text).sources()[1].clone();
    let planned = plan(root.path(), &text, &asked("a", Some(Action::Allow))).unwrap();
    assert_eq!(planned.source().action(), Action::Allow);
    assert_eq!(planned.source().scope(), Exceptions::Global);
    assert_ne!(planned.source().inputs(), before.inputs());
    assert_eq!(planned.limits().rules, 5);
    let allowed = "{ action = \"allow\", format = \"auto\", id = \"a\", min_rules = 5, \
                   path = \"./blocklists/a.txt\", subtree = false }";
    assert_eq!(
        planned.batch(list("a.example\n"), &holding("a", SHA_A)),
        Built {
            batch: Payload::Batch(vec![
                replace("a", "a.example\n"),
                set(&format!("[{ENTRY_B}, {allowed}]")),
            ]),
            created: false,
        }
    );

    let allow =
        format!("{URL_B}[[source]]\nid = \"a\"\npath = \"blocklists/a.txt\"\naction = \"allow\"\n");
    let planned = plan(root.path(), &allow, &asked("a", Some(Action::Block))).unwrap();
    assert_eq!(planned.source().action(), Action::Block);
    let blocked = "{ format = \"auto\", id = \"a\", path = \"blocklists/a.txt\", subtree = true }";
    assert_eq!(
        planned
            .batch(list("a.example\n"), &holding("a", SHA_A))
            .batch,
        Payload::Batch(vec![
            replace("a", "a.example\n"),
            set(&format!("[{ENTRY_B}, {blocked}]")),
        ])
    );
}

/// A file at the place that no source reads is replaced, with the new source.
#[test]
fn an_orphan_file_is_replaced_with_its_new_source() {
    let root = tempfile::tempdir().unwrap();
    let built = plan(root.path(), URL_B, &asked("a", None))
        .unwrap()
        .batch(list("a.example\n"), &holding("a", SHA_A));
    assert_eq!(
        built,
        Built {
            batch: Payload::Batch(vec![
                replace("a", "a.example\n"),
                set(&format!(
                    "[{ENTRY_B}, {{ id = \"a\", path = \"blocklists/a.txt\" }}]"
                )),
            ]),
            created: true,
        }
    );
}

/// The check of the new file takes a source whose file is not there yet: the config root holds no
/// `blocklists/`. A link on the way is the refusal of the applier, which looks at the same steps,
/// and a directory is not.
#[test]
fn a_link_on_the_way_is_the_refusal_of_the_applier() {
    let root = tempfile::tempdir().unwrap();
    assert!(!root.path().join("blocklists").exists());
    assert!(plan(root.path(), URL_B, &asked("a", None)).is_ok());

    let blocking = parsed(root.path(), URL_B);
    std::fs::create_dir(root.path().join("elsewhere")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("elsewhere", root.path().join("blocklists")).unwrap();
    let owner = owner_of(&blocking, &SourceId::new("a").unwrap()).unwrap();
    let refused = planned(&blocking, owner, &asked("a", None), root.path(), later()).unwrap_err();
    assert_eq!(refused.status, 422);
    assert_eq!(refused.setting.as_deref(), Some("source[1].path"));
    assert_eq!(
        refused.detail,
        "a names blocklists/a.txt, which goes through a symbolic link"
    );

    let other = tempfile::tempdir().unwrap();
    std::fs::create_dir(other.path().join("blocklists")).unwrap();
    assert!(plan(other.path(), URL_B, &asked("a", None)).is_ok());
}

/// A plan that starts past its deadline looks at no step of a path: the link that the check
/// refuses is not met, and the answer is `503 out-of-time`.
#[test]
fn a_plan_past_its_deadline_looks_at_nothing() {
    let root = tempfile::tempdir().unwrap();
    let blocking = parsed(root.path(), URL_B);
    std::fs::create_dir(root.path().join("elsewhere")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("elsewhere", root.path().join("blocklists")).unwrap();
    let owner = owner_of(&blocking, &SourceId::new("a").unwrap()).unwrap();
    let past = tokio::time::Instant::now();
    let refused = planned(&blocking, owner, &asked("a", None), root.path(), past).unwrap_err();
    assert_eq!(refused.status, 503);
    assert_eq!(refused.kind, "/problems/out-of-time");
}

/// The 65th source is the `422` of the applier, before the list is read. The 64th passes.
#[test]
fn a_sixty_fifth_source_is_refused_before_the_list_is_read() {
    let root = tempfile::tempdir().unwrap();
    let urls = |count: usize| -> String {
        (0..count)
            .map(|at| format!("[[source]]\nid = \"u{at}\"\nurl = \"https://lists.example/{at}\"\n"))
            .collect()
    };
    assert!(plan(root.path(), &urls(63), &asked("a", None)).is_ok());
    let refused = plan(root.path(), &urls(64), &asked("a", None)).unwrap_err();
    assert_eq!(refused.status, 422);
    assert_eq!(
        refused.detail,
        "names 65 sources, and this server carries 64"
    );
}

/// A small generator with a fixed seed, so the property runs the same cases each run.
struct Cases(u64);

impl Cases {
    fn below(&mut self, n: u64) -> u64 {
        // xorshift64
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    /// `key = value`, or nothing, as the case says.
    fn maybe(&mut self, key: &str, values: &[&str]) -> String {
        let at = self.below(values.len() as u64 + 1);
        match values.get(at as usize) {
            Some(value) => format!("{key} = {value}\n"),
            None => String::new(),
        }
    }
}

/// The raw entries of `value`, the TOML array of a `Set` of `source`, as JSON to compare.
fn entries_of(value: &str) -> Vec<serde_json::Value> {
    #[derive(serde::Deserialize)]
    struct Sources {
        source: Vec<settings::raw::Source>,
    }
    let read: Sources = toml::from_str(&format!("source = {value}")).unwrap();
    read.source
        .iter()
        .map(|entry| serde_json::to_value(entry).unwrap())
        .collect()
}

/// A random `blocking.toml` of 1 to 12 sources, and the index of one source that reads the place of
/// its upload.
fn random_file(cases: &mut Cases) -> (String, usize) {
    let count = 1 + cases.below(12) as usize;
    let turned = cases.below(count as u64) as usize;
    let mut text = String::new();
    for at in 0..count {
        let origin = match (at == turned, cases.below(3)) {
            (true, _) | (false, 0) => format!("path = \"blocklists/s{at}.txt\""),
            (false, 1) => format!("url = \"https://lists.example/s{at}\""),
            (false, _) => format!("path = \"lists/s{at}.txt\""),
        };
        let allow = cases.below(2) == 0;
        text.push_str(&format!("[[source]]\nid = \"s{at}\"\n{origin}\n"));
        text.push_str(&cases.maybe("subtree", &["true", "false"]));
        text.push_str(&cases.maybe("format", &["\"auto\"", "\"abp\""]));
        text.push_str(&cases.maybe("refresh_hours", &["1", "48"]));
        text.push_str(&cases.maybe("min_rules", &["1", "500"]));
        text.push_str(&cases.maybe("max_invalid_percent", &["0", "100"]));
        text.push_str(&cases.maybe("max_source_bytes", &["1024", "1048576"]));
        text.push_str(&cases.maybe("min_share_percent", &["0", "60"]));
        text.push_str(&cases.maybe("max_compiled_bytes", &["1024", "1048576"]));
        text.push_str(&cases.maybe("max_count_drift_percent", &["0", "100"]));
        match allow {
            true => text.push_str("action = \"allow\"\n"),
            false => text.push_str(&cases.maybe("exceptions", &["\"source\"", "\"global\""])),
        }
    }
    (text, turned)
}

/// The other action of source `at` of `blocking`.
fn other_action(blocking: &Blocking, at: usize) -> Action {
    match blocking.sources()[at].action() {
        Action::Block => Action::Allow,
        Action::Allow => Action::Block,
    }
}

/// Over 300 random files of 1 to 12 sources, a turn of one uploaded source to the other action
/// keeps every other source in its place with every key, and keeps every key of the turned one but
/// `action` and `exceptions`.
#[test]
fn a_change_of_action_keeps_every_other_source() {
    let root = tempfile::tempdir().unwrap();
    let mut cases = Cases(0x0011_0217);
    for case in 0..300 {
        let (text, turned) = random_file(&mut cases);
        let blocking = parsed(root.path(), &text);
        let id = format!("s{turned}");
        let action = other_action(&blocking, turned);
        let planned = plan(root.path(), &text, &asked(&id, Some(action))).unwrap();
        assert_eq!(planned.source().action(), action, "{case}: {text}");
        let Payload::Batch(members) = planned.batch(list("x.example\n"), &Digests::new()).batch
        else {
            panic!("a batch");
        };
        let Some(Payload::Set { value, .. }) = members.get(1) else {
            panic!("{case}: no Set in {members:?}");
        };
        let after = entries_of(value);
        let before: Vec<serde_json::Value> = settings::raw::Blocking::from(&blocking)
            .source
            .unwrap()
            .iter()
            .map(|entry| serde_json::to_value(entry).unwrap())
            .collect();
        assert_eq!(after.len(), before.len(), "{case}");
        for (at, (old, new)) in before.iter().zip(&after).enumerate() {
            if at != turned {
                assert_eq!(old, new, "{case}: source {at} of {text}");
                continue;
            }
            let mut kept = old.clone();
            kept["action"] = match action {
                Action::Allow => serde_json::json!("allow"),
                Action::Block => serde_json::Value::Null,
            };
            if action == Action::Allow {
                kept["exceptions"] = serde_json::Value::Null;
            }
            assert_eq!(&kept, new, "{case}: the turned source of {text}");
        }
    }
}

/// Each batch of an upload lands through the applier as one revision, and the text of
/// `blocking.toml` that it writes is the one a person reads: a new source, a new version, and a
/// turn to allow over `exceptions`.
#[tokio::test]
async fn each_batch_lands_as_one_revision() {
    let (_dir, state, manager, _token) = crate::testing::served();
    let root = manager.roots().config.path.clone();
    let start = config::Command {
        id: config::CommandId::new("test:start").unwrap(),
        origin: tadoru_core::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from("blocking.toml"),
            content: String::from(
                "# our lists\n[[source]]\nid = \"b\"\nurl = \"https://lists.example/b.txt\"\n\
                 exceptions = \"global\"\n",
            ),
        },
    };
    manager.submit(start, UnixSeconds::new(200)).unwrap();
    let upload = |action: Option<Action>, body: &str| {
        let snapshot = state.live.snapshot();
        let base = snapshot.revision;
        let asked = asked("a", action);
        let owner = owner_of(&snapshot.blocking, &asked.source).unwrap();
        let planned = planned(&snapshot.blocking, owner, &asked, &root, later()).unwrap();
        let held = manager.recorded_digests(base).unwrap();
        let built = planned.batch(list(body), &held);
        let identity = super::super::identity::identity_of(&asked, &list(body));
        let command = config::Command {
            id: config::command_id("api", &identity, base),
            origin: tadoru_core::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: built.batch,
        };
        let sent = manager.submit_without_key(command, Some(base), UnixSeconds::new(200));
        match crate::list_upload::landing::applied(
            crate::list_upload::landing::Sent::Unkeyed,
            sent,
            base.value(),
            crate::list_upload::landing::Act::Upload,
            Problem::in_full,
        ) {
            Ok(crate::list_upload::landing::Landed::Applied(applied)) => {
                assert_eq!(applied.revision, base.value() + 1);
                (applied.revision, built.created)
            }
            other => panic!("a revision, and not {other:?}"),
        }
    };
    let text_at = |revision: u64, path: &str| {
        String::from_utf8(
            manager
                .file_of(Revision::new(revision), Path::new(path))
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    };

    let (made, created) = upload(None, "a.example\n");
    assert!(created);
    assert_eq!(text_at(made.value(), "blocklists/a.txt"), "a.example\n");
    assert_eq!(
        text_at(made.value(), "blocking.toml"),
        "# our lists\n[[source]]\nid = \"b\"\nurl = \"https://lists.example/b.txt\"\n\
         exceptions = \"global\"\n\n[[source]]\nid = \"a\"\npath = \"blocklists/a.txt\"\n"
    );

    let (version, created) = upload(None, "b.example\n");
    assert!(!created);
    assert_eq!(text_at(version.value(), "blocklists/a.txt"), "b.example\n");
    assert_eq!(
        text_at(version.value(), "blocking.toml"),
        text_at(made.value(), "blocking.toml")
    );

    let (turned, created) = upload(Some(Action::Allow), "b.example\n");
    assert!(!created);
    assert_eq!(
        text_at(turned.value(), "blocking.toml"),
        "# our lists\n[[source]]\nid = \"b\"\nurl = \"https://lists.example/b.txt\"\n\
         exceptions = \"global\"\n\n[[source]]\nid = \"a\"\npath = \"blocklists/a.txt\"\n\
         action = \"allow\"\n"
    );
}

/// The first random files of the property, each written as a revision, then turned through the
/// applier: every other source of the new revision is the source of the file before, with its
/// limits.
#[tokio::test]
async fn a_change_of_action_through_the_applier_keeps_every_other_source() {
    let (_dir, state, manager, _token) = crate::testing::served();
    let root = manager.roots().config.path.clone();
    let mut cases = Cases(0x0011_0217);
    for case in 0..8 {
        let (text, turned) = random_file(&mut cases);
        let id = config::CommandId::new(format!("test:file-{case}")).unwrap();
        let file = config::Command {
            id,
            origin: tadoru_core::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::ReplaceFile {
                path: PathBuf::from("blocking.toml"),
                content: text.clone(),
            },
        };
        manager.submit(file, UnixSeconds::new(200)).unwrap();
        let before = state.live.snapshot();
        let base = before.revision;
        let action = other_action(&before.blocking, turned);
        let asked = asked(&format!("s{turned}"), Some(action));
        let owner = owner_of(&before.blocking, &asked.source).unwrap();
        let planned = planned(&before.blocking, owner, &asked, &root, later()).unwrap();
        let held = manager.recorded_digests(base).unwrap();
        let built = planned.batch(list("x.example\n"), &held);
        let identity = super::super::identity::identity_of(&asked, &list("x.example\n"));
        let command = config::Command {
            id: config::command_id("api", &identity, base),
            origin: tadoru_core::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: built.batch,
        };
        let sent = manager.submit_without_key(command, Some(base), UnixSeconds::new(200));
        let landed = crate::list_upload::landing::applied(
            crate::list_upload::landing::Sent::Unkeyed,
            sent,
            base.value(),
            crate::list_upload::landing::Act::Upload,
            Problem::in_full,
        );
        assert!(
            matches!(landed, Ok(crate::list_upload::landing::Landed::Applied(_))),
            "{case}: {landed:?} for {text}"
        );
        let after = state.live.snapshot();
        assert_eq!(after.revision, base.value() + 1, "{case}");
        let (old, new) = (before.blocking.sources(), after.blocking.sources());
        assert_eq!(old.len(), new.len(), "{case}");
        for at in (0..old.len()).filter(|at| *at != turned) {
            assert_eq!(old[at], new[at], "{case}: source {at} of {text}");
            assert_eq!(
                before.blocking.limits_for(&old[at]),
                after.blocking.limits_for(&new[at]),
                "{case}: limits of source {at}"
            );
        }
        assert_eq!(new[turned].action(), action, "{case}");
        assert_eq!(new[turned].refresh(), old[turned].refresh(), "{case}");
        assert_eq!(
            after.blocking.limits_for(&new[turned]),
            before.blocking.limits_for(&old[turned]),
            "{case}: limits of the turned source"
        );
    }
}

/// One request names one command, whether its batch makes the list or replaces it: the batch
/// against a manifest without the place is a `CreateFile`, and against one that holds it a
/// `ReplaceFile`, and the identity and its command id are the same literal.
#[test]
fn one_text_is_one_command_whether_it_makes_or_replaces_the_list() {
    let root = tempfile::tempdir().unwrap();
    let request = asked("a", None);
    let text = String::from(URL_B);
    let made = plan(root.path(), &text, &request)
        .unwrap()
        .batch(list("a.example\n"), &Digests::new());
    let replaced = plan(root.path(), &text, &request)
        .unwrap()
        .batch(list("a.example\n"), &holding("a", SHA_A));
    let Payload::Batch(made_members) = &made.batch else {
        panic!("a batch");
    };
    let Payload::Batch(replaced_members) = &replaced.batch else {
        panic!("a batch");
    };
    assert_eq!(made_members[0], create("a", "a.example\n"));
    assert_eq!(replaced_members[0], replace("a", "a.example\n"));
    let identity = super::super::identity::identity_of(&request, &list("a.example\n"));
    let named = config::command_id_for_key("api", "1:k", &identity).to_string();
    // The literal of this build for this request, as `identity_tests.rs` pins the other forms.
    assert_eq!(named, "api:e7730201b59422b5217f4119");
    assert_ne!(made.batch, replaced.batch);
}
