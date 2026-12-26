//! What the row of a change keeps of its values, and which changes have none.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value as Json, json};
use std::path::PathBuf;
use tadoru_core::{CommandState, Revision, UnixSeconds};

use super::super::tests::{ZONE_META, ZONE_RECORDS, command, id, manager, replace, roots_of};
use super::super::{CRASH_BEFORE, ConfigManager, CrashBefore, Payload};

/// Apply `payload` as the command `name` at `now`.
fn applied(manager: &ConfigManager, name: &str, payload: Payload, now: i64) {
    manager
        .submit(command(name, payload), UnixSeconds::new(now))
        .unwrap();
}

/// A manager whose revision 1 sets `max_retries` to 3.
fn one_revision() -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = manager();
    applied(
        &manager,
        "c1",
        replace("server.toml", "max_retries = 3\n"),
        100,
    );
    (dir, manager)
}

/// The row of the command `name` in the table, whatever its state.
fn stored(manager: &ConfigManager, name: &str) -> Option<Json> {
    let connection = manager.control.lock_for_tests();
    let mut query = connection
        .prepare("SELECT content FROM command_values WHERE command = ?1")
        .unwrap();
    let mut rows = query.query([id(name).as_str()]).unwrap();
    let text: String = rows.next().unwrap()?.get(0).unwrap();
    Some(serde_json::from_str(&text).unwrap())
}

/// The files of a change that applied, as the reader gives them.
fn files(manager: &ConfigManager, name: &str) -> Json {
    let text = manager.control.values_of(&id(name)).unwrap().unwrap();
    serde_json::from_str::<Json>(&text).unwrap()["files"].clone()
}

fn retries(before: Json, after: Json) -> Json {
    json!([{"file": "server.toml", "values": {"settings": [
        {"setting": "max_retries", "value": {"before": before, "after": after}}
    ]}}])
}

/// Each kind of change has its values: the one that made the first revision has no side before, a
/// `Set`, and a rollback. Break: read the side before from the wrong revision.
#[test]
fn a_change_keeps_its_values() {
    let (_dir, manager) = one_revision();
    let first = files(&manager, "c1");
    let server = first.as_array().unwrap().iter();
    let server = server
        .filter(|file| file["file"] == "server.toml")
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(Json::from(server), retries(Json::Null, json!(3)));
    let set = Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
        value: "4".into(),
    };
    applied(&manager, "c2", set, 110);
    assert_eq!(files(&manager, "c2"), retries(json!(3), json!(4)));
    let back = Payload::Rollback {
        to: Revision::new(1),
    };
    applied(&manager, "c3", back, 120);
    assert_eq!(files(&manager, "c3"), retries(json!(4), json!(3)));
}

/// The files of a new zone and of one that goes: the settings by value, and the records as a count of
/// lines and never their text. Break: skip a file that one side alone has.
#[test]
fn a_zone_keeps_its_settings_and_a_count_of_its_lines() {
    let (_dir, manager) = one_revision();
    let paths = [
        "zones/example-test/records.zone",
        "zones/example-test/zone.toml",
    ];
    let make = |path: &str, content: &str| Payload::CreateFile {
        path: PathBuf::from(path),
        content: content.into(),
    };
    let made = vec![make(paths[0], ZONE_RECORDS), make(paths[1], ZONE_META)];
    applied(&manager, "made", Payload::Batch(made), 110);
    let kept = files(&manager, "made");
    let lines = ZONE_RECORDS.lines().count();
    assert_eq!(
        kept[0],
        json!({"file": paths[0], "lines": {"added": lines, "removed": 0}})
    );
    assert_eq!(kept[1]["file"], paths[1]);
    assert!(kept[1]["values"]["settings"].as_array().unwrap().len() > 1);
    let gone = paths.map(|path| Payload::DeleteFile {
        path: PathBuf::from(path),
    });
    applied(&manager, "gone", Payload::Batch(gone.into()), 120);
    assert_eq!(
        files(&manager, "gone")[0],
        json!({"file": paths[0], "lines": {"added": 0, "removed": lines}})
    );
}

/// A private text of a change that applied is not on the disk of the row, and its safe part is.
/// Break: write the text of the settings.
#[test]
fn a_private_text_stays_out() {
    let (_dir, manager) = one_revision();
    let text = "max_retries = 3\n[[forward]]\nsuffix = \"lan.example\"\nto = [\"192.0.2.1\"]\n\
                dnssec = \"insecure\"\nnote = \"m5rk\"\n";
    applied(&manager, "c2", replace("server.toml", text), 110);
    let kept = stored(&manager, "c2").unwrap().to_string();
    assert!(!kept.contains("m5rk"), "{kept}");
    assert!(kept.contains("lan.example"), "{kept}");
    assert!(kept.contains("\"hidden\":true"), "{kept}");
}

/// A refused change, a dry run and a change whose request is withheld leave no row. Break: write the
/// values beside the names of a refusal, or leave out the look at `withheld`.
#[test]
fn some_changes_keep_no_values() {
    let (_dir, manager) = one_revision();
    let refused = manager.submit(
        command("big", replace("server.toml", "max_retries = 900\n")),
        UnixSeconds::new(110),
    );
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(stored(&manager, "big"), None);

    let check = command("check", replace("server.toml", "max_retries = 5\n"));
    let checked = manager.check(&check, false, UnixSeconds::new(115));
    assert!(checked.outcome.is_ok());
    assert_eq!(stored(&manager, "check"), None);

    let withheld = crate::WithheldRows::enter();
    applied(
        &manager,
        "quiet",
        replace("server.toml", "max_retries = 5\n"),
        120,
    );
    drop(withheld);
    assert_eq!(stored(&manager, "quiet"), None);
}

/// A running file that does not match its record is `unread` and not absent, and the rollback out of
/// it applies. Break: read such a side as an empty one.
#[test]
fn a_side_that_does_not_read_says_so() {
    let (_dir, manager) = one_revision();
    applied(
        &manager,
        "c2",
        replace("server.toml", "max_retries = 4\n"),
        110,
    );
    let running = manager
        .generations
        .directory(Revision::new(2))
        .join("server.toml");
    std::fs::remove_file(&running).unwrap();
    std::fs::write(&running, "max_retries = 9\n").unwrap();
    let back = Payload::Rollback {
        to: Revision::new(1),
    };
    applied(&manager, "over", back, 120);
    assert_eq!(
        files(&manager, "over"),
        json!([{"file": "server.toml", "unread": true}])
    );
}

/// A write of the values that fails stops no change. Break: give the error back.
#[cfg(debug_assertions)]
#[test]
fn a_failed_write_of_the_values_does_not_fail_the_change() {
    let (_dir, manager) = one_revision();
    manager
        .control
        .lock_for_tests()
        .execute_batch(
            "CREATE TRIGGER no_values BEFORE INSERT ON command_values
             BEGIN SELECT RAISE(ABORT, 'a test refuses the write'); END;",
        )
        .unwrap();
    applied(
        &manager,
        "c2",
        replace("server.toml", "max_retries = 5\n"),
        110,
    );
    assert_eq!(manager.control.values_of(&id("c2")).unwrap(), None);
}

/// A crash after the values and before the stage leaves a change that the next start writes off, with
/// no value on the disk. From the stage on the start finishes the change, and it has them. Break:
/// write the values after the stage.
#[test]
fn a_crash_leaves_values_for_a_change_that_applies_alone() {
    for (at, applies) in [
        (CrashBefore::Stage, false),
        (CrashBefore::Mark, false),
        (CrashBefore::Rows, true),
        (CrashBefore::Flip, true),
        (CrashBefore::UnmovedWarning, true),
    ] {
        let (dir, manager) = one_revision();
        CRASH_BEFORE.with(|crash| crash.set(Some(at)));
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.submit(
                command("c2", replace("server.toml", "max_retries = 5\n")),
                UnixSeconds::new(110),
            )
        }));
        CRASH_BEFORE.with(|crash| crash.set(None));
        assert!(crashed.is_err(), "the crash came");
        assert_eq!(
            manager.control.values_of(&id("c2")).unwrap(),
            None,
            "{at:?}"
        );
        assert!(stored(&manager, "c2").is_some(), "{at:?}");
        drop(manager);
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        manager.recover(UnixSeconds::new(200)).unwrap();
        let state = manager.control.get(&id("c2")).unwrap().unwrap().state;
        if applies {
            assert_eq!(state, CommandState::Activated, "{at:?}");
            assert_eq!(files(&manager, "c2"), retries(json!(3), json!(5)));
        } else {
            assert_eq!(state, CommandState::Failed, "{at:?}");
            assert_eq!(stored(&manager, "c2"), None, "{at:?}");
        }
    }
}

/// A file whose values do not fit is named, and the next file has its values, at each size near the
/// bound. Break: charge a file for its values and then leave the file out.
#[test]
fn a_file_at_the_bound_does_not_push_out_the_next_one() {
    let (_dir, manager) = one_revision();
    let mut whole = [false; 2];
    let mut text: String = (0..2_600)
        .map(|at| format!("[[block]]\nname = \"n{at:04}.test\"\n"))
        .collect();
    for at in 2_600..2_800 {
        text.push_str(&format!("[[block]]\nname = \"n{at:04}.test\"\n"));
        let files = [
            ("blocking.toml", text.as_str()),
            ("server.toml", "max_retries = 4\n"),
        ]
        .map(|(path, text)| {
            let path = PathBuf::from(path);
            let scope = super::super::scope_of(&path);
            (path, (text.as_bytes().to_vec(), scope))
        });
        let kept = manager.kept_changes(Some(Revision::new(1)), &files.into(), None);
        let kept: Json = serde_json::from_str(&kept.into_text(state::MAX_VALUES_BYTES)).unwrap();
        let files = kept["files"].as_array().unwrap();
        assert_eq!(files[0]["file"], "blocking.toml", "{at}");
        let left_out = files[0]["too_large"] == true;
        if left_out {
            // The files that revision 1 alone has stand between the two.
            let mut next = files.clone();
            next.retain(|file| file["file"] == "server.toml");
            let next = Json::from(next);
            assert_eq!(next, retries(json!(3), json!(4)), "{at}");
        }
        whole[usize::from(left_out)] = true;
    }
    assert_eq!(
        whole, [true; 2],
        "the sizes stand on both sides of the bound"
    );
}

/// A file of the revision before that grew on the disk is no side of a change. Break: take what the
/// disk holds with no look at the record.
#[test]
fn a_file_that_grew_is_no_side() {
    let (_dir, manager) = one_revision();
    let generation = manager
        .recorded_generation(Revision::new(1))
        .unwrap()
        .unwrap();
    let source = manager.generations.directory(Revision::new(1));
    let entry = generation
        .manifest
        .iter()
        .find(|entry| entry.path == *"server.toml")
        .unwrap();
    assert!(super::recorded_side(&source, entry).is_some());
    let path = source.join("server.toml");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(&path, mode).unwrap();
    std::fs::write(&path, vec![b'#'; 100_000]).unwrap();
    assert_eq!(super::recorded_side(&source, entry), None);
}
