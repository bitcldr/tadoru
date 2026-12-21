//! The arrays of tables of `blocking.toml` and `clients.toml` through the write path: a list that
//! the check refuses changes nothing.

use std::path::Path;
use tadoru_core::UnixSeconds;

use super::CommandError;
use super::tests::{command, manager};

/// The text of `blocking.toml` after a `Set` of `setting` to `value`, or an `Unset` of it.
fn blocking(text: &str, setting: &str, value: Option<&str>) -> Result<String, CommandError> {
    let path = std::path::PathBuf::from("blocking.toml");
    let setting = setting.to_string();
    let payload = match value {
        Some(value) => crate::Payload::Set {
            path,
            setting,
            value: value.to_string(),
        },
        None => crate::Payload::Unset { path, setting },
    };
    crate::edit_text(Path::new("/c/blocking.toml"), text, &payload)
}

/// A `Set` of `source` whose entry the check refuses is refused through the write path, and
/// the file and the running revision stay as they were.
#[test]
fn a_source_that_the_check_refuses_changes_nothing() {
    let (_dir, manager) = manager();
    let set = |value: &str| crate::Payload::Set {
        path: std::path::PathBuf::from("blocking.toml"),
        setting: "source".into(),
        value: value.into(),
    };
    let good = r#"[{ id = "ads", url = "https://lists.example/ads.txt" }]"#;
    let applied = manager
        .submit(command("good", set(good)), UnixSeconds::new(100))
        .unwrap();
    let on_disk = manager.roots.config.path.join("blocking.toml");
    let before = std::fs::read_to_string(&on_disk).unwrap();
    assert!(before.contains("[[source]]\nid = \"ads\"\n"), "{before}");
    let bad = r#"[{ id = "Bad Id", url = "https://lists.example/ads.txt" }]"#;
    let answer = manager.submit(command("bad", set(bad)), UnixSeconds::new(200));
    let Err(CommandError::Invalid(error)) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(error.setting.as_deref(), Some("source[0].id"), "{error}");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
    assert_eq!(std::fs::read_to_string(&on_disk).unwrap(), before);
}

/// `exceptions` on an allow source is refused through the write path whatever the file held
/// before, though the blocks leave `exceptions = "source"` out at its default: with no source,
/// over a source that wrote no `exceptions`, over one that wrote it, and over the same allow
/// source with no `exceptions`, where the text with the default left out is the file as it is.
/// Each word is refused, each refusal names the setting and the source, and the revision and
/// the file stay. The control: a block source takes the key at its default. Break: check only
/// the text with defaults left out, or compare with the file before the check of what was sent.
#[test]
fn an_allow_source_with_exceptions_is_refused_whatever_the_file_held() {
    let path = || std::path::PathBuf::from("blocking.toml");
    let files = [
        "refresh_hours = 12\n",
        "[[source]]\nid = \"fixes\"\nurl = \"https://lists.example/f\"\n",
        "[[source]]\nid = \"fixes\"\nurl = \"https://lists.example/f\"\n\
         exceptions = \"source\"\n",
        "[[source]]\nid = \"fixes\"\nurl = \"https://lists.example/f\"\naction = \"allow\"\n",
    ];
    for file in files {
        let (_dir, manager) = manager();
        let written = crate::Payload::ReplaceFile {
            path: path(),
            content: file.to_owned(),
        };
        let applied = manager
            .submit(command("file", written), UnixSeconds::new(100))
            .unwrap();
        let on_disk = manager.roots.config.path.join("blocking.toml");
        for (at, word) in ["source", "global"].into_iter().enumerate() {
            let sent = format!(
                r#"[{{ id = "fixes", url = "https://lists.example/f", action = "allow", exceptions = "{word}" }}]"#
            );
            let set = crate::Payload::Set {
                path: path(),
                setting: "source".into(),
                value: sent,
            };
            let answer = manager.submit(command(&format!("bad-{at}"), set), UnixSeconds::new(200));
            let Err(CommandError::Invalid(error)) = answer else {
                panic!("{file:?} {word}: {answer:?}");
            };
            assert_eq!(
                error.setting.as_deref(),
                Some("source[0].exceptions"),
                "{file:?}"
            );
            assert!(
                error.problem.contains("fixes is an allow source"),
                "{file:?}: {error}"
            );
            assert_eq!(
                manager.generations.current().unwrap(),
                Some(applied.revision),
                "{file:?} {word}"
            );
            assert_eq!(std::fs::read_to_string(&on_disk).unwrap(), file);
        }
    }
    let block = r#"[{ id = "fixes", url = "https://lists.example/f", exceptions = "source" }]"#;
    assert_eq!(blocking(files[2], "source", Some(block)).unwrap(), files[2]);
}

/// A `Set` of `client` that the check refuses is refused through the write path, and the file
/// and the running revision stay as they were.
#[test]
fn a_client_that_the_check_refuses_changes_nothing() {
    let (_dir, manager) = manager();
    let set = |value: &str| crate::Payload::Set {
        path: std::path::PathBuf::from("clients.toml"),
        setting: "client".into(),
        value: value.into(),
    };
    let good = r#"[{ name = "tv", addresses = ["192.168.1.20"] }]"#;
    let applied = manager
        .submit(command("good", set(good)), UnixSeconds::new(100))
        .unwrap();
    let on_disk = manager.roots.config.path.join("clients.toml");
    let before = std::fs::read_to_string(&on_disk).unwrap();
    assert!(before.contains("[[client]]\nname = \"tv\"\n"), "{before}");
    let bad = r#"[{ name = "default", addresses = ["192.168.1.20"] }]"#;
    let answer = manager.submit(command("bad", set(bad)), UnixSeconds::new(200));
    let Err(CommandError::Invalid(error)) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(error.setting.as_deref(), Some("client[0].name"), "{error}");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
    assert_eq!(std::fs::read_to_string(&on_disk).unwrap(), before);
}
