//! The stage of the password of a PKCS #12 file: its two files on a real state root, and the
//! book that holds it.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tadoru_core::{CommandId, NodeSecret, Secret};

use super::*;
use crate::certificates::testing::{fixture, placed};
use crate::secrets::files::hooks::When;
use crate::secrets::{Book, Entry, Outcome, SecretBook};

/// A state root with a config root and a ledger, its files of the secrets and their book.
pub(super) struct Node {
    pub(super) dir: tempfile::TempDir,
    pub(super) manager: config::ConfigManager,
    pub(super) files: Files,
    pub(super) book: SecretBook,
}

impl Node {
    pub(super) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| config::Decided {
            path: dir.path().join(name),
            source: config::Source::Flag,
        };
        let roots = config::Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        state::testing::state_file(&roots.state.path).unwrap();
        let manager = config::ConfigManager::open(&roots).unwrap();
        manager.adopt(tadoru_core::UnixSeconds::new(100)).unwrap();
        let files = Files::new(roots.state.path.clone());
        let book = SecretBook::new(crate::secrets::open(&files));
        Self {
            dir,
            manager,
            files,
            book,
        }
    }

    pub(super) fn node(&self) -> PathBuf {
        self.dir.path().join("state/secrets/node")
    }

    /// Save a revision whose `tls_pkcs12_file` is `file`, under the command `id`.
    pub(super) fn name(&self, id: &str, file: &Path) -> tadoru_core::Revision {
        let text = std::fs::read_to_string(self.dir.path().join("config/node.toml")).unwrap();
        let payload = config::Payload::ReplaceFile {
            path: PathBuf::from("node.toml"),
            content: format!("tls_pkcs12_file = {:?}\n{text}", file.to_str().unwrap()),
        };
        let command = config::Command {
            id: CommandId::new(id).unwrap(),
            origin: tadoru_core::ChangeOrigin::Api {
                user: String::from("tester"),
            },
            authority: tadoru_core::rights::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload,
        };
        self.manager
            .submit(command, tadoru_core::UnixSeconds::new(200))
            .unwrap()
            .revision
    }

    /// A PKCS #12 fixture placed at mode 0600 under the root.
    pub(super) fn p12(&self, name: &str) -> PathBuf {
        placed(self.dir.path(), name, &fixture(name), 0o600)
    }

    pub(super) fn record(&self, command: &str, path: &Path) -> Record {
        Record {
            transaction: Transaction::new(),
            command: CommandId::new(command).unwrap(),
            path: path.to_owned(),
        }
    }

    /// Write the password in place, then a stage of `value` for `command` and `path`, and read the
    /// book again, as a start does.
    pub(super) fn staged(
        &mut self,
        in_place: &str,
        command: &str,
        path: &Path,
        value: &str,
    ) -> Record {
        let written = self
            .files
            .write(NodeSecret::TlsPkcs12Password, &Secret::new(in_place));
        assert!(matches!(written, Outcome::Committed { synced: Ok(()), .. }));
        let record = self.record(command, path);
        self.files
            .write_stage(&record, &Secret::new(value))
            .unwrap();
        self.book = SecretBook::new(crate::secrets::open(&self.files));
        record
    }

    pub(super) fn on_disk(&self) -> Option<String> {
        std::fs::read_to_string(self.node().join("tls_pkcs12_password")).ok()
    }

    pub(super) fn in_book(&self) -> Option<String> {
        match &self.book.load().entry(NodeSecret::TlsPkcs12Password).held {
            Held::Set { value, .. } => Some(value.expose().to_owned()),
            _ => None,
        }
    }

    /// The names of the stage in `secrets/node/`.
    pub(super) fn stage_names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.node())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with(".tls_pkcs12_password."))
            .collect();
        names.sort();
        names
    }
}

/// The value is written and synced before the record, so a crash between them leaves a value of
/// no record, never a record of no value. Break: write the record first in `write_stage`.
#[test]
fn the_value_is_written_before_the_record() {
    let node = Node::new();
    let record = node.record("pair", Path::new("/srv/b.p12"));
    let at = node.node();
    let value_name = record.transaction.value_name();
    let seen = Arc::new(std::sync::Mutex::new(None));
    let noted = Arc::clone(&seen);
    node.files.faults.after_step(Step::Rename, move || {
        *noted.lock().unwrap() = Some((at.join(&value_name).exists(), at.join(RECORD).exists()));
    });
    node.files
        .write_stage(&record, &Secret::new("other"))
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), Some((true, false)));
    let steps = node.files.faults.seen();
    let synced = steps.iter().filter(|step| **step == Step::SyncFile).count();
    assert_eq!(synced, 2, "{steps:?}");
}

/// A failed step of the write of a stage removes what it wrote. Break: return the error and leave
/// the value.
#[test]
fn a_stage_that_does_not_write_leaves_nothing() {
    for step in [Step::SyncFile, Step::SyncRoot, Step::Rename] {
        let node = Node::new();
        node.files.faults.fail(step, When::Before);
        let record = node.record("pair", Path::new("/srv/b.p12"));
        assert!(
            node.files
                .write_stage(&record, &Secret::new("other"))
                .is_err()
        );
        node.files.faults.clear();
        assert_eq!(node.stage_names(), Vec::<String>::new(), "{step:?}");
    }
}

/// Each state of the directory reads as its row: none, a value of no record, a stage, a spent
/// stage, and an unreadable one. Break: read a record with no value as a stage.
#[test]
fn each_state_of_the_directory_reads_as_its_row() {
    let node = Node::new();
    assert!(matches!(node.files.look_stage().found, OnDisk::None));
    let record = node.record("pair", Path::new("/srv/b.p12"));
    node.files
        .write_stage(&record, &Secret::new("other"))
        .unwrap();
    let looked = node.files.look_stage();
    let OnDisk::Stage {
        record: read,
        value,
    } = &looked.found
    else {
        panic!("not a stage: {looked:?}");
    };
    assert_eq!(*read, record);
    assert_eq!(value.expose(), "other");

    // A value of another transaction beside it is a leftover.
    let stray = node
        .node()
        .join(format!("{VALUE_PREFIX}{}", "ab".repeat(16)));
    placed(
        stray.parent().unwrap(),
        stray.file_name().unwrap().to_str().unwrap(),
        b"x",
        0o600,
    );
    let looked = node.files.look_stage();
    assert!(matches!(looked.found, OnDisk::Stage { .. }));
    assert_eq!(looked.leftovers.len(), 1);

    std::fs::remove_file(node.node().join(record.transaction.value_name())).unwrap();
    let looked = node.files.look_stage();
    assert!(matches!(looked.found, OnDisk::Spent { .. }), "{looked:?}");
    assert!(matches!(
        Staging::of(&looked.found),
        Staging::Promoting {
            unlinked_unsynced: false,
            ..
        }
    ));

    std::fs::remove_file(node.node().join(RECORD)).unwrap();
    let looked = node.files.look_stage();
    assert!(matches!(looked.found, OnDisk::None));
    assert_eq!(looked.leftovers.len(), 1, "a value of no record");
}

/// A path with a line break, a space and every byte but NUL round-trips through the record, and a
/// record that is not one does not read. Break: write the path as text, not in hex.
#[test]
fn a_record_round_trips_every_byte_of_a_path() {
    let mut bytes: Vec<u8> = b"/srv/a b\nc".to_vec();
    bytes.extend(1..=255u8);
    let path = PathBuf::from(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&bytes));
    let record = Record {
        transaction: Transaction::new(),
        command: CommandId::new("admin:pkcs12:x").unwrap(),
        path,
    };
    let encoded = record.encode();
    assert_eq!(encoded.iter().filter(|byte| **byte == b'\n').count(), 1);
    assert_eq!(Record::decode(&encoded), Some(record.clone()));
    // A seeded walk over random paths.
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..200 {
        let length = usize::try_from(seed % 300).unwrap() + 1;
        let bytes: Vec<u8> = (0..length)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                u8::try_from(seed % 255).unwrap() + 1
            })
            .collect();
        let record = Record {
            path: PathBuf::from(
                <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&bytes),
            ),
            ..record.clone()
        };
        assert_eq!(Record::decode(&record.encode()), Some(record));
    }
    for broken in [&b""[..], b"2 x y z\n", b"1 00 00 00\n", b"2 0A 00 00\n"] {
        assert_eq!(Record::decode(broken), None, "{broken:?}");
    }
}

/// A record or a value that is a link, of mode 0644, or too large is unreadable, with words that
/// name its file and its fault, and it is offered to no read. Break: no check of the mode of the
/// record.
#[test]
fn an_unreadable_stage_names_its_file_and_is_offered_to_no_read() {
    let node = Node::new();
    let record = node.record("pair", Path::new("/srv/b.p12"));
    node.files
        .write_stage(&record, &Secret::new("other"))
        .unwrap();
    let record_path = node.node().join(RECORD);
    let value_path = node.node().join(record.transaction.value_name());
    let unreadable = |node: &Node| match node.files.look_stage().found {
        OnDisk::Unreadable(words) => words.to_string(),
        other => panic!("not unreadable: {other:?}"),
    };
    std::fs::set_permissions(&record_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let words = unreadable(&node);
    assert!(
        words.starts_with("secrets/node/.tls_pkcs12_password.pair:"),
        "{words}"
    );
    std::fs::set_permissions(&record_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    std::fs::set_permissions(&value_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(unreadable(&node).contains(&record.transaction.value_name()));
    std::fs::set_permissions(&value_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let aside = node.node().join("aside");
    std::fs::rename(&value_path, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &value_path).unwrap();
    assert!(unreadable(&node).contains("link"));
    std::fs::remove_file(&value_path).unwrap();
    std::fs::rename(&aside, &value_path).unwrap();

    std::fs::write(&record_path, vec![b'0'; 9_001]).unwrap();
    assert!(unreadable(&node).contains("larger than a record"));
}

/// A book with `in_place` as the password and `staging` as its stage.
pub(super) fn book_with(in_place: Option<&str>, staging: Staging) -> Book {
    let held = |secret: NodeSecret| match (secret, in_place) {
        (NodeSecret::TlsPkcs12Password, Some(value)) => Held::Set {
            value: Secret::new(value),
            changed_at: None,
        },
        _ => Held::Unset,
    };
    Book {
        entries: NodeSecret::ALL.map(|secret| Entry {
            generation: 0,
            held: held(secret),
        }),
        shared: tadoru_core::SharedSecret::ALL.map(|_| Entry::read(Held::Unset)),
        staging,
    }
}

pub(super) fn staged_book(path: &str, command: &str, activated_at: Option<u64>) -> Book {
    let activated_at = activated_at.map(tadoru_core::Revision::new);
    let stage = Stage {
        value: Secret::new("other"),
        record: Record {
            transaction: Transaction::new(),
            command: CommandId::new(command).unwrap(),
            path: PathBuf::from(path),
        },
        activated_at,
        pinned: None,
    };
    book_with(Some("secret"), Staging::Staged(Arc::new(stage)))
}

/// Each change of the stage moves the generation of the password, so a read of the book before is
/// installed by no commit. Break: keep the generation in `publish_staging`.
#[test]
fn each_change_of_the_stage_moves_the_generation() {
    let book = SecretBook::new(book_with(Some("secret"), Staging::None));
    let before = book.load().entry(NodeSecret::TlsPkcs12Password).generation;
    let (after, _) = book.publish_staging(None, Staging::Unreadable(Arc::from("x")));
    assert_eq!(after, before + 1);
    assert!(
        book.while_current(NodeSecret::TlsPkcs12Password, before, |_| ())
            .is_none()
    );
    let (again, _) = book.publish_staging(None, Staging::None);
    assert_eq!(again, after + 1);
}
