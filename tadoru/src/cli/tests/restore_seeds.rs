//! The key of the second factors through `tadoru backup` and `tadoru restore`: which key a node has after each kind of
//! archive, which seeds open then, and what the preview and the run say of it before anything is replaced.

use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::sync::Arc;

use state::{SealKey, SealingKey};
use tadoru_core::totp::{TotpSeed, TotpStep};

use super::*;
use crate::accounts::{AccountCommand, with_store};
use crate::cli::archive::backup_reporting;
use crate::cli::restore::{RESTORE_STOPS_AT, restore_reporting, restore_taking_over};

const TSIG: &str = "secrets/tsig/key";
const NEEDS: &str = "So no code of an app logs these accounts in. Each needs a recovery code, or \
                     `tadoru accounts totp-off NAME` on this host:";
const OTHER_KEY: &str = "is not the one that sealed those of these accounts";
const NO_KEY: &str = "this node has no key of the second factors";
const UNREAD: &str =
    "the key of the second factors does not read: the file has not exactly 32 bytes";
const GOES: &str = "the archive replaces the key of the second factors here";
const LEAVES: &str = "the key of the second factors in the archive stays there";
const LEFT_OUT: &str =
    "secrets/accounts/seal.key, the key of the second factors, because no passphrase was given";

fn key(octet: u8) -> SealKey {
    SealKey::of_octets(&[octet; SealKey::LEN]).unwrap()
}

/// A node with accounts, a passphrase for its archives, and a place for them.
struct Node {
    dir: tempfile::TempDir,
    roots: Roots,
    passphrase: PathBuf,
}

/// What a node has of the second factors: the octets of its key file, and each account whose factor is on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Has {
    key: Option<Vec<u8>>,
    factors: Vec<String>,
}

impl Node {
    /// A node with alice, bob and carol, and no key and no factor.
    fn new() -> Self {
        let (dir, roots) = adopted();
        for name in ["alice", "bob", "carol"] {
            let add = AccountCommand::Add {
                name: name.to_owned(),
                role: String::from("viewer"),
                password_file: None,
                display: None,
            };
            with_store(add, &roots, 100).unwrap();
        }
        let passphrase = dir.path().join("passphrase");
        std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
        Self {
            dir,
            roots,
            passphrase,
        }
    }

    /// Put `octets` at `relative`, as the server does: owner-only.
    fn put(&self, relative: &str, octets: &[u8]) {
        put_at(&self.roots.state.path, relative, octets);
    }

    fn put_key(&self, octet: u8) {
        self.put(state::backup::SEAL_KEY_FILE, &[octet; SealKey::LEN]);
    }

    /// The factor of `name`, sealed with the key of `octet`: on, or a seed that waits.
    fn factor(&self, name: &str, octet: u8, on: bool) {
        let store = state::AuthStore::open(&self.roots.state.path).unwrap();
        let account = store.account_named(name).unwrap().unwrap().id;
        let id = state::FactorId::new([7; 16]);
        let factor = state::SecondFactor {
            id,
            sealed: SealingKey::of_durable(Arc::new(key(octet)))
                .seal(&TotpSeed::new([9; TotpSeed::LEN]), &account, &id)
                .unwrap(),
            confirmed_at: on.then_some(UnixSeconds::new(100)),
            last_step: TotpStep::new(0),
            created_at: UnixSeconds::new(100),
        };
        state::auth::testing::put_second_factor(&store, &account, &factor).unwrap();
    }

    fn has(&self) -> Has {
        let root = &self.roots.state.path;
        let store = state::AuthStore::open(root).unwrap();
        let on = |name: &&str| {
            let account = store.account_named(name).unwrap();
            account.is_some_and(|account| store.factor_is_on(&account.id).unwrap())
        };
        Has {
            key: std::fs::read(root.join(state::backup::SEAL_KEY_FILE)).ok(),
            factors: ["alice", "bob", "carol"]
                .iter()
                .filter(|name| on(name))
                .map(|name| (*name).to_owned())
                .collect(),
        }
    }

    /// An archive of the node, and what the backup said.
    fn archive(&self, name: &str, sealed: bool) -> (PathBuf, String) {
        let archive = self.dir.path().join(name);
        let mut report = Vec::new();
        let passphrase = sealed.then_some(self.passphrase.as_path());
        let to = Some(archive.clone());
        backup_reporting(&self.roots, to, false, passphrase, "0.1.0", &mut report).unwrap();
        (archive, String::from_utf8(report).unwrap())
    }

    fn restore(&self, archive: &Path, open: bool, yes: bool) -> Result<String, String> {
        let mut report = Vec::new();
        let passphrase = open.then_some(self.passphrase.as_path());
        restore_reporting(&self.roots, archive, passphrase, yes, "0.1.0", &mut report)?;
        Ok(String::from_utf8(report).unwrap())
    }

    /// Restore `archive` here: the preview changes nothing, and it and the run say `lines` and name `shut` and
    /// nobody else. The lines come before anything is replaced. After the run the node has `then`.
    fn restores(&self, archive: &Path, open: bool, lines: &[&str], shut: &[&str], then: &Has) {
        let before = self.has();
        let preview = self.restore(archive, open, false).unwrap();
        assert_eq!(self.has(), before, "a preview changes nothing");
        // A stop at the mark: all that the run says of the seeds is said by then, with nothing replaced.
        let mut early = Vec::new();
        RESTORE_STOPS_AT.with(|at| at.set(Some("before the mark")));
        let passphrase = open.then_some(self.passphrase.as_path());
        let stopped =
            restore_reporting(&self.roots, archive, passphrase, true, "0.1.0", &mut early);
        RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(stopped.unwrap_err().contains("a test stopped"));
        assert_eq!(self.has(), before, "nothing is replaced before the mark");
        let run = self.restore(archive, open, true).unwrap();
        for (which, said) in [
            ("preview", &preview),
            ("before the mark", &String::from_utf8(early).unwrap()),
            ("run", &run),
        ] {
            for line in [GOES, LEAVES, OTHER_KEY, NO_KEY, UNREAD] {
                assert_eq!(
                    said.contains(line),
                    lines.contains(&line),
                    "{which}, {line}: {said}"
                );
            }
            assert_eq!(said.contains(NEEDS), !shut.is_empty(), "{which}: {said}");
            assert_eq!(named(said), shut, "{which}: {said}");
            let count = format!(
                "accounts with a second factor after this restore: {}. Those whose app still works: {}",
                then.factors.len(),
                then.factors.len() - shut.len()
            );
            assert_eq!(
                said.contains(&count),
                !then.factors.is_empty(),
                "{which}: {said}"
            );
        }
        assert_eq!(&self.has(), then);
        assert!(!state::backup::unfinished(&self.roots.state.path));
    }
}

fn put_at(root: &Path, relative: &str, octets: &[u8]) {
    let path = root.join(relative);
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path.parent().unwrap()).unwrap();
    std::fs::write(&path, octets).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The accounts that the lines name.
fn named(said: &str) -> Vec<&str> {
    said.lines()
        .skip_while(|line| !line.contains(NEEDS))
        .skip(1)
        .map_while(|line| line.strip_prefix("  "))
        .collect()
}

fn has(key: Option<u8>, factors: &[&str]) -> Has {
    Has {
        key: key.map(|octet| vec![octet; SealKey::LEN]),
        factors: factors.iter().map(|name| (*name).to_owned()).collect(),
    }
}

/// A node whose key is `1`: alice and bob have a factor of it, and carol has a seed that waits. The seed of bob was
/// sealed with a key that this node never had, where `lost` says so.
fn enrolled(lost: bool) -> Node {
    let node = Node::new();
    node.put_key(1);
    node.factor("alice", 1, true);
    node.factor("bob", if lost { 9 } else { 1 }, true);
    node.factor("carol", 9, false);
    node
}

/// With a passphrase and restored with it, the accounts and the key of the archive come together, on a new node and on
/// one with another key. Its key goes, and a line says so. A seed that did not open where the archive was made does not
/// open here either, and its account has its name in the preview. Breaks: the key of the node stays; the seeds tried
/// with the key of the node; the names said after the mark.
#[test]
fn an_archive_with_a_passphrase_brings_its_accounts_and_its_key() {
    for (lost, lines, shut) in [
        (false, &[][..], &[][..]),
        (true, &[OTHER_KEY][..], &["bob"][..]),
    ] {
        let source = enrolled(lost);
        let (archive, said) = source.archive("a.tar.gz", true);
        assert!(!said.contains(LEFT_OUT), "{said}");
        let then = has(Some(1), &["alice", "bob"]);
        Node::new().restores(&archive, true, lines, shut, &then);
        source.restores(&archive, true, lines, shut, &then);

        let other = Node::new();
        other.put_key(2);
        other.factor("carol", 2, true);
        let mut lines = lines.to_vec();
        lines.push(GOES);
        other.restores(&archive, true, &lines, shut, &then);
    }
}

/// With a passphrase and restored without it, both of the node stay, and so does a key that fits its seeds. Break: sweep
/// the key.
#[test]
fn an_archive_that_stays_sealed_leaves_both_of_the_node() {
    let source = enrolled(false);
    let (archive, _) = source.archive("a.tar.gz", true);
    let node = Node::new();
    node.put_key(2);
    node.factor("carol", 2, true);
    node.restores(&archive, false, &[], &[], &has(Some(2), &["carol"]));
}

/// With no passphrase the archive brings the accounts and no key. On the node of the archive its key is still there, and
/// each seed opens. On a new node no seed opens, and on a node with another key neither. The backup says that it left
/// the key out. Breaks: take a missing key for one that opens; no line of the backup.
#[test]
fn an_archive_with_no_passphrase_brings_its_accounts_alone() {
    let source = enrolled(false);
    let (archive, said) = source.archive("a.tar.gz", false);
    assert!(said.contains(LEFT_OUT), "{said}");
    let (_, said) = Node::new().archive("none.tar.gz", false);
    assert!(!said.contains(LEFT_OUT), "{said}");

    let both = ["alice", "bob"];
    source.restores(&archive, false, &[], &[], &has(Some(1), &both));
    Node::new().restores(&archive, false, &[NO_KEY], &both, &has(None, &both));
    let other = Node::new();
    other.put_key(2);
    other.restores(&archive, false, &[OTHER_KEY], &both, &has(Some(2), &both));
    // A key file that gives no key opens nothing, and it stays as it is.
    let broken = Node::new();
    broken.put(state::backup::SEAL_KEY_FILE, b"short");
    let then = Has {
        key: Some(b"short".to_vec()),
        ..has(None, &both)
    };
    broken.restores(&archive, false, &[UNREAD], &both, &then);
}

/// An archive with a passphrase, accounts and another secret, but no key file: the other secrets of the node go, and its
/// key stays, because the seeds of the archive can need it. Break: sweep the key with the other secrets.
#[test]
fn an_archive_with_no_key_leaves_the_key_of_the_node() {
    let source = enrolled(false);
    let file = source.roots.state.path.join(state::backup::SEAL_KEY_FILE);
    std::fs::remove_file(&file).unwrap();
    source.put(TSIG, b"the key of the archive");
    let (archive, _) = source.archive("a.tar.gz", true);

    let both = ["alice", "bob"];
    let node = Node::new();
    node.put_key(1);
    node.put("secrets/tsig/old", b"a secret of the node");
    node.restores(&archive, true, &[], &[], &has(Some(1), &both));
    assert!(!node.roots.state.path.join("secrets/tsig/old").exists());
    assert!(node.roots.state.path.join(TSIG).exists());
    Node::new().restores(&archive, true, &[NO_KEY], &both, &has(None, &both));
}

/// An archive with other secrets, with or without a key, and no accounts: the accounts of the node stay, and so does the
/// key that its seeds need. The other secrets come. Breaks: place the key of the archive with no accounts; sweep the one
/// of the node.
#[test]
fn an_archive_with_no_accounts_leaves_both_of_the_node() {
    for keyed in [true, false] {
        let node = Node::new();
        node.put_key(2);
        node.factor("carol", 2, true);
        let carried = node.roots.state.path.join("carried");
        std::fs::create_dir_all(&carried).unwrap();
        let copied = std::process::Command::new("cp")
            .arg("-a")
            .arg(node.roots.state.path.join("generations"))
            .arg(&carried)
            .status()
            .unwrap();
        assert!(copied.success());
        put_at(&carried, TSIG, b"the key of the archive");
        if keyed {
            put_at(&carried, state::backup::SEAL_KEY_FILE, &[1; SealKey::LEN]);
        }
        let what = state::backup::What {
            carry: state::backup::Carry::Everything,
            state_root: carried.clone(),
            telemetry: false,
            passphrase: Some(tadoru_core::Secret::new("a long enough passphrase")),
            revision: Revision::new(1),
            version: String::from("0.1.0"),
            witness: false,
        };
        let archive = node.dir.path().join("b.tar.gz");
        state::backup::write(&what, &archive).unwrap();
        std::fs::remove_dir_all(&carried).unwrap();

        let lines = if keyed { &[LEAVES][..] } else { &[] };
        node.restores(&archive, true, lines, &[], &has(Some(2), &["carol"]));
        let came = std::fs::read(node.roots.state.path.join(TSIG)).unwrap();
        assert_eq!(came, b"the key of the archive");
    }
}

/// A run that stops after its files and before its state file leaves the key of the archive beside the old accounts. No
/// command opens them under the mark, and the same archive again ends as a run with no stop. Another archive in its
/// place, which has no secret at all, finishes too: nobody has to move the key away, and it stays. Breaks: judge the
/// key by the files of the first run; count it as an entry that somebody must move.
#[test]
fn a_restore_that_stopped_after_the_key_finishes() {
    let source = enrolled(false);
    let (archive, _) = source.archive("a.tar.gz", true);
    let both = ["alice", "bob"];
    for replaced in [false, true] {
        let node = Node::new();
        node.put_key(2);
        node.factor("carol", 2, true);
        let (other, _) = node.archive("other.tar.gz", false);
        RESTORE_STOPS_AT.with(|at| at.set(Some("before the publication")));
        let stopped = node.restore(&archive, true, true);
        RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(stopped.unwrap_err().contains("a test stopped"));
        assert_eq!(node.has(), has(Some(1), &["carol"]));
        assert!(state::backup::unfinished(&node.roots.state.path));
        if replaced {
            let mut report = Vec::new();
            restore_taking_over(&node.roots, &other, None, true, &mut report).unwrap();
            let said = String::from_utf8(report).unwrap();
            assert!(said.contains(OTHER_KEY), "{said}");
            assert_eq!(named(&said), ["carol"], "{said}");
            assert_eq!(node.has(), has(Some(1), &["carol"]));
        } else {
            node.restores(&archive, true, &[], &[], &has(Some(1), &both));
        }
        assert!(!state::backup::unfinished(&node.roots.state.path));
    }
}

/// The key of the second factors is no secret that somebody replaces by hand, so an archive with no other one gets no line
/// that says so, and one with a TSIG key gets it. Break: count the key.
#[test]
fn the_key_is_no_secret_to_replace_again() {
    let node = enrolled(false);
    let again = "the secrets come from the archive";
    let (archive, _) = node.archive("a.tar.gz", true);
    for yes in [false, true] {
        let said = node.restore(&archive, true, yes).unwrap();
        assert!(!said.contains(again), "{said}");
    }
    node.put(TSIG, b"a key");
    let (archive, _) = node.archive("b.tar.gz", true);
    assert!(node.restore(&archive, true, false).unwrap().contains(again));
}

/// A key that does not read now for its mode, or for the one of a directory above it, is not said to be lost: the
/// preview and the run say that the next start tells, and name nobody. The restore of an archive with another secret gives
/// `secrets/` its mode, and the key reads after it. The control: with the right modes the same archives count the apps.
/// Break: take each fault of the file for a key that is lost.
#[test]
fn a_key_that_does_not_read_for_a_mode_is_not_said_to_be_lost() {
    const LATER: &str = "accounts with a second factor after this restore: 2. The key of the second factors here \
                         cannot be read now: ";
    const WORK: &str = "Those whose app still works: 2";
    let source = enrolled(false);
    let (plain, _) = source.archive("a.tar.gz", false);
    let key = source.roots.state.path.join(state::backup::SEAL_KEY_FILE);
    std::fs::remove_file(&key).unwrap();
    source.put(TSIG, b"the key of the archive");
    let (other, _) = source.archive("b.tar.gz", true);
    const FILE: &str = "cannot be read now: the mode of the file is not 0600";
    const ABOVE: &str = "cannot be read now: the mode of a directory of the secrets is not 0700";
    // A user that no mode stops opens the file, and finds the mode.
    const SHUT: [&str; 2] = ["cannot be read now: the file does not read", FILE];
    let file = state::backup::SEAL_KEY_FILE;
    for (archive, open, at, mode, why, reads_then) in [
        (&plain, false, "", 0, &[""][..], true),
        (&plain, false, "secrets", 0o750, &[ABOVE], false),
        (&plain, false, "secrets/accounts", 0o755, &[ABOVE], false),
        (&plain, false, file, 0o644, &[FILE], false),
        (&plain, false, file, 0, &SHUT, false),
        (&other, true, "secrets", 0o750, &[ABOVE], true),
    ] {
        let node = Node::new();
        node.put_key(1);
        if !at.is_empty() {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(node.roots.state.path.join(at), mode).unwrap();
        }
        for yes in [false, true] {
            let said = node.restore(archive, open, yes).unwrap();
            assert_eq!(said.contains(LATER), !at.is_empty(), "{at} {yes}: {said}");
            assert_eq!(said.contains(WORK), at.is_empty(), "{at} {yes}: {said}");
            assert!(
                why.iter().any(|why| said.contains(why)),
                "{at} {yes}: {said}"
            );
            assert!(!said.contains(NEEDS), "{at} {yes}: {said}");
        }
        let root = std::fs::File::open(&node.roots.state.path).unwrap();
        let read = front::secrets::seal_key::at_a_restore(root.into());
        assert_eq!(read.is_ok_and(|key| key.is_some()), reads_then, "{at}");
    }
}

/// A run in place of another restore finds a file beside the key that stays. It names that file and not the directory,
/// so nobody moves the key away with it. Break: name the entry of `secrets/`.
#[test]
fn a_run_that_takes_over_never_asks_for_a_move_of_the_directory_of_the_key() {
    let source = enrolled(false);
    let (archive, _) = source.archive("a.tar.gz", true);
    let node = Node::new();
    let (other, _) = node.archive("other.tar.gz", false);
    RESTORE_STOPS_AT.with(|at| at.set(Some("before the publication")));
    let stopped = node.restore(&archive, true, true);
    RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(stopped.unwrap_err().contains("a test stopped"));
    node.put("secrets/accounts/notes", b"a file of a person");
    let mut report = Vec::new();
    let refused = restore_taking_over(&node.roots, &other, None, true, &mut report).unwrap_err();
    let directory = node.roots.state.path.join("secrets/accounts");
    let notes = directory.join("notes");
    assert!(
        refused.contains(&format!("refused: {} is or holds a file", notes.display())),
        "{refused}"
    );
    assert!(
        !refused.contains(&format!("{} ", directory.display())),
        "{refused}"
    );
    std::fs::remove_file(&notes).unwrap();
    restore_taking_over(&node.roots, &other, None, true, &mut report).unwrap();
    assert_eq!(node.has().key, Some(vec![1; SealKey::LEN]));
}
