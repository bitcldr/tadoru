//! The look over the files of each kind, against a state root that the test makes by hand: each
//! kind set, missing and refused with its word, the key in force and not an older one, the bound,
//! and no key file opened.

use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

use super::*;

const MARKER: &str = "MARKER-l15t";

/// The file of each kind that the look answers, and nothing beside it but the entries in force.
const KEYS: [(ListedSecret, &str); 7] = [
    (ListedSecret::TsigKeys, "secrets/tsig/keys.toml"),
    (
        ListedSecret::AcmeAccountKey,
        "pki/acme/accounts/ca.example-0a0b0c0d/key.pem",
    ),
    (
        ListedSecret::AcmeCertificateKey,
        "pki/acme/certificates/03-ab/key.pem",
    ),
    (ListedSecret::SelfSignedKey, "pki/self-signed/0a1b/key.pem"),
    (
        ListedSecret::TransferIdentityKey,
        "pki/transfer-client/0c2d/key.pem",
    ),
    (
        ListedSecret::ZoneSigningKeys,
        "secrets/dnssec/zone-1/keys.toml",
    ),
    (ListedSecret::SetupToken, "setup-token"),
];
const POINTERS: [(&str, &str); 3] = [
    ("pki/acme/current", "03-ab\n"),
    ("pki/self-signed/current", "0a1b\n0a1a\n"),
    ("pki/transfer-client/current", "0c2d\n"),
];

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The file `at` of `root`, changed `time` seconds after 1970, in directories of mode 0700.
fn put(root: &Path, at: &str, text: &str, time: u64) {
    let path = root.join(at);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    for above in path.ancestors().skip(1).take_while(|above| *above != root) {
        mode(above, 0o700);
    }
    std::fs::write(&path, text).unwrap();
    mode(&path, 0o600);
    let file = std::fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(time))
        .unwrap();
}

/// A state root with a key of every kind, each changed at the second 1000.
fn whole() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for (_, at) in KEYS {
        put(root.path(), at, MARKER, 1000);
    }
    for (at, text) in POINTERS {
        put(root.path(), at, text, 1);
    }
    root
}

fn looked(root: &Path) -> Vec<Listed> {
    keys(&Files::new(root.to_owned()), Instant::now() + BOUND)
}

/// The state of `secret` alone. Every other kind of a [`whole`] root stays set.
fn one(root: &Path, secret: ListedSecret) -> ListedState {
    let rows = looked(root);
    for row in rows.iter().filter(|row| row.secret != secret) {
        assert!(matches!(row.state, ListedState::Set { .. }), "{row:?}");
    }
    let mut own = rows.iter().filter(|row| row.secret == secret);
    own.next().unwrap().state
}

fn at(time: i64) -> ListedState {
    ListedState::Set {
        changed_at: Some(UnixSeconds::new(time)),
    }
}

fn fault(fault: SecretFault) -> ListedState {
    ListedState::Unreadable(ListedFault::File(fault))
}

const MISSING: ListedState = ListedState::Unreadable(ListedFault::Missing);

/// An empty root has no kind set, and a whole one has each, with the time of its key and not of the
/// entry that names it. The rows are in the order of the list.
/// Break: leave a kind out, or give the time of `current`.
#[test]
fn each_kind_is_set_or_not() {
    let empty = tempfile::tempdir().unwrap();
    let whole = whole();
    for (root, state) in [(&empty, ListedState::Unset), (&whole, at(1000))] {
        let expected: Vec<_> = KEYS.map(|(secret, _)| Listed { secret, state }).into();
        assert_eq!(looked(root.path()), expected);
    }
    // A root that is gone says that its directory does not open, and not that nothing is set.
    let gone = looked(Path::new("/nonexistent/state"));
    assert!(
        gone.iter()
            .all(|row| row.state == fault(SecretFault::DirectoryUnread))
    );
}

/// A look opens the three entries that name a certificate in force and no key: it reads three times
/// in a root with every kind, and it answers for keys that this user cannot open.
/// Break: open the file of a key to judge it, or read it.
#[test]
fn a_look_opens_no_key() {
    let root = whole();
    let files = Files::new(root.path().to_owned());
    let rows = keys(&files, Instant::now() + BOUND);
    assert_eq!(rows.len(), KEYS.len());
    let reads = files.faults.seen().into_iter();
    assert_eq!(reads.filter(|step| *step == Step::Read).count(), 3);
    // The ACME store checks no mode, so a key that no open of this user reads still has its row.
    for (_, at) in &KEYS[1..3] {
        mode(&root.path().join(at), 0o000);
    }
    assert!(looked(root.path()).iter().all(|row| row.state == at(1000)));
}

/// What stands at the name of a key gives its word, by the rule of the code that reads the kind.
/// Break: follow a link, judge the ACME files by their mode, or let a second name of a key of a
/// zone pass.
#[test]
fn each_kind_has_the_rules_of_its_reader() {
    use ListedSecret as S;
    for (secret, key) in KEYS {
        let acme = matches!(secret, S::AcmeAccountKey | S::AcmeCertificateKey);
        let kept = |word| if acme { at(1000) } else { fault(word) };

        let root = whole();
        mode(&root.path().join(key), 0o640);
        assert_eq!(
            one(root.path(), secret),
            kept(SecretFault::WrongMode),
            "{key}"
        );

        let root = whole();
        let aside = root.path().join("aside");
        std::fs::rename(root.path().join(key), &aside).unwrap();
        symlink(&aside, root.path().join(key)).unwrap();
        assert_eq!(one(root.path(), secret), fault(SecretFault::Link), "{key}");

        let root = whole();
        std::fs::remove_file(root.path().join(key)).unwrap();
        std::fs::create_dir(root.path().join(key)).unwrap();
        assert_eq!(
            one(root.path(), secret),
            fault(SecretFault::NotAFile),
            "{key}"
        );

        let root = whole();
        put(root.path(), key, "", 1000);
        assert_eq!(one(root.path(), secret), fault(SecretFault::Empty), "{key}");

        let root = whole();
        std::fs::hard_link(root.path().join(key), root.path().join("second")).unwrap();
        let linked = match secret {
            S::ZoneSigningKeys => fault(SecretFault::HardLink),
            _ => at(1000),
        };
        assert_eq!(one(root.path(), secret), linked, "{key}");

        let above = Path::new(key).parent().unwrap();
        if above != Path::new("") {
            let root = whole();
            mode(&root.path().join(above), 0o750);
            let expected = kept(SecretFault::DirectoryWrongMode);
            assert_eq!(one(root.path(), secret), expected, "{key}");

            let root = whole();
            let aside = root.path().join("aside");
            std::fs::rename(root.path().join(above), &aside).unwrap();
            symlink(&aside, root.path().join(above)).unwrap();
            let expected = fault(SecretFault::DirectoryLink);
            assert_eq!(one(root.path(), secret), expected, "{key}");
        }
    }
}

/// The key in force decides, and not another one that lies beside it: a `current` that names a key
/// that is gone says `missing`, though an older key reads. A `current` that names nothing says
/// `unsettled`. With no `current`, no key is in force.
/// Break: take any `key.pem` of the store.
#[test]
fn the_key_in_force_decides() {
    use ListedSecret as S;
    for (secret, store, serial) in [
        (S::AcmeCertificateKey, "pki/acme", "certificates/03-ab"),
        (S::SelfSignedKey, "pki/self-signed", "0a1b"),
        (S::TransferIdentityKey, "pki/transfer-client", "0c2d"),
    ] {
        let root = whole();
        let store = root.path().join(store);
        let own = store.join(serial);
        let older = own.with_file_name("0a1a");
        std::fs::create_dir(&older).unwrap();
        mode(&older, 0o700);
        std::fs::write(older.join("key.pem"), MARKER).unwrap();
        mode(&older.join("key.pem"), 0o600);
        assert_eq!(one(root.path(), secret), at(1000), "{serial}");

        std::fs::remove_file(own.join("key.pem")).unwrap();
        assert_eq!(one(root.path(), secret), MISSING, "{serial}");
        std::fs::remove_dir(&own).unwrap();
        assert_eq!(one(root.path(), secret), MISSING, "{serial}");
        for text in ["unsettled\n", "", "../../setup-token\n", "0a1b", "\n"] {
            // The ACME store takes a serial with no end of the line.
            if (secret, text) == (S::AcmeCertificateKey, "0a1b") {
                continue;
            }
            std::fs::write(store.join("current"), text).unwrap();
            let word = match text {
                "" => SecretFault::Empty,
                _ => SecretFault::Unsettled,
            };
            assert_eq!(one(root.path(), secret), fault(word), "{serial}: {text:?}");
        }
        std::fs::remove_file(store.join("current")).unwrap();
        assert_eq!(one(root.path(), secret), ListedState::Unset, "{serial}");
    }
}

/// A new ACME key that waits counts with its own time and its own fault. An account with no key is
/// `missing`, also beside one that has its key. A zone that is not signed any more has no key.
/// Break: leave `key.next.pem` out, or skip an account with no key.
#[test]
fn each_key_of_a_kind_counts() {
    let root = whole();
    let account = "pki/acme/accounts/ca.example-0a0b0c0d";
    put(
        root.path(),
        &format!("{account}/key.next.pem"),
        MARKER,
        2000,
    );
    assert_eq!(one(root.path(), ListedSecret::AcmeAccountKey), at(2000));
    let next = root.path().join(account).join("key.next.pem");
    std::fs::remove_file(&next).unwrap();
    symlink("key.pem", &next).unwrap();
    let state = one(root.path(), ListedSecret::AcmeAccountKey);
    assert_eq!(state, fault(SecretFault::Link));
    std::fs::remove_file(&next).unwrap();
    // A file and a hidden name beside the accounts are no account.
    put(root.path(), "pki/acme/accounts/note", "", 1);
    put(root.path(), "pki/acme/accounts/.made/x", "", 1);
    assert_eq!(one(root.path(), ListedSecret::AcmeAccountKey), at(1000));
    std::fs::create_dir(root.path().join("pki/acme/accounts/other.example-1")).unwrap();
    assert_eq!(one(root.path(), ListedSecret::AcmeAccountKey), MISSING);

    let root = whole();
    put(root.path(), "secrets/dnssec/zone-0/keys.toml", MARKER, 3000);
    put(
        root.path(),
        "secrets/dnssec/zone-2/retired.toml",
        MARKER,
        4000,
    );
    assert_eq!(one(root.path(), ListedSecret::ZoneSigningKeys), at(3000));
    // The first fault in the order of the names, whatever the order of the directory.
    mode(&root.path().join("secrets/dnssec/zone-1/keys.toml"), 0o644);
    mode(&root.path().join("secrets/dnssec/zone-2"), 0o755);
    let state = one(root.path(), ListedSecret::ZoneSigningKeys);
    assert_eq!(state, fault(SecretFault::WrongMode));
}

/// A look past its end, or past the count of names that it reads, says so for each kind that it did
/// not see, and never that a kind is not set. Break: answer `Unset` where the look stopped.
#[test]
fn a_look_that_stops_says_so() {
    let root = whole();
    let files = Files::new(root.path().to_owned());
    assert_eq!(keys(&files, Instant::now()), unfinished());
    // `.`, `..` and one zone or account each fit in 3 names, and the second list of names does not.
    let mut look = Look {
        files: &files,
        until: Instant::now() + BOUND,
        names: 5,
    };
    let time = Some(Some(UnixSeconds::new(1000)));
    assert_eq!(look.at(ListedSecret::AcmeAccountKey), Ok(time));
    let state = look.at(ListedSecret::ZoneSigningKeys);
    assert_eq!(state, Err(ListedFault::Unfinished));
    // A directory that does not list is no end of the time.
    files
        .faults
        .fail(Step::ListKeys, super::super::files::hooks::When::Before);
    let rows = keys(&files, Instant::now() + BOUND);
    assert_eq!(rows[1].state, fault(SecretFault::DirectoryUnread));
    assert_eq!(rows[5].state, fault(SecretFault::DirectoryUnread));
    assert_eq!(rows[0].state, at(1000));
}

/// With the server stopped, the list reads the three files of the book as a start does, and leaves
/// the temporary file of a write that stopped where it is. Its rows have every kind once, and hold
/// no byte of a value. Break: open the files as a start does, which removes that file.
#[test]
fn the_list_of_a_stopped_server_removes_nothing() {
    let root = whole();
    put(
        root.path(),
        "secrets/node/tls_pkcs12_password",
        MARKER,
        5000,
    );
    put(
        root.path(),
        "secrets/shared/oidc_client_secret",
        "\u{e9}",
        5000,
    );
    let temporary = "secrets/shared/.oidc_client_secret.tmp";
    put(root.path(), temporary, MARKER, 5000);
    let rows = stopped(&Files::new(root.path().to_owned()));
    let secrets: Vec<_> = rows.iter().map(|row| row.secret).collect();
    assert_eq!(secrets, ListedSecret::ALL);
    let states: Vec<_> = rows.iter().map(|row| row.state).take(3).collect();
    let bad = fault(SecretFault::BadCharacter);
    assert_eq!(states, [at(5000), ListedState::Unset, bad]);
    assert!(root.path().join(temporary).exists());
    assert!(!format!("{rows:?}").contains(MARKER));
}
