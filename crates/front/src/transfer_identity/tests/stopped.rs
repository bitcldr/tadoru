//! The read of the identity with the server stopped: the state of a start, by the reader of the
//! store, and not a byte written.

use super::*;

/// The words of a state, for a comparison of two reads: the word, and the reason where it has one.
fn said(state: &IdentityState) -> (&'static str, Option<String>) {
    (state.word(), state.reason().map(str::to_owned))
}

/// A second certificate that reads, of another key.
fn second_certificate() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    rcgen::CertificateParams::new(vec![String::from("other.test")])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem()
}

/// A made store, a directory that nothing names and a leftover `.current.tmp`, which a start
/// removes or keeps and a read of the stopped server never touches.
fn a_store_with_leftovers(root: &Path) -> Arc<Identity> {
    let made = open(root).ensure(None).unwrap();
    let store = store_of(root);
    std::fs::create_dir(store.join("0c01")).unwrap();
    std::fs::set_permissions(store.join("0c01"), std::fs::Permissions::from_mode(0o700)).unwrap();
    put(&store.join(".current.tmp"), b"0c01\n");
    made
}

/// A made store gives the pin of the start, and the read writes nothing: the stray directory, the
/// temporary file and the mode of each entry stay. No store is no identity, and no `pki/` either.
/// Break: read through `TransferIdentity::open`, which removes the stray directory and the
/// temporary file.
#[test]
fn a_made_store_reads_to_the_same_pin_and_stays_as_it_was() {
    let root = tempfile::tempdir().unwrap();
    let none = read_stopped(root.path());
    assert!(matches!(none, IdentityState::Absent), "{none:?}");
    std::fs::create_dir(root.path().join("pki")).unwrap();
    std::fs::set_permissions(
        root.path().join("pki"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let none = read_stopped(root.path());
    assert!(matches!(none, IdentityState::Absent), "{none:?}");
    let made = a_store_with_leftovers(root.path());
    let before = picture(root.path());
    let read = match read_stopped(root.path()) {
        IdentityState::Ready(identity) => identity,
        other => panic!("an identity in force, not {other:?}"),
    };
    assert_eq!(pin(&read), pin(&made));
    assert_eq!(read.not_before, made.not_before);
    assert_eq!(read.not_after, made.not_after);
    assert_eq!(picture(root.path()), before, "the read wrote nothing");
    assert_eq!(
        pin(&ready(&open(root.path()))),
        pin(&made),
        "the start agrees"
    );
}

/// Each way that the identity does not read, the 14b ways among them, reads as `Unreadable` with
/// the stopped reader and with the start, in the same words, and the reader leaves the tree as it
/// was. A chain of two certificates and a certificate of another serial are the two checks of the
/// store that a parser of its own would leave out. Control: the made identity reads. Break: a
/// reader that checks neither the count nor the serial.
#[test]
fn each_unreadable_identity_reads_so_both_ways_and_the_read_writes_nothing() {
    type Break = fn(&Path, &str);
    let breaks: [(&str, Break); 8] = [
        ("grammar", |store, _| put(&store.join("current"), b"zz\n")),
        ("two lines", |store, serial| {
            put(
                &store.join("current"),
                format!("{serial}\n0a01\n").as_bytes(),
            )
        }),
        ("no chain", |store, serial| {
            std::fs::remove_file(store.join(serial).join("chain.pem")).unwrap()
        }),
        ("mode", |store, serial| {
            std::fs::set_permissions(
                store.join(serial).join("key.pem"),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap()
        }),
        ("link", |store, serial| {
            let aside = store.join("aside");
            put(&aside, format!("{serial}\n").as_bytes());
            std::fs::remove_file(store.join("current")).unwrap();
            std::os::unix::fs::symlink(&aside, store.join("current")).unwrap();
        }),
        ("mark", |store, _| {
            put(&store.join("current"), b"unsettled\n")
        }),
        ("two certificates", |store, serial| {
            let chain = store.join(serial).join("chain.pem");
            let mut bytes = std::fs::read(&chain).unwrap();
            bytes.extend_from_slice(second_certificate().as_bytes());
            put(&chain, &bytes);
        }),
        ("another serial", |store, serial| {
            // The pair of another identity in this directory: it matches itself, and its
            // certificate holds another serial number than the directory names.
            let other = tempfile::tempdir().unwrap();
            let second = open(other.path()).ensure(None).unwrap();
            let from = store_of(other.path()).join(&second.serial);
            for name in ["key.pem", "chain.pem"] {
                put(
                    &store.join(serial).join(name),
                    &std::fs::read(from.join(name)).unwrap(),
                );
            }
        }),
    ];
    for (name, broken) in breaks {
        // The control reads a root of its own, so no read comes before the picture of the root
        // that the reader is held to.
        let control = tempfile::tempdir().unwrap();
        a_store_with_leftovers(control.path());
        assert!(
            matches!(read_stopped(control.path()), IdentityState::Ready(_)),
            "the control of {name}"
        );
        let root = tempfile::tempdir().unwrap();
        let made = a_store_with_leftovers(root.path());
        broken(&store_of(root.path()), &made.serial);
        let before = picture(root.path());
        let read = read_stopped(root.path());
        assert!(
            matches!(read, IdentityState::Unreadable(_)),
            "{name}: {read:?}"
        );
        assert_eq!(
            picture(root.path()),
            before,
            "{name}: the read wrote nothing"
        );
        let started = open(root.path()).state();
        assert!(matches!(started, IdentityState::Unreadable(_)), "{name}");
        assert_eq!(said(&read), said(&started), "{name}: the same words");
    }
}

/// A store of a wrong mode is `Unopened`-like for the start and the read alike: the walk judges
/// the directory, and neither opens it. Break: skip the judgment of the directory in the reader.
#[test]
fn a_store_of_a_wrong_mode_reads_as_the_start_reads_it() {
    let root = tempfile::tempdir().unwrap();
    open(root.path()).ensure(None).unwrap();
    std::fs::set_permissions(
        store_of(root.path()),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let read = read_stopped(root.path());
    let started = open(root.path()).state();
    assert!(
        matches!(
            read,
            IdentityState::Unreadable(_) | IdentityState::Unopened(_)
        ),
        "{read:?}"
    );
    assert_eq!(said(&read), said(&started));
}
