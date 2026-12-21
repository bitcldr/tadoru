//! The door of the API over a real handle in a temporary root, through its public path: each
//! state and each refusal in the plain types of `api`, and no key in any of them.

use api::transfer_identity::{
    IdentityDoor as _, TransferIdentityLook, TransferIdentityRefusal, TransferIdentityReplaced,
};
use rustix::fs::FlockOperation;

use super::*;
use crate::transfer_identity::TransferIdentityDoor;

/// A deadline short enough for the tests that wait for it.
const BRIEF: Duration = Duration::from_millis(100);

/// A deadline that no test reaches.
fn far() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn door_of(identity: &TransferIdentity) -> TransferIdentityDoor {
    TransferIdentityDoor::new(identity.clone(), None)
}

/// A snapshot whose `node.toml` names the node `name`.
fn live_named(name: &str) -> Arc<settings::Live> {
    let raw: settings::raw::Node = toml::from_str(&format!(
        "udp_workers = 1\nmetrics_listen = \"\"\nname = \"{name}\"\n"
    ))
    .unwrap();
    let node = settings::Node::validate(raw, Path::new("node.toml")).unwrap();
    Arc::new(settings::Live::new(settings::Snapshot::new(
        tadoru_core::Revision::new(1),
        node,
        settings::Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )))
}

/// A store that did not open is `Unopened` for every ask, a replace too, and the read says that no
/// store is open: a store of a wrong mode, a link at `pki/transfer-client/`, and a lock held past
/// the deadline, which is `Busy`. A directory at `current` opens the store: its identity does not
/// read, a make without a replace is `Unreadable`, and a replace is `Unwritten`. Control: the same
/// store at 0700 opens. Breaks: ask for the make with no checked open first (a replace then says
/// `Unwritten`); map a directory at `current` to `Unopened`.
#[test]
fn a_failed_open_is_unopened_for_every_ask() {
    for broken in ["mode", "link"] {
        let root = tempfile::tempdir().unwrap();
        let made = open(root.path()).ensure(None).unwrap();
        let store = store_of(root.path());
        let aside = root.path().join("aside");
        match broken {
            "mode" => {
                std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap()
            }
            _ => {
                std::fs::rename(&store, &aside).unwrap();
                std::os::unix::fs::symlink(&aside, &store).unwrap();
            }
        }
        let identity = open(root.path());
        let door = door_of(&identity);
        assert!(
            matches!(identity.open_checked(far()), Err(MakeError::Unopened(_))),
            "{broken}"
        );
        for replace in [false, true] {
            let answer = door.make(replace, far());
            assert!(
                matches!(answer, Err(TransferIdentityRefusal::Unopened(_))),
                "{broken} {replace}: {answer:?}"
            );
        }
        assert!(!identity.seen().store_opened, "{broken}");
        assert!(
            matches!(door.known(), TransferIdentityLook::Unopened(_)),
            "{broken}"
        );
        // The control.
        match broken {
            "mode" => {
                std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap()
            }
            _ => {
                std::fs::remove_file(&store).unwrap();
                std::fs::rename(&aside, &store).unwrap();
            }
        }
        match door.opened(far()) {
            Ok(TransferIdentityLook::Ready(facts)) => {
                assert_eq!(facts.fingerprints, made.fingerprints, "{broken}");
            }
            other => panic!("{broken}: the identity in force, not {other:?}"),
        }
    }
    // A lock held past the deadline, by a backup before the first open.
    let root = tempfile::tempdir().unwrap();
    open(root.path()).ensure(None).unwrap();
    let backup = std::fs::File::open(store_of(root.path()).join("lock")).unwrap();
    rustix::fs::flock(&backup, FlockOperation::LockExclusive).unwrap();
    let identity = TransferIdentity::open_for_tests(root.path(), FLOOR, BRIEF, None);
    let door = door_of(&identity);
    let deadline = || Instant::now() + BRIEF;
    assert!(matches!(
        identity.open_checked(deadline()),
        Err(MakeError::Busy(_))
    ));
    assert!(matches!(
        door.opened(deadline()),
        Err(TransferIdentityRefusal::Busy(_))
    ));
    for replace in [false, true] {
        let answer = door.make(replace, deadline());
        assert!(
            matches!(answer, Err(TransferIdentityRefusal::Busy(_))),
            "{answer:?}"
        );
    }
    drop(backup);
    // A directory at `current` opens the store.
    let root = tempfile::tempdir().unwrap();
    open(root.path()).ensure(None).unwrap();
    let store = store_of(root.path());
    std::fs::remove_file(store.join("current")).unwrap();
    std::fs::create_dir(store.join("current")).unwrap();
    let identity = open(root.path());
    let door = door_of(&identity);
    let seen = identity.seen();
    assert!(matches!(seen.state, IdentityState::Unreadable(_)) && seen.store_opened);
    assert!(matches!(door.known(), TransferIdentityLook::Unreadable(_)));
    let answer = door.make(false, far());
    assert!(
        matches!(answer, Err(TransferIdentityRefusal::Unreadable(_))),
        "{answer:?}"
    );
    let answer = door.make(true, far());
    assert!(
        matches!(answer, Err(TransferIdentityRefusal::Unwritten(_))),
        "{answer:?}"
    );
}

/// The door maps each state and each answer of the store, and the name of the node of the
/// snapshot in force is in the common name of a made identity. No look and no made value holds
/// the key, in its fields or its `Debug`. Breaks: map `Busy` to `Unwritten`; map an identity that
/// does not read with no store open to `Unreadable`; fill `certificate` from the key.
#[test]
fn the_door_maps_each_state() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let door = TransferIdentityDoor::new(identity.clone(), Some(live_named("lab")));
    assert_eq!(door.known(), TransferIdentityLook::Absent);
    let made = door.make(false, far()).unwrap();
    assert_eq!(made.replaced, TransferIdentityReplaced::Nothing);
    let der = CertificateDer::from_pem_slice(made.facts.certificate.as_bytes()).unwrap();
    let (_, parsed) = x509_parser::parse_x509_certificate(der.as_ref()).unwrap();
    assert_eq!(parsed.subject().to_string(), "CN=lab transfer client");
    let read = ready(&identity);
    assert_eq!(made.facts.fingerprints, read.fingerprints);
    assert_eq!(
        (made.facts.not_before, made.facts.not_after),
        (read.not_before, read.not_after)
    );
    assert_eq!(
        door.known(),
        TransferIdentityLook::Ready(made.facts.clone())
    );
    assert_eq!(
        door.make(false, far()),
        Err(TransferIdentityRefusal::Exists)
    );
    let again = door.make(true, far()).unwrap();
    assert_eq!(again.replaced, TransferIdentityReplaced::Readable);
    let key = std::fs::read(
        store_of(root.path())
            .join(&ready(&identity).serial)
            .join("key.pem"),
    )
    .unwrap();
    let shown = [
        format!("{again:?}"),
        format!("{again:#?}"),
        format!("{:?}", door.known()),
        again.facts.certificate.clone(),
    ];
    for text in &shown {
        assert!(!text.contains("PRIVATE KEY"), "{text}");
        let flat: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        for form in key_forms(&key) {
            assert!(!flat.contains(form.as_str()), "{form} in {text}");
        }
    }
    // An identity that does not read in an open store, and the same words with no store open.
    put(&store_of(root.path()).join("current"), b"zz\n");
    let broken = open(root.path());
    let door = TransferIdentityDoor::new(broken.clone(), None);
    assert!(matches!(door.known(), TransferIdentityLook::Unreadable(_)));
    let replaced = door.make(true, far()).unwrap();
    assert_eq!(replaced.replaced, TransferIdentityReplaced::Unreadable);
    std::fs::set_permissions(
        store_of(root.path()),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let unopened = open(root.path());
    assert!(matches!(unopened.state(), IdentityState::Unreadable(_)));
    let look = TransferIdentityDoor::new(unopened, None).known();
    assert!(
        matches!(look, TransferIdentityLook::Unopened(_)),
        "{look:?}"
    );
    // Each refusal of the store, word for word.
    let reason = || String::from("r");
    for (error, refusal) in [
        (MakeError::Exists, TransferIdentityRefusal::Exists),
        (
            MakeError::Unreadable(reason()),
            TransferIdentityRefusal::Unreadable(reason()),
        ),
        (
            MakeError::Busy(reason()),
            TransferIdentityRefusal::Busy(reason()),
        ),
        (
            MakeError::Unopened(reason()),
            TransferIdentityRefusal::Unopened(reason()),
        ),
        (
            MakeError::Unwritten(reason()),
            TransferIdentityRefusal::Unwritten(reason()),
        ),
        (
            MakeError::Uncertain(reason()),
            TransferIdentityRefusal::Uncertain(reason()),
        ),
    ] {
        assert_eq!(super::super::door::refusal_of(error), refusal);
    }
}
