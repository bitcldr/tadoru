//! The door of the API over a real handle in a temporary root, through its public path: each
//! state and each refusal in the plain types of `api`, and no key in any of them.

use api::transfer_identity::{
    IdentityAsk, IdentityDoor as _, TransferIdentityLook, TransferIdentityRefusal,
    TransferIdentityReplaced,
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
        for ask in [IdentityAsk::Make, IdentityAsk::Replace] {
            let answer = door.make(ask, far());
            assert!(
                matches!(answer, Err(TransferIdentityRefusal::Unopened(_))),
                "{broken} {ask:?}: {answer:?}"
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
    for ask in [IdentityAsk::Make, IdentityAsk::Replace] {
        let answer = door.make(ask, deadline());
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
    let answer = door.make(IdentityAsk::Make, far());
    assert!(
        matches!(answer, Err(TransferIdentityRefusal::Unreadable(_))),
        "{answer:?}"
    );
    let answer = door.make(IdentityAsk::Replace, far());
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
    let made = door.make(IdentityAsk::Make, far()).unwrap();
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
        door.make(IdentityAsk::Make, far()),
        Err(TransferIdentityRefusal::Exists)
    );
    let again = door.make(IdentityAsk::Replace, far()).unwrap();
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
    let replaced = door.make(IdentityAsk::Replace, far()).unwrap();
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
            MakeError::Moved(Some(KeyPin::new([7; 32]))),
            TransferIdentityRefusal::Moved(Some(KeyPin::new([7; 32]))),
        ),
        (MakeError::Moved(None), TransferIdentityRefusal::Moved(None)),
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

/// What a capture of the log kept.
#[derive(Clone, Default)]
struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

impl Kept {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for Kept {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `POST /api/node/transfer-identity` of `body` over the socket of the API at `socket`, with no
/// credential, so the accept loop gives it the kernel's word of this uid: the status, and the time
/// the answer took.
async fn posted(socket: &Path, body: &str) -> (u16, String, Duration) {
    use http_body_util::BodyExt as _;
    let began = Instant::now();
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::builder()
        .method("POST")
        .uri("/api/node/transfer-identity")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(hyper::body::Bytes::from(
            body.to_owned(),
        )))
        .unwrap();
    let answer = sender.send_request(request).await.unwrap();
    let status = answer.status().as_u16();
    let bytes = answer.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        began.elapsed(),
    )
}

/// Serve the API with a door over `identity`, whose makes wait `wait`, on a socket of the runtime
/// directory of a test, and run `run` with the path of that socket. The log goes to `kept`. The
/// runtime has one thread, and its clock is paused once the socket is there, so the timer of the
/// wait of the route moves only where every task waits for a timer, and never while the worker of a
/// make runs on its blocking thread: the store, whose deadline is on the clock of the system,
/// decides alone how a make ends.
fn through_the_socket<F: std::future::Future<Output = ()>>(
    identity: &TransferIdentity,
    wait: Duration,
    kept: &Kept,
    run: impl FnOnce(std::path::PathBuf) -> F,
) {
    let door: Arc<dyn api::transfer_identity::IdentityDoor> = Arc::new(door_of(identity));
    let control = api::transfer_identity::IdentityControl::new(door).with_wait(wait);
    let (api_dir, state) = crate::listeners::testing::api_state();
    let state = api::ApiState {
        transfer_identity: Some(control),
        ..state
    };
    let runtime_dir = api_dir.path().join("run");
    let socket = runtime_dir.join(api::SOCKET);
    let sink = kept.clone();
    let dispatch = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish(),
    );
    tracing::dispatcher::with_default(&dispatch, || {
        crate::outbound_ways::tests::inheriting().block_on(async {
            let serving = tokio::spawn(async move { api::serve(&runtime_dir, state).await });
            let end = Instant::now() + Duration::from_secs(10);
            while !socket.exists() && Instant::now() < end {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::pause();
            run(socket).await;
            serving.abort();
        });
    });
}

/// The route of the make over the real door and a real store, through the socket of the API. A
/// backup holds a shared flock of the store for longer than the wait of the route, 2 seconds: the
/// answer is 503 `busy` once the deadline of the store passed, 1.5 seconds in by the clock of the
/// system, and never `uncertain`, because the paused clock of the route does not move while the
/// worker waits. The answer comes within 10 seconds, so before the store's own bound of 30. The
/// test waits for the audit line of the worker, which says `busy`, so the worker ended. Only then
/// it lets the flock go, and the store holds the generation of before, byte for byte, and no other
/// directory. Control: with the flock free, a replace through the route makes a new pin, and the
/// store holds that one alone. Break: give the door the bound of the store and not the deadline of
/// the route (the answer takes 30 seconds).
#[test]
fn a_held_store_answers_busy_and_makes_nothing_after() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    let before = picture(&store_of(root.path()));
    let backup = std::fs::File::open(store_of(root.path()).join("lock")).unwrap();
    rustix::fs::flock(&backup, FlockOperation::LockShared).unwrap();
    let kept = Kept::default();
    let (root, identity, first, before, watched) = (&root, &identity, &first, &before, &kept);
    through_the_socket(
        identity,
        Duration::from_secs(2),
        watched,
        |socket| async move {
            let paused = Instant::now();
            let bound = Duration::from_secs(10);
            let (status, body, took) =
                tokio::time::timeout(bound, posted(&socket, "{\"replace\": true}"))
                    .await
                    .expect("an answer within the bound");
            assert_eq!(status, 503, "{body}");
            let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                problem["type"], "/problems/transfer-identity-busy",
                "{body}"
            );
            assert!(took >= Duration::from_millis(1500), "{took:?}");
            assert!(took < bound, "{took:?}");
            let logged = tokio::time::timeout(Duration::from_secs(5), async {
                while !watched.text().contains("outcome=\"busy\"") {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            assert!(
                logged.is_ok(),
                "the worker logged its line: {}",
                watched.text()
            );
            drop(backup);
            assert_eq!(picture(&store_of(root.path())), *before);
            assert_eq!(generations(root.path()), vec![first.serial.clone()]);
            assert_eq!(ready(identity).fingerprints, first.fingerprints);

            // The control: with the flock free, the same route replaces it. The paused clock stood
            // still while the store waited, so it moves on by that much first, or the deadline of the
            // store, which it counts from, would be past already.
            tokio::time::advance(paused.elapsed()).await;
            let (status, body, _) =
                tokio::time::timeout(bound, posted(&socket, "{\"replace\": true}"))
                    .await
                    .expect("an answer within the bound");
            assert_eq!(status, 201, "{body}");
            let made: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(made["replaced"], true, "{body}");
            let now = ready(identity);
            assert_ne!(now.fingerprints, first.fingerprints);
            assert_eq!(generations(root.path()), vec![now.serial.clone()]);
        },
    );
    let audit = kept.text();
    assert!(audit.contains("outcome=\"made\""), "{audit}");
    assert!(audit.contains("replaced=\"readable\""), "{audit}");
}

/// `GET /api/node/transfer-identity` over the socket of the API at `socket`, with the kernel's word
/// of this uid: the status and the body.
async fn got(socket: &Path) -> (u16, String) {
    use http_body_util::BodyExt as _;
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::builder()
        .uri("/api/node/transfer-identity")
        .header("host", "localhost")
        .body(http_body_util::Empty::<hyper::body::Bytes>::new())
        .unwrap();
    let answer = sender.send_request(request).await.unwrap();
    let status = answer.status().as_u16();
    let bytes = answer.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// A replace whose commit worked, and whose new generation then does not read back, is 503
/// `uncertain` through the route, not `unwritten`: `current` names the new generation, and the
/// state of the handle still names the old one. The handle owes a settle, so the next ensure goes
/// to the flock, and writes the state again from the generation in force that the store holds
/// since the commit: it gives the new pin, which `GET` then shows, and which a start loads from
/// the disk too. The fault fails one read alone, so this tests the refresh of the state, not a
/// generation that never reads. The audit line says `uncertain`. Breaks: map the failed read after the
/// commit to `Unwritten` (the answer is `unwritten`), or let the change end as settled (the ensure
/// answers the old pin from the state).
#[test]
fn a_commit_that_does_not_read_back_is_uncertain() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    identity.fault_the_read_after_the_commit();
    let kept = Kept::default();
    let (held, old) = (&identity, &first);
    let ensured = std::sync::Mutex::new(None);
    let seen = &ensured;
    through_the_socket(
        &identity,
        Duration::from_secs(20),
        &kept,
        |socket| async move {
            let (status, body, _) = tokio::time::timeout(
                Duration::from_secs(10),
                posted(&socket, "{\"replace\": true}"),
            )
            .await
            .expect("an answer within the bound");
            assert_eq!(status, 503, "{body}");
            let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                problem["type"], "/problems/transfer-identity-uncertain",
                "{body}"
            );
            let detail = problem["detail"].as_str().unwrap();
            assert!(
                detail.starts_with(&format!(
                    "whether the change took is not known: {}. ",
                    crate::certificates::LEAF_UNPARSED
                )),
                "{detail}"
            );
            assert_eq!(
                ready(held).fingerprints,
                old.fingerprints,
                "the state of before"
            );
            let now = held.ensure(None).unwrap();
            assert_ne!(
                now.fingerprints, old.fingerprints,
                "the ensure wrote the state again"
            );
            let (status, body) = tokio::time::timeout(Duration::from_secs(10), got(&socket))
                .await
                .expect("an answer within the bound");
            assert_eq!(status, 200, "{body}");
            let shown: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                shown["public_key_sha256"],
                api::routes::CertificateFingerprints::from(&now.fingerprints).public_key_sha256,
                "{body}"
            );
            *seen.lock().unwrap() = Some(now.fingerprints);
        },
    );
    assert!(
        kept.text().contains("outcome=\"uncertain\""),
        "{}",
        kept.text()
    );
    let restarted = open(root.path()).ensure(None).unwrap();
    assert_eq!(Some(restarted.fingerprints), ensured.into_inner().unwrap());
}
