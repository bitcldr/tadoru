//! The client identity of transfers in the health report, over a door of a test in place of the
//! store: the state of an identity that does not read for every caller with a credential, its
//! reason for a full view alone, no entry for any other state, and no open of the store and no
//! wait on it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tadoru_core::Role;

use crate::transfer_identity::{
    IdentityAsk, IdentityControl, IdentityDoor, TransferIdentityFacts, TransferIdentityLook,
    TransferIdentityMade, TransferIdentityRefusal,
};

/// The reason that the door gives, which only a full view may read.
const SENTINEL: &str = "tadoru-sentinel-r";

/// The bound of the wait of a held open. No test passes by waiting it out.
const HANG: Duration = Duration::from_secs(30);

/// The bound of one answer of the health. A health that waits on the store passes it.
const ANSWER: Duration = Duration::from_secs(5);

/// A door of a test: what `known` gives, and a gate that holds each `opened` until a release.
struct Fake {
    known: TransferIdentityLook,
    held: Mutex<bool>,
    released: Condvar,
    opens: AtomicUsize,
    makes: AtomicUsize,
}

impl Fake {
    fn new(known: TransferIdentityLook) -> Arc<Self> {
        Arc::new(Self {
            known,
            held: Mutex::new(false),
            released: Condvar::new(),
            opens: AtomicUsize::new(0),
            makes: AtomicUsize::new(0),
        })
    }

    /// The calls that can touch the store: the opens and the makes.
    fn touched(&self) -> (usize, usize) {
        (
            self.opens.load(Ordering::SeqCst),
            self.makes.load(Ordering::SeqCst),
        )
    }

    fn release(&self) {
        *self.held.lock().unwrap() = false;
        self.released.notify_all();
    }
}

impl IdentityDoor for Fake {
    fn known(&self) -> TransferIdentityLook {
        self.known.clone()
    }

    fn opened(&self, _deadline: Instant) -> Result<TransferIdentityLook, TransferIdentityRefusal> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        let end = Instant::now() + HANG;
        let mut held = self.held.lock().unwrap();
        while *held && Instant::now() < end {
            held = self.released.wait_timeout(held, HANG).unwrap().0;
        }
        Err(TransferIdentityRefusal::Busy(String::from("held")))
    }

    fn make(
        &self,
        _ask: IdentityAsk,
        _deadline: Instant,
    ) -> Result<TransferIdentityMade, TransferIdentityRefusal> {
        self.makes.fetch_add(1, Ordering::SeqCst);
        Err(TransferIdentityRefusal::Exists)
    }
}

/// A server with a caller of `role`, its token, and `door` behind the state, whose reads wait
/// [`HANG`] for an open.
fn served(role: Role, door: &Arc<Fake>) -> (tempfile::TempDir, crate::ApiState, String) {
    let (dir, state, _manager, token) = crate::testing::served_as(role);
    let door: Arc<dyn IdentityDoor> = Arc::clone(door) as Arc<dyn IdentityDoor>;
    let state = crate::ApiState {
        transfer_identity: Some(IdentityControl::new(door).with_look_wait(HANG)),
        ..state
    };
    (dir, state, token)
}

/// A `GET /api/health` on `router`, with the bearer `token` where given, and the kernel's word of
/// uid 998 where `local`, as the accept loop of the socket inserts it: the status and the body,
/// within [`ANSWER`].
async fn health_of(
    router: &axum::Router,
    token: Option<&str>,
    local: bool,
) -> (axum::http::StatusCode, String) {
    let mut builder = axum::http::Request::builder().uri("/api/health");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let mut request = builder.body(axum::body::Body::empty()).unwrap();
    if local {
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
    }
    let (status, _, body) =
        tokio::time::timeout(ANSWER, crate::zones::tests::call(router, request))
            .await
            .expect("the health answered within the bound");
    (status, body)
}

/// The facts of an identity that reads.
fn facts() -> TransferIdentityFacts {
    TransferIdentityFacts {
        fingerprints: tadoru_core::Fingerprints {
            certificate: [0xAB; 32],
            public_key: [0x02; 32],
        },
        certificate: String::from("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
        not_before: 1_796_000_000,
        not_after: 2_111_360_000,
    }
}

/// An identity that does not read, and a store that did not open. A TCP door with no
/// credential gives `{"live":true}` alone. A viewer token and an operator token read the state
/// alone, and so does the socket with no kernel's word, and the socket with the kernel's word and
/// an operator token, which is judged by its role. An admin token and the socket with the kernel's
/// word and no credential read the reason too. No call opens the store or makes. Breaks: show the
/// reason to a coarse view; read the health through an open of the store; name `unreadable` alone
/// (the store that did not open names nothing).
#[tokio::test]
async fn the_health_names_an_identity_that_does_not_read() {
    for look in [
        TransferIdentityLook::Unreadable(String::from(SENTINEL)),
        TransferIdentityLook::Unopened(String::from(SENTINEL)),
    ] {
        names_with_its_reason_for_a_full_view(look).await;
    }
}

/// The checks of [`the_health_names_an_identity_that_does_not_read`] for one look.
async fn names_with_its_reason_for_a_full_view(look: TransferIdentityLook) {
    let word = look.word();
    let door = Fake::new(look);
    let coarse = serde_json::json!({"state": word});
    let full = serde_json::json!({"state": word, "reason": SENTINEL});

    let (_dir, state, viewer) = served(Role::Viewer, &door);
    let tcp = crate::testing::router(state.clone(), crate::Door::Api);
    let (status, body) = health_of(&tcp, None, false).await;
    assert_eq!(
        (status, body.as_str()),
        (axum::http::StatusCode::OK, r#"{"live":true}"#)
    );
    let socket = crate::testing::router(state, crate::Door::Socket);
    let (_dir, state, operator) = served(Role::Operator, &door);
    let operator_tcp = crate::testing::router(state.clone(), crate::Door::Api);
    let operator_socket = crate::testing::router(state, crate::Door::Socket);
    let (_dir, state, admin) = served(Role::Admin, &door);
    let admin_tcp = crate::testing::router(state, crate::Door::Api);
    let cases = [
        ("a viewer", &tcp, Some(viewer.as_str()), false, &coarse),
        (
            "an operator",
            &operator_tcp,
            Some(operator.as_str()),
            false,
            &coarse,
        ),
        ("the socket with no word", &socket, None, false, &coarse),
        (
            "an operator on the socket with the word",
            &operator_socket,
            Some(operator.as_str()),
            true,
            &coarse,
        ),
        ("an admin", &admin_tcp, Some(admin.as_str()), false, &full),
        ("the socket with the word", &socket, None, true, &full),
    ];
    for (who, router, token, local, wanted) in cases {
        let (status, body) = health_of(router, token, local).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{word} {who}: {body}");
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            &health["transfer_identity"], wanted,
            "{word} {who}: {health}"
        );
        if wanted == &coarse {
            assert!(!body.contains("sentinel"), "{word} {who}: {body}");
        }
    }
    assert_eq!(door.touched(), (0, 0), "{word}");
}

/// An identity that is absent or that reads, and a store that no call opened or whose change is
/// not settled (`Unasked`), give no entry, also to a full view. Nor does a state with no door.
/// Break: name `Unasked` in the health.
#[tokio::test]
async fn no_other_state_is_named() {
    for look in [
        TransferIdentityLook::Absent,
        TransferIdentityLook::Ready(facts()),
        TransferIdentityLook::Unasked,
    ] {
        let word = look.word();
        let door = Fake::new(look);
        let (_dir, state, admin) = served(Role::Admin, &door);
        let tcp = crate::testing::router(state.clone(), crate::Door::Api);
        let socket = crate::testing::router(state, crate::Door::Socket);
        for (who, router, token, local) in [
            ("an admin", &tcp, Some(admin.as_str()), false),
            ("the socket with the word", &socket, None, true),
        ] {
            let (status, body) = health_of(router, token, local).await;
            assert_eq!(status, axum::http::StatusCode::OK, "{word} {who}: {body}");
            let health: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(health.get("live").is_some(), "{word} {who}: {health}");
            assert!(
                health.get("transfer_identity").is_none(),
                "{word} {who}: {health}"
            );
            assert!(!body.contains("sentinel"), "{word} {who}: {body}");
        }
        assert_eq!(door.touched(), (0, 0), "{word}");
    }
    let (_dir, state, _manager, _admin) = crate::testing::served_as(Role::Admin);
    let socket = crate::testing::router(state, crate::Door::Socket);
    let (_, body) = health_of(&socket, None, true).await;
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(health.get("transfer_identity").is_none(), "{health}");
}

/// A store that no call opened yet, whose open a backup holds: the health answers within its bound
/// and names nothing, and no call opened the store. Break: read the health through the look of the
/// route, which opens a store that is not open and waits for it.
#[tokio::test]
async fn the_health_never_waits_on_the_store() {
    let door = Fake::new(TransferIdentityLook::Unasked);
    *door.held.lock().unwrap() = true;
    let (_dir, state, _manager, _admin) = crate::testing::served_as(Role::Admin);
    let held: Arc<dyn IdentityDoor> = Arc::clone(&door) as Arc<dyn IdentityDoor>;
    let state = crate::ApiState {
        transfer_identity: Some(IdentityControl::new(held).with_look_wait(HANG)),
        ..state
    };
    let socket = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = health_of(&socket, None, true).await;
    door.release();
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(health.get("transfer_identity").is_none(), "{health}");
    assert_eq!(door.touched(), (0, 0));
}

/// The word of the state of the entry is the word of the look, written here by hand, and the
/// schema of the entry holds `state` and `reason` alone, with `state` required and a closed set of
/// two words. Break: rename a state, or give the entry a field more.
#[test]
fn the_entry_takes_the_word_of_the_look_and_holds_two_fields() {
    for (look, said) in [
        (
            TransferIdentityLook::Unreadable(String::from(SENTINEL)),
            "unreadable",
        ),
        (
            TransferIdentityLook::Unopened(String::from(SENTINEL)),
            "unopened",
        ),
    ] {
        let entry = super::TransferIdentityHealth::of(&look, super::Sees::Coarse).unwrap();
        let word = serde_json::to_value(entry.state).unwrap();
        assert_eq!(word, said);
        assert_eq!(word, look.word());
        assert_eq!(entry.reason, None);
    }
    let document: serde_json::Value =
        serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
    assert_eq!(
        document["components"]["schemas"]["Health"]["properties"]["transfer_identity"]["$ref"],
        "#/components/schemas/TransferIdentityHealth"
    );
    let schema = &document["components"]["schemas"]["TransferIdentityHealth"];
    let mut fields: Vec<&str> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["reason", "state"], "{schema}");
    assert_eq!(schema["required"], serde_json::json!(["state"]), "{schema}");
    assert_eq!(
        schema["properties"]["state"]["$ref"], "#/components/schemas/TransferIdentityHealthState",
        "{schema}"
    );
    assert_eq!(
        document["components"]["schemas"]["TransferIdentityHealthState"]["enum"],
        serde_json::json!(["unreadable", "unopened"])
    );
}
