//! `GET` and `PATCH /api/sign-in-settings`: what the read says of the secret, who gets in, that a wrong value uses
//! no code up, and that no text of the file goes where it does not belong.

use tokio::sync::mpsc;

use super::*;
use crate::node_secrets::{SecretAsk, SecretControl};
use crate::routes::ClientSecretState;

const PATH: &str = "/api/sign-in-settings";

/// What somebody pasted by mistake.
const PASTED: &str = "tadoru-sentinel-t6c";

const WHOLE: &str = r#"outside_login_days = 12
[oidc]
name = "Company login"
issuer = "https://id.example.net/tadoru/"
metadata_url = "https://id.example.net/tadoru/metadata"
client_id = "the-id-of-tadoru"
client_auth = "post"
scopes = ["openid", "groups"]
groups_claim = "teams"
sign_up = "off"
"#;

/// The asks of a secret task that says `state`. The settings of each ask come here.
fn says(changes: &mut Changes, state: ClientSecretState) -> mpsc::UnboundedReceiver<Value> {
    let (control, mut asks) = SecretControl::channel();
    let (heard, asked) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(ask) = asks.recv().await {
            let SecretAsk::ClientSecret { of, reply } = ask else {
                panic!("{ask:?}");
            };
            let of = serde_json::to_value(settings::raw::SignIn::from(&*of)).unwrap();
            let _ = heard.send(of);
            let _ = reply.send(state);
        }
    });
    changes.of.state.node_secrets = Some(control);
    changes.of.router = crate::testing::router(changes.of.state.clone(), crate::Door::Socket);
    asked
}

fn read(session: Builder) -> Request<Body> {
    session.uri(PATH).body(Body::empty()).unwrap()
}

impl Changes {
    /// The change `body`, by the next session of the tester.
    fn sign_in(&mut self, body: &str, key: Option<&str>, header: Option<&str>) -> Request<Body> {
        let session = self.of.sessions.pop().unwrap();
        by(
            session,
            ("PATCH", PATH, "application/json", body),
            key,
            header,
        )
    }

    /// The text of `sign-in.toml` of the revision that runs.
    fn file(&self) -> String {
        let revision = self.of.state.live.revision();
        let file = self
            .of
            .state
            .config
            .file_of(revision, std::path::Path::new(FILE));
        String::from_utf8(file.unwrap().unwrap_or_default()).unwrap()
    }
}

/// The read has each setting of the running file and one word for the client secret, for each word of the secret
/// task. The defaults are there too. A second read after a change asks for the settings of the new revision. Break:
/// the answer holds the settings of the file alone, or the ask names other settings than the answer.
#[tokio::test]
async fn the_read_has_each_setting_and_one_word_of_the_secret() {
    for (state, word) in [
        (ClientSecretState::Absent, "absent"),
        (ClientSecretState::Ready, "ready"),
        (ClientSecretState::OtherProvider, "other_provider"),
        (ClientSecretState::Unreadable, "unreadable"),
    ] {
        let mut changes = Changes::new();
        let mut asked = says(&mut changes, state);
        let session = changes.of.sessions.pop().unwrap();
        let answer = changes.of.router.clone().oneshot(read(session)).await;
        let answer = answer.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        assert_eq!(answer.headers()["cache-control"], "no-store");
        assert!(answer.headers().contains_key("etag"));
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16).await;
        let body: Value = serde_json::from_slice(&body.unwrap()).unwrap();
        let defaults = json!({
            "outside_login_days": 8,
            "oidc": {
                "enabled": false, "name": "", "issuer": "", "metadata_url": "", "client_id": "",
                "client_auth": "basic", "scopes": ["openid", "profile"], "groups_claim": "groups",
                "sign_up": "mapped",
            },
        });
        let whole = json!({"settings": defaults, "callback": null, "client_secret": word});
        assert_eq!(body, whole);
        assert_eq!(asked.recv().await.unwrap(), defaults);
    }

    let mut changes = Changes::new();
    let mut asked = says(&mut changes, ClientSecretState::Ready);
    changes.submit("whole", FILE, WHOLE);
    changes.submit(
        "url",
        "node.toml",
        "console_url = \"https://dns1.lan:5343\"\n",
    );
    // An API token of an administrator reads too.
    let answer = changes.ask(read(signed())).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let body: Value = serde_json::from_str(&answer.1).unwrap();
    let settings = json!({
        "outside_login_days": 12,
        "oidc": {
            "enabled": false, "name": "Company login", "issuer": "https://id.example.net/tadoru/",
            "metadata_url": "https://id.example.net/tadoru/metadata", "client_id": "the-id-of-tadoru",
            "client_auth": "post", "scopes": ["openid", "groups"], "groups_claim": "teams",
            "sign_up": "off",
        },
    });
    let callback = "https://dns1.lan:5343/api/session/oidc/callback";
    assert_eq!(
        body,
        json!({"settings": settings, "callback": callback, "client_secret": "ready"})
    );
    assert_eq!(asked.recv().await.unwrap(), settings);
}

/// With no secret task the read is a 503 and no word of the secret, so no error reads as a good state.
#[tokio::test]
async fn a_read_with_no_word_of_the_secret_is_no_answer() {
    let mut changes = Changes::new();
    let session = changes.of.sessions.pop().unwrap();
    let answer = changes.ask(read(session)).await;
    assert!(
        is(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        "{answer:?}"
    );
    assert!(!answer.1.contains("client_secret"), "{answer:?}");
}

/// Who gets in: an administrator by the own role or by a group, with a session. A token reads and does not change.
/// An operator, a viewer, a session that ended, a session with no forgery token and the socket with no credential
/// change nothing and read nothing. Break: one row takes the word of the socket, or a section in place of the role.
#[tokio::test]
async fn an_administrator_alone_gets_in() {
    let body = r#"{"outside_login_days": 20}"#;
    let change = |session, shown: Option<&str>| {
        by(
            session,
            ("PATCH", PATH, "application/json", body),
            None,
            shown,
        )
    };
    let mut changes = Changes::new();
    let _asked = says(&mut changes, ClientSecretState::Ready);
    let bob = changes.of.before.bob.clone();
    let good = header(PASSWORD, None);
    let before = (changes.revision(), changes.rows());
    let later = now_seconds() + 600;
    for role in [Role::Viewer, Role::Operator] {
        becomes(&changes.of.state.auth, &bob, role);
        for request in [
            read(changes.of.session_of(&bob, later)),
            change(changes.of.session_of(&bob, later), Some(&good)),
        ] {
            let answer = changes.ask(request).await;
            let is_refused = is(&answer, StatusCode::FORBIDDEN, "forbidden");
            assert!(is_refused, "{role:?} {answer:?}");
        }
    }
    let ended = now_seconds() - 1;
    let no_token = |mut session: Builder| {
        session.headers_mut().unwrap().remove("x-csrf-token");
        session
    };
    for request in [
        read(Request::builder()),
        change(Request::builder(), Some(&good)),
        read(changes.of.session_of(&bob, ended)),
        change(changes.of.session_of(&bob, ended), Some(&good)),
    ] {
        let answer = changes.ask(request).await;
        assert!(
            is(&answer, StatusCode::UNAUTHORIZED, "unauthenticated"),
            "{answer:?}"
        );
    }
    let own = changes.of.sessions.pop().unwrap();
    let answer = changes.ask(change(no_token(own), Some(&good))).await;
    assert_eq!(answer.0, StatusCode::FORBIDDEN, "{answer:?}");
    for shown in [None, Some(good.as_str())] {
        // Before the body is looked at: this one is no JSON.
        let what = ("PATCH", PATH, "application/json", "{");
        let answer = changes.ask(by(signed(), what, None, shown)).await;
        assert!(is(&answer, PROOF_NEEDED.0, PROOF_NEEDED.1), "{answer:?}");
        assert_eq!(setting(&answer.1), None, "{answer:?}");
    }
    assert_eq!((changes.revision(), changes.rows()), before);

    // The administrator by a group.
    let auth = &changes.of.state.auth;
    let (chiefs, now) = (
        auth.account_groups().unwrap(),
        UnixSeconds::new(now_seconds()),
    );
    let chiefs = chiefs
        .iter()
        .find(|group| group.group.name == "chiefs")
        .unwrap();
    let by_host = Acting::cli("test", "test");
    let added = auth.add_group_member(&chiefs.group.id, &bob, state::Vouch::Host, &by_host, now);
    assert!(added.is_ok(), "{added:?}");
    let answer = changes.ask(read(changes.of.session_of(&bob, later))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let session = changes.of.session_of(&bob, later);
    let answer = changes.ask(change(session, Some(&good))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert_eq!(changes.revision(), before.0 + 1);
}

/// A name that the file does not have and a value that it does not take are refused before the proof is judged, with
/// a proof and with none. Each refusal names a setting of the file alone, writes no row, and uses no code up. Breaks:
/// the check comes after the proof; an unknown name goes on to the readers that repeat it; the thread of the early
/// look writes the change down.
#[test]
fn a_wrong_change_uses_no_code() {
    let log = crate::node_secrets::tests::traced(false, wrong_changes);
    assert!(!log.contains(PASTED), "{log}");
}

async fn wrong_changes() {
    let mut changes = Changes::new();
    let session = changes.of.sessions.pop().unwrap();
    let session = session.headers_ref().unwrap().clone();
    let typed = recovery_text();
    let good = header(PASSWORD, Some(&typed));
    let before = (changes.revision(), changes.rows());
    let wrong = StatusCode::UNPROCESSABLE_ENTITY;
    let bad = StatusCode::BAD_REQUEST;
    let p = PASTED;
    for (body, status, named) in [
        (format!(r#"{{"{p}": 1}}"#), wrong, None),
        (format!(r#"{{"{p}": null}}"#), wrong, None),
        (format!(r#"{{"oidc.{p}": 1}}"#), wrong, None),
        (format!(r#"{{"oidc": {{"{p}": 1}}}}"#), wrong, None),
        (format!(r#"{{"oidc.client_secret": "{p}"}}"#), wrong, None),
        (format!(r#"{{"{p}.transfer": 1}}"#), wrong, None),
        (
            format!(r#"{{"oidc.scopes": [{{"{p}": 1}}]}}"#),
            wrong,
            Some("oidc.scopes"),
        ),
        (
            format!(r#"{{"oidc.scopes": {{"{p}": 1, "{p}": 2}}, "oidc.scopes": ["openid"]}}"#),
            bad,
            None,
        ),
        (
            format!(r#"{{"oidc.scopes": ["openid"], "oidc.scopes": {{"{p}": 1}}}}"#),
            bad,
            None,
        ),
        (
            format!(r#"{{"oidc.name": "{p}", "'oidc'.name": {{"{p}": 1}}}}"#),
            bad,
            None,
        ),
        (format!(r#"{{"{p}": 1, "'{p}'": 1}}"#), bad, None),
        (format!(r#"{{"oidc.name": 1, "{p}""#), bad, None),
        (String::from("{}"), bad, None),
        (
            format!(r#"{{"oidc.issuer": "http://{p}/"}}"#),
            wrong,
            Some("oidc.issuer"),
        ),
        (
            format!(r#"{{"oidc.sign_up": "{p}"}}"#),
            wrong,
            Some("oidc.sign_up"),
        ),
        (
            format!(r#"{{"outside_login_days": "{p}"}}"#),
            wrong,
            Some("outside_login_days"),
        ),
        (
            String::from(r#"{"outside_login_days": 366}"#),
            wrong,
            Some("outside_login_days"),
        ),
        (
            String::from(r#"{"oidc.enabled": true}"#),
            wrong,
            Some("oidc.name"),
        ),
    ] {
        for shown in [None, Some(good.as_str())] {
            let mut asks = Request::builder();
            *asks.headers_mut().unwrap() = session.clone();
            let what = ("PATCH", PATH, "application/json", body.as_str());
            let answer = changes.ask(by(asks, what, Some("k1"), shown)).await;
            assert_eq!(answer.0, status, "{body}: {answer:?}");
            assert!(!answer.1.contains(PASTED), "{body}: {answer:?}");
            assert!(!answer.1.contains("'oidc'"), "{body}: {answer:?}");
            assert_eq!(setting(&answer.1).as_deref(), named, "{body}: {answer:?}");
        }
    }
    assert_eq!((changes.revision(), changes.rows()), before);
    assert_eq!((changes.of.failures(), changes.of.charged()), (0, 0));
    assert!(changes.of.is_good(&typed));
}

/// A good change with no proof is 403, also where it changes nothing. With one it lands as one revision, its key
/// gives the answer again with no proof, and `null` gives the default back. A stale tag is 409 and costs no code.
/// The log has one line of the refusals with no proof. Break: the route asks for a proof only where the applier does.
#[tokio::test]
async fn each_change_needs_the_proof() {
    let (logs, _logging) = crate::testing::capture();
    let mut changes = Changes::new();
    let used = header(PASSWORD, Some(&code(0)));
    let start = changes.revision();
    let body = r#"{"oidc.issuer": "https://id.example.net/", "oidc.client_id": "tadoru", "outside_login_days": 14}"#;
    for bare in [body, r#"{"outside_login_days": 8}"#] {
        let asked = changes.sign_in(bare, Some("k0"), None);
        let answer = changes.ask(asked).await;
        assert!(is(&answer, PROOF_NEEDED.0, PROOF_NEEDED.1), "{answer:?}");
        assert_eq!(setting(&answer.1).as_deref(), Some("proof"));
    }
    let said = logs.text();
    let lines = said.matches("needs a proof of the person").count();
    assert_eq!(lines, 1, "one line for both: {said}");
    let typed = recovery_text();
    let good = header(PASSWORD, Some(&typed));
    let mut stale = changes.sign_in(body, None, Some(&good));
    let tag = format!("\"{}\"", start - 1);
    stale.headers_mut().insert("if-match", tag.parse().unwrap());
    let answer = changes.ask(stale).await;
    assert_eq!(answer.0, StatusCode::CONFLICT, "{answer:?}");
    assert_eq!(changes.revision(), start);

    let first = changes.sign_in(body, Some("k1"), Some(&used));
    let first = changes.ask(first).await;
    assert_eq!(first.0, StatusCode::OK, "{first:?}");
    let again = changes.sign_in(body, Some("k1"), None);
    let again = changes.ask(again).await;
    assert_eq!(again.0, StatusCode::OK, "{again:?}");
    assert_eq!(changes.revision(), start + 1);
    let file = changes.file();
    for line in [
        "outside_login_days = 14",
        "issuer = \"https://id.example.net/\"",
        "client_id = \"tadoru\"",
    ] {
        assert!(file.contains(line), "{file}");
    }
    assert!(changes.of.is_good(&typed));

    let mut changes = Changes::new();
    changes.submit("whole", FILE, WHOLE);
    let used = header(PASSWORD, Some(&code(0)));
    let back = r#"{"outside_login_days": null, "oidc.scopes": null}"#;
    let back = changes.sign_in(back, None, Some(&used));
    let answer = changes.ask(back).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let file = settings::sign_in::from_text(&changes.file(), std::path::Path::new(FILE));
    let file = file.unwrap();
    assert_eq!(file.outside_login_days(), 30);
    assert_eq!(file.oidc().scopes(), ["openid", "profile"]);
    assert_eq!(file.oidc().client_id(), "the-id-of-tadoru");
}

/// The texts of the file that the history hides are in no row, no change of a revision, no difference, no answer and
/// no log, and not in the stored values of the change. The words and the numbers are there. Breaks: a text of the
/// file is of the class that shows its value; the thread of the applier writes the change down.
#[test]
fn the_hidden_texts_are_in_no_row() {
    let log = crate::node_secrets::tests::traced(false, hidden_texts);
    assert!(!log.contains(PASTED), "{log}");
}

async fn hidden_texts() {
    let mut changes = Changes::new();
    let body = json!({
        "outside_login_days": 77,
        "oidc.name": format!("{PASTED} login"),
        "oidc.issuer": format!("https://id.example.net/{PASTED}"),
        "oidc.metadata_url": format!("https://id.example.net/{PASTED}/m"),
        "oidc.client_id": PASTED,
        "oidc.groups_claim": PASTED,
        "oidc.scopes": ["openid", PASTED],
        "oidc.sign_up": "all",
    });
    let good = header(PASSWORD, Some(&code(0)));
    let asked = changes.sign_in(&body.to_string(), Some("k1"), Some(&good));
    let answer = changes.ask(asked).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert!(changes.file().contains(PASTED));
    let rows = changes.of.state.config.audit(UnixSeconds::new(0), 100);
    let rows = format!("{:?}", rows.unwrap());
    assert!(!rows.contains(PASTED), "{rows}");
    let revision = changes.revision();
    let applied: Value = serde_json::from_str(&answer.1).unwrap();
    let id = config::CommandId::new(applied["command"].as_str().unwrap()).unwrap();
    let values = changes.of.state.config.acts().values_of(&id);
    let values = values.unwrap().expect("the stored values");
    assert!(values.contains("77"), "{values}");
    assert!(!values.contains(PASTED), "{values}");
    for (path, shows) in [
        (format!("/api/audit/configuration/r{revision}"), true),
        (format!("/api/revisions/{revision}/changes"), true),
        (format!("/api/revisions/{}/difference", revision - 1), true),
        (String::from("/api/audit"), false),
        (String::from("/api/revisions"), false),
        (String::from("/api/health"), false),
    ] {
        let answer = changes
            .ask(signed().uri(&path).body(Body::empty()).unwrap())
            .await;
        assert_eq!(answer.0, StatusCode::OK, "{path}: {answer:?}");
        assert!(!answer.1.contains(PASTED), "{path}: {answer:?}");
        assert!(!shows || answer.1.contains("77"), "{path}: {answer:?}");
    }
}
