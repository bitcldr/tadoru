use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use api::sign_in::{Begin, Check, Failed, Finish, Groups, Purpose, SignInControl};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tadoru_core::login_provider::ClientAuth;
use tadoru_core::{Clock, Routes, SecretBinding, UnixSeconds};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::outbound_ways::Ways;
use crate::release_check::testing::Authority;

const SECRET: &str = "fixture-client-secret-Kj2";
const CLIENT: &str = "tadoru";
const MARK: [u8; 16] = [7; 16];
const NOW: i64 = 1_800_000_000;

/// What the fake provider answers.
#[derive(Default)]
struct Answers {
    /// The ID token of each code, or `None` to refuse each code.
    token: Mutex<Option<String>>,
    /// Whether it reads each request and never answers.
    silent: AtomicBool,
}

/// A provider over TLS on loopback.
struct Fake {
    answers: Arc<Answers>,
    issuer: String,
    /// The head and the body of each request.
    asked: Arc<Mutex<Vec<String>>>,
    authority: Arc<Authority>,
}

impl Fake {
    async fn start() -> Self {
        let authority = Arc::new(Authority::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address: SocketAddr = listener.local_addr().unwrap();
        let issuer = format!("https://localhost:{}", address.port());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let acceptor = TlsAcceptor::from(Arc::new(authority.server("localhost")));
        let answers = Arc::new(Answers::default());
        let (of, seen) = (issuer.clone(), Arc::clone(&asked));
        let held = Arc::clone(&answers);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, of, seen) = (acceptor.clone(), of.clone(), Arc::clone(&seen));
                let held = Arc::clone(&held);
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let request = read_request(&mut stream).await;
                    let (status, body) = answer(&of, &held, &request);
                    seen.lock().unwrap().push(request);
                    if held.silent.load(Ordering::Relaxed) {
                        std::future::pending::<()>().await;
                    }
                    let length = body.len();
                    let reply =
                        format!("HTTP/1.1 {status}\r\ncontent-length: {length}\r\n\r\n{body}");
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            answers,
            issuer,
            asked,
            authority,
        }
    }

    /// The first line of each request, without the version.
    fn targets(&self) -> Vec<String> {
        let asked = self.asked.lock().unwrap();
        asked
            .iter()
            .map(|request| {
                let line = request.lines().next().unwrap_or_default();
                line.trim_end_matches(" HTTP/1.1").to_owned()
            })
            .collect()
    }
}

async fn read_request(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
    let mut read = Vec::new();
    let mut part = [0_u8; 4096];
    loop {
        let count = stream.read(&mut part).await.unwrap_or(0);
        read.extend_from_slice(&part[..count]);
        let text = String::from_utf8_lossy(&read).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |value| value.parse::<usize>().unwrap());
            if body.len() >= length || count == 0 {
                return text;
            }
        }
        if count == 0 {
            return text;
        }
    }
}

fn answer(issuer: &str, answers: &Answers, request: &str) -> (&'static str, String) {
    if request.starts_with("GET /.well-known/openid-configuration ") {
        let metadata = serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/keys"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["EdDSA"],
        });
        return ("200 OK", metadata.to_string());
    }
    if request.starts_with("GET /keys ") {
        let public = URL_SAFE_NO_PAD.encode(signer().public_key().as_ref());
        let keys = serde_json::json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "use": "sig", "kid": "one", "x": public,
        }]});
        return ("200 OK", keys.to_string());
    }
    if let Some(token) = answers.token.lock().unwrap().clone() {
        let tokens = serde_json::json!({"id_token": token, "access_token": "access-1", "token_type": "Bearer"});
        return ("200 OK", tokens.to_string());
    }
    (
        "400 Bad Request",
        String::from(r#"{"error":"invalid_grant"}"#),
    )
}

/// The one key of the fake provider, made once for the run.
fn signer() -> &'static Ed25519KeyPair {
    static KEY: LazyLock<Ed25519KeyPair> = LazyLock::new(|| {
        let made = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(made.as_ref()).unwrap()
    });
    &KEY
}

/// An ID token of `subject` for the login of [`Running::login`].
fn id_token(issuer: &str, subject: &str) -> String {
    let claims = serde_json::json!({
        "iss": issuer, "sub": subject, "aud": CLIENT, "nonce": "nonce-1",
        "iat": NOW, "exp": NOW + 300, "groups": ["home"],
    });
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"one"}"#);
    let signed = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
    let signature = URL_SAFE_NO_PAD.encode(signer().sign(signed.as_bytes()).as_ref());
    format!("{signed}.{signature}")
}

/// The task over a fake provider, with the settings and the secret that the test writes.
struct Running {
    control: SignInControl,
    stopper: Stopper,
    /// The settings file of the sign-in as the task reads it now.
    text: Arc<Mutex<String>>,
    console: Arc<Mutex<Option<HttpsUrl>>>,
    book: Arc<SecretBook>,
    ways: Ways,
}

fn settings_text(issuer: &str, client_id: &str) -> String {
    format!(
        "[oidc]\nenabled = true\nname = \"Test\"\nissuer = \"{issuer}\"\n\
         client_id = \"{client_id}\"\n"
    )
}

impl Running {
    fn start(fake: &Fake) -> Self {
        let running = Self::before_the_first_revision(fake);
        running.ways.set_routes(&Routes::direct());
        running
    }

    fn before_the_first_revision(fake: &Fake) -> Self {
        let text = Arc::new(Mutex::new(settings_text(&fake.issuer, CLIENT)));
        let book = SecretBook::unset();
        book.publish_bound(
            SharedSecret::OidcClientSecret,
            Held::Set {
                value: Secret::new(SECRET.to_owned()),
                changed_at: None,
            },
            SecretBinding::new(&fake.issuer, CLIENT, ""),
        );
        let ways = Ways::new(&Held::Unset);
        let console = Arc::new(Mutex::new(Some(
            HttpsUrl::parse("https://dns.lan:5343").unwrap(),
        )));
        let console_of = Arc::clone(&console);
        let (control, asks) = SignInControl::channel();
        let read = Arc::clone(&text);
        let authority = Arc::clone(&fake.authority);
        let sources = Sources {
            settings: Box::new(move || {
                let text = read.lock().unwrap().clone();
                let parsed =
                    settings::sign_in::from_text(&text, Path::new("sign-in.toml")).unwrap();
                Current {
                    oidc: parsed.oidc().clone(),
                    console_url: console_of.lock().unwrap().clone(),
                }
            }),
            book: Arc::clone(&book),
            way: ways.sign_in(),
            roots: Arc::new(move || authority.roots()),
            version: "test",
        };
        let stopper = spawn(&tokio::runtime::Handle::current(), sources, asks);
        Self {
            control,
            stopper,
            text,
            console,
            book,
            ways,
        }
    }

    fn current(&self) -> Current {
        let text = self.text.lock().unwrap().clone();
        let parsed = settings::sign_in::from_text(&text, Path::new("sign-in.toml")).unwrap();
        Current {
            oidc: parsed.oidc().clone(),
            console_url: self.console.lock().unwrap().clone(),
        }
    }

    /// A login to its end.
    async fn login(&self) -> Result<Person, Failed> {
        self.login_under(MARK).await
    }

    async fn login_under(&self, mark: [u8; 16]) -> Result<Person, Failed> {
        let begin = Begin {
            mark,
            state: Secret::new(String::from("state-1")),
            nonce: Secret::new(String::from("nonce-1")),
            verifier: [3; 32],
            purpose: Purpose::Login,
        };
        let begun = self.control.begin(begin.clone()).await?;
        self.control
            .finish(Finish {
                start: begin,
                endpoints: begun.endpoints,
                query: Secret::new(String::from("state=state-1&code=code-1")),
                now: UnixSeconds::new(NOW),
                clock: Clock::Synchronized,
            })
            .await
    }
}

fn sent_the_secret(fake: &Fake) -> bool {
    let asked = fake.asked.lock().unwrap();
    asked.iter().any(|request| request.contains("POST /token "))
}

/// The secret goes to the provider that it was set for. A change of the issuer or of the client id
/// in the settings stops every request with it, before a new write of the secret.
///
/// Break: send the secret without a comparison of the provider that it was set for.
#[tokio::test(flavor = "multi_thread")]
async fn a_changed_issuer_or_client_id_stops_the_send() {
    let fake = Fake::start().await;
    let running = Running::start(&fake);
    assert_eq!(running.login().await, Err(Failed::Refused));
    assert!(sent_the_secret(&fake), "{:?}", fake.targets());

    let other = Fake::start().await;
    for (issuer, client_id) in [(&fake.issuer, "another"), (&other.issuer, CLIENT)] {
        fake.asked.lock().unwrap().clear();
        other.asked.lock().unwrap().clear();
        *running.text.lock().unwrap() = settings_text(issuer, client_id);
        assert_eq!(
            running.login().await,
            Err(Failed::NotSetUp(SignInWithheld::SecretOtherProvider)),
            "{issuer} {client_id}"
        );
        assert_eq!(fake.targets(), Vec::<String>::new(), "{issuer} {client_id}");
        assert_eq!(
            other.targets(),
            Vec::<String>::new(),
            "{issuer} {client_id}"
        );
    }
    running.stopper.stop().await;
}

/// Two logins read the metadata and the keys once, and another mark or a new secret reads them again. The client
/// secret is in the requests to the token endpoint and in no other one, and a person comes out with
/// the subject and the groups of the token.
///
/// Break: drop the kept provider at each login, or send the header of the client to another address.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_keeps_the_provider_and_sends_the_secret_to_the_token_endpoint_alone() {
    let fake = Fake::start().await;
    *fake.answers.token.lock().unwrap() = Some(id_token(&fake.issuer, "248289761001"));
    let running = Running::start(&fake);
    for _ in 0..2 {
        let person = running.login().await.unwrap();
        assert_eq!(person.subject, "248289761001");
        assert_eq!(person.issuer.as_str(), fake.issuer);
        let home = Groups::Sent {
            names: vec![String::from("home")],
            cut: false,
        };
        assert_eq!(person.groups, home);
    }
    let meta = "GET /.well-known/openid-configuration";
    let once = [meta, "POST /token", "GET /keys", "POST /token"];
    assert_eq!(fake.targets(), once);

    let header = format!(
        "authorization: Basic {}",
        STANDARD.encode(format!("{CLIENT}:{SECRET}"))
    );
    for request in fake.asked.lock().unwrap().iter() {
        assert!(!request.contains(SECRET), "{request}");
        assert_eq!(
            request.contains(&header),
            request.starts_with("POST /token "),
            "{request}"
        );
    }

    fake.asked.lock().unwrap().clear();
    running.login_under([8; 16]).await.unwrap();
    assert_eq!(fake.targets(), [meta, "POST /token", "GET /keys"]);

    // A new secret of the same provider is read again, and the old one is sent no more.
    fake.asked.lock().unwrap().clear();
    let rotated = "fixture-client-secret-Rt9";
    running.book.publish_bound(
        SharedSecret::OidcClientSecret,
        Held::Set {
            value: Secret::new(rotated.to_owned()),
            changed_at: None,
        },
        SecretBinding::new(&fake.issuer, CLIENT, ""),
    );
    running.login_under([8; 16]).await.unwrap();
    assert_eq!(fake.targets(), [meta, "POST /token", "GET /keys"]);
    let header = format!("Basic {}", STANDARD.encode(format!("{CLIENT}:{rotated}")));
    let asked = fake.asked.lock().unwrap().clone();
    assert!(asked.iter().any(|request| request.contains(&header)));
    running.stopper.stop().await;
}

/// Where the settings or the secret do not allow a login, no request goes out, and the health has
/// the same word.
///
/// Break: go on with no provider of the secret, or with an address of the console that is made up.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_cannot_log_in_asks_nothing_and_says_why() {
    let fake = Fake::start().await;
    let running = Running::start(&fake);
    let held = |value: &str| Held::Set {
        value: Secret::new(value.to_owned()),
        changed_at: None,
    };
    let publish = |held: Held, binding: Option<SecretBinding>| {
        running
            .book
            .publish_bound(SharedSecret::OidcClientSecret, held, binding);
    };
    let expect = async |word| {
        assert_eq!(running.login().await, Err(Failed::NotSetUp(word)));
        assert_eq!(withheld(running.current(), &running.book), Some(word));
    };
    publish(Held::Unset, None);
    expect(SignInWithheld::SecretNotSet).await;
    publish(Held::Unreadable(tadoru_core::SecretFault::WrongMode), None);
    expect(SignInWithheld::SecretUnreadable).await;
    publish(held(SECRET), None);
    expect(SignInWithheld::SecretNotBound).await;
    publish(
        held(SECRET),
        SecretBinding::new(&fake.issuer, CLIENT, "https://elsewhere.example/metadata"),
    );
    expect(SignInWithheld::SecretOtherProvider).await;
    publish(held(SECRET), SecretBinding::new(&fake.issuer, CLIENT, ""));
    for console in [None, Some("https://dns.lan/console/")] {
        *running.console.lock().unwrap() = console.map(|text| HttpsUrl::parse(text).unwrap());
        expect(SignInWithheld::NoConsoleUrl).await;
    }
    *running.text.lock().unwrap() = settings_text(&fake.issuer, CLIENT).replace("true", "false");
    expect(SignInWithheld::Off).await;
    assert_eq!(fake.targets(), Vec::<String>::new());
    running.stopper.stop().await;
}

/// Before the first revision wrote the routes of the proxy, the task asks nothing.
///
/// Break: take the routes of no proxy before the first revision.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_asked_before_the_first_revision_is_in_force() {
    let fake = Fake::start().await;
    let running = Running::before_the_first_revision(&fake);
    assert_eq!(running.login().await, Err(Failed::ProviderDown));
    assert_eq!(fake.targets(), Vec::<String>::new());
    running.stopper.stop().await;
}

/// The check of settings asks a provider that the settings in force do not name, and sends nothing
/// of the secret.
///
/// Break: check the settings in force in the place of those of the ask.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_asks_the_provider_of_the_ask_with_no_secret() {
    let fake = Fake::start().await;
    let other = Fake::start().await;
    let running = Running::start(&fake);
    let check = Check {
        issuer: tadoru_core::login_provider::Issuer::parse(&fake.issuer).unwrap(),
        metadata_url: None,
        client_auth: ClientAuth::Post,
    };
    *running.text.lock().unwrap() = settings_text(&other.issuer, CLIENT);
    let checked = running.control.check(check).await.unwrap();
    assert_eq!(checked.token, fake.issuer);
    assert_eq!(
        fake.targets(),
        ["GET /.well-known/openid-configuration", "GET /keys"]
    );
    assert_eq!(other.targets(), Vec::<String>::new());
    for request in fake.asked.lock().unwrap().iter() {
        assert!(!request.contains("authorization:"), "{request}");
    }
    running.stopper.stop().await;
}

/// Four logins ask the provider at once. A fifth waits five seconds and fails, with no request.
///
/// Break: give each ask a place of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_fifth_login_waits_and_fails() {
    let fake = Fake::start().await;
    fake.answers.silent.store(true, Ordering::Relaxed);
    let running = Arc::new(Running::start(&fake));
    let first: Vec<_> = (0..4)
        .map(|_| {
            let running = Arc::clone(&running);
            tokio::spawn(async move { running.login().await })
        })
        .collect();
    while fake.asked.lock().unwrap().len() < 4 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let from = std::time::Instant::now();
    assert_eq!(running.login().await, Err(Failed::ProviderDown));
    assert!(
        from.elapsed() >= Duration::from_secs(5),
        "{:?}",
        from.elapsed()
    );
    assert_eq!(fake.asked.lock().unwrap().len(), 4);
    for login in first {
        login.abort();
    }
}

/// No line of the log holds the secret, the code or a token.
///
/// Break: log the request or the answer of the token endpoint.
#[tokio::test]
async fn no_line_of_the_log_holds_the_secret_the_code_or_a_token() {
    // A second dispatcher that never goes, so a callsite that a thread of another test met first is
    // not read as never wanted.
    static BESIDE: LazyLock<tracing::Dispatch> =
        LazyLock::new(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
    LazyLock::force(&BESIDE);
    let written = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&written);
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || Sink(Arc::clone(&sink)))
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let fake = Fake::start().await;
    let running = Running::start(&fake);
    assert_eq!(running.login().await, Err(Failed::Refused));
    let token = id_token("https://other.example", "1");
    *fake.answers.token.lock().unwrap() = Some(token.clone());
    assert_eq!(running.login().await, Err(Failed::ProviderDown));
    running.stopper.stop().await;
    let log = String::from_utf8(written.lock().unwrap().clone()).unwrap();
    assert!(log.contains("id token"), "{log}");
    for marked in [SECRET, "code-1", "access-1", &token] {
        assert!(!log.contains(marked), "{marked}: {log}");
    }
}

struct Sink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
