use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
    /// The error of a refusal of the token endpoint, `invalid_grant` where it is empty.
    refusal: Mutex<&'static str>,
    /// The `kid` of its one key, `one` where it is empty.
    kid: Mutex<&'static str>,
    /// Whether the keys answer with a fault.
    keys_down: AtomicBool,
    /// How long the keys take.
    keys_delay: AtomicU64,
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
                    if request.starts_with("GET /keys ") {
                        let delay = held.keys_delay.load(Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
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
        if answers.keys_down.load(Ordering::Relaxed) {
            return ("500 Internal Server Error", String::new());
        }
        let kid = or(*answers.kid.lock().unwrap(), "one");
        let public = URL_SAFE_NO_PAD.encode(signer().public_key().as_ref());
        let keys = serde_json::json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "use": "sig", "kid": kid, "x": public,
        }]});
        return ("200 OK", keys.to_string());
    }
    if let Some(token) = answers.token.lock().unwrap().clone() {
        let tokens = serde_json::json!({"id_token": token, "access_token": "access-1", "token_type": "Bearer"});
        return ("200 OK", tokens.to_string());
    }
    let error = or(*answers.refusal.lock().unwrap(), "invalid_grant");
    ("401 Unauthorized", format!(r#"{{"error":"{error}"}}"#))
}

fn or(set: &'static str, unset: &'static str) -> &'static str {
    if set.is_empty() { unset } else { set }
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
    signed_token("one", &claims_of(issuer, subject))
}

fn claims_of(issuer: &str, subject: &str) -> serde_json::Value {
    serde_json::json!({
        "iss": issuer, "sub": subject, "aud": CLIENT, "nonce": "nonce-1",
        "iat": NOW, "exp": NOW + 300, "groups": ["home"],
    })
}

/// A token with these claims, which names the key `kid`.
fn signed_token(kid: &str, claims: &serde_json::Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"EdDSA","kid":"{kid}"}}"#));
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
        let authority = Arc::clone(&fake.authority);
        Self::over(fake, Arc::new(move || authority.roots()))
    }

    fn over(fake: &Fake, roots: Arc<dyn Fn() -> RootCertStore + Send + Sync>) -> Self {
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
            roots,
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
        self.flow(mark, Purpose::Login, "state=state-1&code=code-1")
            .await
    }

    async fn flow(&self, mark: [u8; 16], purpose: Purpose, query: &str) -> Result<Person, Failed> {
        let begin = Begin {
            mark,
            state: Secret::new(String::from("state-1")),
            nonce: Secret::new(String::from("nonce-1")),
            verifier: [3; 32],
            purpose,
        };
        let begun = self.control.begin(begin.clone()).await?;
        self.control
            .finish(Finish {
                start: begin,
                endpoints: begun.endpoints,
                query: Secret::new(query.to_owned()),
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

/// Wait until the provider has `count` requests.
async fn asked(fake: &Fake, count: usize) {
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while fake.asked.lock().unwrap().len() < count {
        assert!(std::time::Instant::now() < until, "{:?}", fake.targets());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Move the clock of the runtime by `time`, on a runtime of one thread.
async fn later(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

/// How often the provider was asked for its keys.
fn key_reads(fake: &Fake) -> usize {
    let targets = fake.targets();
    targets.iter().filter(|line| *line == "GET /keys").count()
}

/// A wrong secret, or another fault of the setup, is not a refusal of the person.
///
/// Break: take each error of the token endpoint or of the callback for a refusal.
#[tokio::test(flavor = "multi_thread")]
async fn a_fault_of_the_setup_is_not_a_refusal_of_the_person() {
    let fake = Fake::start().await;
    let running = Running::start(&fake);
    for error in ["invalid_client", "unauthorized_client", "invalid_scope"] {
        *fake.answers.refusal.lock().unwrap() = error;
        assert_eq!(running.login().await, Err(Failed::ProviderDown), "{error}");
    }
    for (query, word) in [
        ("state=state-1&error=access_denied", Failed::Refused),
        ("state=state-1&error=invalid_scope", Failed::ProviderDown),
    ] {
        let answer = running.flow(MARK, Purpose::Login, query).await;
        assert_eq!(answer, Err(word), "{query}");
    }
    running.stopper.stop().await;
}

/// A provider with no address for the user information and a token with no groups still logs in,
/// with no groups.
///
/// Break: ask for the user information although the metadata name no address of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_with_no_groups_logs_in_where_nothing_more_can_be_asked() {
    let fake = Fake::start().await;
    let mut claims = claims_of(&fake.issuer, "1");
    claims.as_object_mut().unwrap().remove("groups");
    *fake.answers.token.lock().unwrap() = Some(signed_token("one", &claims));
    let running = Running::start(&fake);
    let person = running.login().await.unwrap();
    assert_eq!(person.groups, Groups::NotSent);
    running.stopper.stop().await;
}

/// A token that names an unknown key makes one new read of the keys in a minute, also where that
/// read fails, and the provider is read again after 24 hours.
///
/// Break: read the keys at each unknown `kid`, or keep the provider for ever.
#[tokio::test]
async fn the_keys_are_read_again_once_a_minute_and_the_provider_after_a_day() {
    let fake = Fake::start().await;
    let token = signed_token("two", &claims_of(&fake.issuer, "1"));
    *fake.answers.token.lock().unwrap() = Some(token);
    let running = Running::start(&fake);
    let meta = "GET /.well-known/openid-configuration";
    assert_eq!(running.login().await, Err(Failed::ProviderDown));
    assert_eq!(fake.targets(), [meta, "POST /token", "GET /keys"]);

    later(Duration::from_secs(61)).await;
    fake.answers.keys_down.store(true, Ordering::Relaxed);
    for _ in 0..2 {
        assert_eq!(running.login().await, Err(Failed::ProviderDown));
    }
    assert_eq!(key_reads(&fake), 2);

    later(Duration::from_secs(61)).await;
    fake.answers.keys_down.store(false, Ordering::Relaxed);
    *fake.answers.kid.lock().unwrap() = "two";
    running.login().await.unwrap();
    assert_eq!(key_reads(&fake), 3);

    fake.asked.lock().unwrap().clear();
    later(Duration::from_secs(23 * 60 * 60)).await;
    running.login().await.unwrap();
    assert_eq!(fake.targets(), ["POST /token"]);
    fake.asked.lock().unwrap().clear();
    later(Duration::from_secs(60 * 60 + 1)).await;
    running.login().await.unwrap();
    assert_eq!(fake.targets(), [meta, "POST /token", "GET /keys"]);
    running.stopper.stop().await;
}

/// Logins at once make one read of the keys: the first read, and the read for a new key.
///
/// Breaks: let each login that finds the keys old read them, or let one that waited for another read
/// read them again.
#[tokio::test]
async fn logins_at_once_read_the_keys_once() {
    let fake = Fake::start().await;
    *fake.answers.token.lock().unwrap() = Some(id_token(&fake.issuer, "1"));
    fake.answers.keys_delay.store(300, Ordering::Relaxed);
    let running = Running::start(&fake);
    // The provider is kept from here, and no keys yet.
    let begin = Begin {
        mark: MARK,
        state: Secret::new(String::from("state-1")),
        nonce: Secret::new(String::from("nonce-1")),
        verifier: [3; 32],
        purpose: Purpose::Login,
    };
    running.control.begin(begin).await.unwrap();
    let (a, b, c, d) = tokio::join!(
        running.login(),
        running.login(),
        running.login(),
        running.login()
    );
    for answer in [a, b, c, d] {
        answer.unwrap();
    }
    assert_eq!(key_reads(&fake), 1);
    fake.answers.keys_delay.store(0, Ordering::Relaxed);
    later(Duration::from_secs(61)).await;
    let token = signed_token("two", &claims_of(&fake.issuer, "1"));
    *fake.answers.token.lock().unwrap() = Some(token);
    fake.answers.keys_delay.store(300, Ordering::Relaxed);
    let (a, b, c, d) = tokio::join!(
        running.login(),
        running.login(),
        running.login(),
        running.login()
    );
    for answer in [a, b, c, d] {
        assert_eq!(answer, Err(Failed::ProviderDown));
    }
    assert_eq!(key_reads(&fake), 2);
    running.stopper.stop().await;
}

/// A confirmation goes its own way: it needs the time of the login at the provider, which a login
/// does not.
///
/// Break: check the token of a confirmation as the token of a login.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirmation_needs_a_login_at_the_provider_since_it_began() {
    let fake = Fake::start().await;
    let mut claims = claims_of(&fake.issuer, "1");
    *fake.answers.token.lock().unwrap() = Some(signed_token("one", &claims));
    let running = Running::start(&fake);
    let confirm = Purpose::Confirmation {
        started_at: UnixSeconds::new(NOW),
    };
    let query = "state=state-1&code=code-1";
    running.login().await.unwrap();
    let answer = running.flow(MARK, confirm, query).await;
    assert_eq!(answer, Err(Failed::ProviderDown));
    claims["auth_time"] = serde_json::json!(NOW);
    *fake.answers.token.lock().unwrap() = Some(signed_token("one", &claims));
    let person = running.flow(MARK, confirm, query).await.unwrap();
    assert_eq!(person.subject, "1");
    running.stopper.stop().await;
}

/// A caller that goes away gives its place back, and an ask whose caller went away before its start
/// asks nothing.
///
/// Break: run an ask on although nobody waits for its answer.
#[tokio::test]
async fn a_caller_that_goes_away_leaves_its_place() {
    let fake = Fake::start().await;
    fake.answers.silent.store(true, Ordering::Relaxed);
    let running = Arc::new(Running::start(&fake));
    tokio::select! {
        biased;
        _ = running.login() => panic!("the fake never answers"),
        () = std::future::ready(()) => {}
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fake.targets(), Vec::<String>::new());

    let login = |running: &Arc<Running>| {
        let running = Arc::clone(running);
        tokio::spawn(async move { running.login().await })
    };
    let first: Vec<_> = (0..4).map(|_| login(&running)).collect();
    asked(&fake, 4).await;
    first[0].abort();
    let from = std::time::Instant::now();
    let fifth = login(&running);
    asked(&fake, 5).await;
    assert!(from.elapsed() < PLACE_WAIT, "{:?}", from.elapsed());
    for login in first.iter().chain([&fifth]) {
        login.abort();
    }
}

/// An ask of a caller that went away takes none of the sixteen places, so the ask behind it is taken.
///
/// Break: start the ask of a caller that went away.
#[tokio::test]
async fn an_ask_of_a_caller_that_went_away_takes_no_place() {
    let fake = Fake::start().await;
    fake.answers.silent.store(true, Ordering::Relaxed);
    let running = Arc::new(Running::start(&fake));
    let taken: Vec<_> = (0..15)
        .map(|_| {
            let running = Arc::clone(&running);
            tokio::spawn(async move { running.login().await })
        })
        .collect();
    asked(&fake, 4).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The two asks go into the queue with no turn of the task between them.
    tokio::select! {
        biased;
        _ = running.login() => panic!("the fake never answers"),
        () = std::future::ready(()) => {}
    }
    let last = tokio::time::timeout(Duration::from_millis(500), running.login()).await;
    assert!(last.is_err(), "refused at once: {last:?}");
    for login in taken {
        login.abort();
    }
}

/// Sixteen asks are taken at most. One more is answered at once.
///
/// Break: take every ask and let it wait for a place.
#[tokio::test(flavor = "multi_thread")]
async fn a_seventeenth_ask_is_answered_at_once() {
    let fake = Fake::start().await;
    fake.answers.silent.store(true, Ordering::Relaxed);
    let running = Arc::new(Running::start(&fake));
    let taken: Vec<_> = (0..16)
        .map(|_| {
            let running = Arc::clone(&running);
            tokio::spawn(async move { running.login().await })
        })
        .collect();
    asked(&fake, 4).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let from = std::time::Instant::now();
    assert_eq!(running.login().await, Err(Failed::ProviderDown));
    assert!(
        from.elapsed() < Duration::from_secs(2),
        "{:?}",
        from.elapsed()
    );
    for login in taken {
        login.abort();
    }
}

/// A stop ends an ask that runs, and its caller reads a provider that is down.
///
/// Break: wait for each ask at a stop, or leave its caller without an answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_answers_an_ask_that_runs() {
    let fake = Fake::start().await;
    fake.answers.silent.store(true, Ordering::Relaxed);
    let Running {
        control, stopper, ..
    } = Running::start(&fake);
    let begin = Begin {
        mark: MARK,
        state: Secret::new(String::from("state-1")),
        nonce: Secret::new(String::from("nonce-1")),
        verifier: [3; 32],
        purpose: Purpose::Login,
    };
    let waiting = tokio::spawn(async move { control.begin(begin).await });
    asked(&fake, 1).await;
    // Far less than the time of the ask, which the stop does not wait for.
    let stopped = tokio::time::timeout(Duration::from_secs(5), stopper.stop());
    stopped.await.expect("the stop waits for the ask that runs");
    let answer = tokio::time::timeout(Duration::from_secs(5), waiting).await;
    assert_eq!(answer.unwrap().unwrap().err(), Some(Failed::ProviderDown));
}

/// A gate of the reads of a trust store, which opens when this is dropped.
struct Opens(Arc<(Mutex<bool>, std::sync::Condvar)>);

impl Drop for Opens {
    fn drop(&mut self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
}

/// A read of the trust store that hangs ends the ask at its time and keeps its place, so no more
/// than four such reads run.
///
/// Break: wait for the read with no end, or free the place while the read runs.
#[tokio::test]
async fn a_hanging_trust_store_keeps_at_most_four_reads() {
    let fake = Fake::start().await;
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let reads = Arc::new(AtomicUsize::new(0));
    let (held, counted) = (Arc::clone(&gate), Arc::clone(&reads));
    // Opened also where the test fails, else the end of the runtime waits for the reads.
    let opens = Opens(Arc::clone(&gate));
    let authority = Arc::clone(&fake.authority);
    let running = Running::over(
        &fake,
        Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let mut open = held.0.lock().unwrap();
            while !*open {
                open = held.1.wait(open).unwrap();
            }
            authority.roots()
        }),
    );
    running.ways.set_routes(&Routes::direct());
    let control = running.control.clone();
    let check = Check {
        issuer: tadoru_core::login_provider::Issuer::parse(&fake.issuer).unwrap(),
        metadata_url: None,
        client_auth: ClientAuth::Post,
    };
    let first: Vec<_> = (0..4)
        .map(|_| {
            let (control, check) = (control.clone(), check.clone());
            tokio::spawn(async move { control.check(check).await })
        })
        .collect();
    while reads.load(Ordering::SeqCst) < 4 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    later(Duration::from_secs(16)).await;
    for check in first {
        let answer = tokio::time::timeout(Duration::from_secs(5), check).await;
        assert_eq!(
            answer.expect("the read has no end").unwrap(),
            Err(Failed::ProviderDown)
        );
    }
    assert_eq!(control.check(check).await, Err(Failed::ProviderDown));
    assert_eq!(reads.load(Ordering::SeqCst), 4);
    drop(opens);
    running.stopper.stop().await;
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
