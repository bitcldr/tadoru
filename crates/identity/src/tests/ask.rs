//! The requests, over loopback alone, with a host that follows a script.

mod host;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use host::{Act, Event, Front, Gate, Host, Identity, PATIENCE, Script};
use outbound::Credential;
use rcgen::date_time_ymd;
use serde_json::{Value, json};
use tadoru_core::{Bypass, Clock, Proxy, ProxyKind, RequestKind, Routes, Secret, UnixSeconds};
use tokio::time::Instant;

use super::fixtures::{
    METADATA, NOW, SETTINGS, Signer, claims, grant, provider, registration_parts, with,
};
use crate::ask::exchange::{Ask, Net, talk};
use crate::{
    ANSWER_MAX, AskDeadline, AskProblem, AskReason, AskStep, AskWay, Field, FlowProblem,
    HandshakeProblem, HttpsUrl, MetadataProblem, OauthError, PersonGroups, Provider,
    ProviderClient, ProviderKeys, Purpose, Registration, UrlProblem, UserinfoProblem,
};

/// Far more than a request on loopback takes.
fn long() -> AskDeadline {
    AskDeadline::after(PATIENCE)
}

/// A clock that only [`tokio::time::advance`] moves, so no time of a loaded machine ends a login.
///
/// A paused clock goes on by itself where the runtime has nothing to do, also while it waits for a
/// socket. It does not while a thread of the runtime is busy, and this holds one.
struct Clockwork(std::sync::mpsc::Sender<()>);

impl Clockwork {
    fn stopped() -> Self {
        tokio::time::pause();
        let (stop, wait) = channel::<()>();
        tokio::task::spawn_blocking(move || wait.recv());
        Self(stop)
    }

    /// The outcome of `work`, where the clock moves by `time` once `stage` is over.
    async fn moves<T>(
        &self,
        time: Duration,
        work: impl Future<Output = T>,
        stage: impl Future<Output = ()>,
    ) -> T {
        let _held = &self.0;
        let mover = async {
            stage.await;
            tokio::time::advance(time).await;
        };
        tokio::join!(work, mover).0
    }
}

/// Until `count` is `most`.
async fn counted(count: &AtomicUsize, most: usize) {
    let begun = std::time::Instant::now();
    while count.load(Ordering::SeqCst) < most {
        assert!(begun.elapsed() < PATIENCE);
        std::thread::sleep(Duration::from_millis(1));
        tokio::task::yield_now().await;
    }
}

/// Time of the machine for what a broken client would do. The right one passes however short it is.
async fn a_while() {
    for _ in 0..50 {
        std::thread::sleep(Duration::from_millis(1));
        tokio::task::yield_now().await;
    }
}

/// More than a whole login has.
const TOO_LONG: Duration = Duration::from_secs(16);

fn direct() -> Routes {
    Routes::direct()
}

/// The way of these routes, for a kind that they can send through a proxy.
fn way(routes: &Routes) -> AskWay<'_> {
    AskWay {
        routes,
        kind: RequestKind::SignIn,
        password: None,
    }
}

fn ok(body: &str) -> Vec<u8> {
    let length = body.len();
    format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{body}").into_bytes()
}

fn registration() -> Arc<Registration> {
    Arc::new(Registration::new(registration_parts()).unwrap())
}

fn id() -> Identity {
    Identity::of(&["id.example"])
}

/// The metadata request to a host that does `act`.
async fn metadata_of(act: Act, end: AskDeadline) -> Result<Provider, AskReason> {
    let identity = id();
    let host = Host::start(&identity, vec![act]);
    let client = Script::to(&host).client(&identity);
    let routes = direct();
    let read = client.provider(&registration(), way(&routes), end).await;
    read.map_err(|problem| {
        assert_eq!(problem.step, AskStep::Metadata);
        problem.reason
    })
}

async fn refused(answer: impl Into<Vec<u8>>) -> AskReason {
    metadata_of(Act::Say(answer.into()), long())
        .await
        .unwrap_err()
}

fn with_userinfo() -> Arc<Provider> {
    let me = json!({"userinfo_endpoint": "https://id.example/me?a=b"});
    provider(registration_parts(), me).unwrap()
}

fn tokens() -> String {
    tokens_of(&claims())
}

fn tokens_of(claims: &Value) -> String {
    let token = Signer::Ed.token(&Signer::Ed.header().to_string(), &claims.to_string());
    json!({"id_token": token, "access_token": "access-1", "token_type": "Bearer"}).to_string()
}

fn keys() -> ProviderKeys {
    ProviderKeys {
        mark: SETTINGS,
        jwks_uri: HttpsUrl::parse("https://id.example/keys").unwrap(),
        keys: super::fixtures::keys(),
    }
}

/// The texts were written by hand from the RFCs. Each host keeps the connection open after its
/// answer, so each request also shows that the end of the body is enough. Breaks: another method;
/// the secret in both places; wait for the close of the connection.
#[tokio::test]
async fn a_login_sends_these_four_requests() {
    let identity = id();
    let jwks = json!({"keys": [Signer::Ed.jwk()]}).to_string();
    let me = json!({"sub": "248289761001", "groups": ["home"]}).to_string();
    let endpoint = json!({"userinfo_endpoint": "https://id.example/me?a=b"});
    let document = with(serde_json::from_str(METADATA).unwrap(), endpoint).to_string();
    let host = Host::start(
        &identity,
        [&document, &jwks, &tokens(), &me]
            .map(|body| Act::Say(ok(body)))
            .to_vec(),
    );
    let script = Script::to(&host);
    let client = script.client(&identity);
    let routes = direct();
    let (way, end) = (way(&routes), long());
    let provider = client.provider(&registration(), way, end).await.unwrap();
    let provider = Arc::new(provider);
    let keys = client.keys(&provider, way, end).await.unwrap();
    let redemption = client
        .redeem(grant(&provider, Purpose::Login), way, end)
        .await
        .unwrap();
    let checked = redemption
        .login(&keys, UnixSeconds::new(NOW), Clock::Synchronized)
        .unwrap();
    let login = client.userinfo(checked, way, end).await.unwrap();
    let home = PersonGroups::Sent {
        names: vec!["home".to_owned()],
        cut: false,
    };
    assert!(login.person().groups() == &home);

    let get = |target: &str, more: &str| {
        format!(
            "GET {target} HTTP/1.1\r\nhost: id.example\r\naccept: application/json\r\n\
             accept-encoding: identity\r\nuser-agent: tadoru/test\r\n{more}\r\n"
        )
    };
    let form = "grant_type=authorization_code&code=code-1\
                &redirect_uri=https%3A%2F%2Fdns1.lan%3A5343%2Fapi%2Fsession%2Foidc%2Fcallback\
                &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let post = format!(
        "POST /token HTTP/1.1\r\nhost: id.example\r\naccept: application/json\r\n\
         accept-encoding: identity\r\nuser-agent: tadoru/test\r\n\
         authorization: Basic dGFkb3J1OmElMjViJTJCYyUzQWQrJUMzJUE5\r\n\
         content-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\n\r\n{form}",
        form.len()
    );
    assert_eq!(
        host.requests(4),
        [
            get("/o/tadoru/.well-known/openid-configuration", ""),
            get("/keys", ""),
            post,
            get("/me?a=b", "authorization: Bearer access-1\r\n"),
        ]
    );
    assert_eq!(script.lookups(), ["id.example"; 4]);
    assert_eq!(script.sockets(), 4);
}

/// The check of settings asks for the metadata and the keys, and nothing that it sends holds a
/// secret: it takes none. Break: ask the token endpoint too, or send a header of `authorization`.
#[tokio::test]
async fn the_check_of_settings_asks_two_requests_with_no_secret() {
    let identity = id();
    let jwks = json!({"keys": [Signer::Ed.jwk()]}).to_string();
    let host = Host::start(
        &identity,
        [METADATA, &jwks].map(|body| Act::Say(ok(body))).to_vec(),
    );
    let script = Script::to(&host);
    let client = script.client(&identity);
    let routes = direct();
    let parts = registration_parts();
    let metadata = client
        .check(&parts.issuer, None, way(&routes), long())
        .await
        .unwrap();
    assert_eq!(metadata.issuer(), &parts.issuer);
    let requests = host.requests(2);
    assert!(requests[0].starts_with("GET /o/tadoru/.well-known/openid-configuration "));
    assert!(requests[1].starts_with("GET /keys "));
    for request in requests {
        assert!(!request.contains("authorization"), "{request}");
    }
    assert_eq!(script.sockets(), 2);
}

/// Break: take the metadata without the rules that a login holds them to.
#[tokio::test]
async fn the_check_holds_the_metadata_to_the_rules_of_a_login() {
    let identity = id();
    let plain = json!({"code_challenge_methods_supported": ["plain"]});
    let document = with(serde_json::from_str(METADATA).unwrap(), plain).to_string();
    let host = Host::start(&identity, vec![Act::Say(ok(&document))]);
    let client = Script::to(&host).client(&identity);
    let routes = direct();
    let problem = client
        .check(&registration_parts().issuer, None, way(&routes), long())
        .await
        .unwrap_err();
    assert_eq!(problem.step, AskStep::Metadata);
    assert_eq!(problem.reason, AskReason::Provider(FlowProblem::NoS256));
}

/// A provider with no key that this server can check a signature with is no provider to set up.
/// Break: take any list of keys.
#[tokio::test]
async fn the_check_needs_one_key_that_can_check_a_signature() {
    for keys in [json!([]), json!([{"kty": "oct", "k": "c2VjcmV0"}])] {
        let identity = id();
        let jwks = json!({"keys": keys}).to_string();
        let answers = [METADATA, &jwks].map(|body| Act::Say(ok(body))).to_vec();
        let host = Host::start(&identity, answers);
        let client = Script::to(&host).client(&identity);
        let routes = direct();
        let problem = client
            .check(&registration_parts().issuer, None, way(&routes), long())
            .await
            .unwrap_err();
        assert_eq!(
            (problem.step, problem.reason),
            (AskStep::Keys, AskReason::NoSigningKey),
            "{keys}"
        );
    }
}

/// Break: ask the standard address all the same.
#[tokio::test]
async fn the_settings_can_name_where_the_metadata_are() {
    let identity = Identity::of(&["meta.example"]);
    let host = Host::start(&identity, vec![Act::Say(ok(METADATA))]);
    let script = Script::default().with("meta.example", Some(host.port));
    let mut parts = registration_parts();
    parts.metadata_url = Some(HttpsUrl::parse("https://meta.example:8443/x?y").unwrap());
    let registration = Arc::new(Registration::new(parts).unwrap());
    let routes = direct();
    let client = script.client(&identity);
    client
        .provider(&registration, way(&routes), long())
        .await
        .unwrap();
    let request = host.request();
    assert!(
        request.starts_with("GET /x?y HTTP/1.1\r\nhost: meta.example:8443\r\n"),
        "{request}"
    );
}

/// The clock moves where the host says how far it is. The body of the last one comes in small parts,
/// and some of them between the two moves. Break: a time for each step in place of one end.
#[tokio::test]
async fn a_slow_provider_ends_with_the_time_of_the_login() {
    let head = b"HTTP/1.1 200 OK\r\ncontent-length: 5000\r\n\r\n".to_vec();
    let drip = Act::Repeat(head, b" ".to_vec(), Duration::from_millis(5));
    let clock = Clockwork::stopped();
    for (act, reached) in [
        (Act::NoHandshake, false),
        (Act::Say(Vec::new()), true),
        (Act::Say(b"HTTP/1.1 200 OK\r\nx: ".to_vec()), true),
        (drip, true),
    ] {
        let identity = id();
        let host = Host::start(&identity, vec![act]);
        let client = Script::to(&host).client(&identity);
        let routes = direct();
        let settings = registration();
        let ask = client.provider(&settings, way(&routes), AskDeadline::start());
        let stage = async {
            let event = host.reached().await;
            assert_eq!(matches!(event, Event::Request(..)), reached, "{event:?}");
            tokio::time::advance(Duration::from_secs(8)).await;
            a_while().await;
        };
        let read = clock.moves(Duration::from_secs(8), ask, stage).await;
        assert_eq!(read.unwrap_err().reason, AskReason::TimedOut);
        assert_eq!(host.event(), Event::Closed);
    }
}

/// A lookup and a socket that never end. Break: leave the lookup out of the time.
#[tokio::test]
async fn a_lookup_and_a_connection_end_with_the_login_too() {
    let (gate, open) = Gate::new();
    let begun = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&begun);
    let stuck = Net::new(
        move |_, _| {
            count.fetch_add(1, Ordering::SeqCst);
            gate.wait();
            Ok(Vec::new())
        },
        |_| panic!("no address was found"),
    );
    let count = Arc::clone(&begun);
    let pending = Net::new(
        |_, port| Ok(vec![([192, 0, 2, 1], port).into()]),
        move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        },
    );
    let clock = Clockwork::stopped();
    let routes = direct();
    for (at, net) in [(1, stuck), (2, pending)] {
        let client = ProviderClient::with_net(id().roots(), "test", net);
        let settings = registration();
        let ask = client.provider(&settings, way(&routes), AskDeadline::start());
        let read = clock.moves(TOO_LONG, ask, counted(&begun, at)).await;
        assert_eq!(read.unwrap_err().reason, AskReason::TimedOut);
    }
    drop(open);
}

/// An address that reads is one that a request can go to: each octet of ASCII, in the path and in the
/// query, and in the metadata address that comes from an issuer. Break: a rule of the address that takes
/// more than the HTTP library does.
#[test]
fn each_address_that_reads_makes_a_request() {
    let sent = |url: &HttpsUrl| {
        let request = Ask::get(url)
            .request("test")
            .unwrap_or_else(|| panic!("{url:?}"));
        assert_eq!(request.uri().to_string(), url.target(), "{url:?}");
    };
    let mut read = 0;
    for octet in 0..=0x7f_u8 {
        let octet = char::from(octet);
        for rest in [
            format!("{octet}"),
            format!("?{octet}"),
            format!("a{octet}b?c{octet}d"),
            format!("%{octet}a"),
            format!("?%a{octet}"),
        ] {
            let text = format!("https://id.example/{rest}");
            if let Ok(url) = HttpsUrl::parse(&text) {
                sent(&url);
                read += 1;
            }
            if let Ok(issuer) = tadoru_core::login_provider::Issuer::parse(&text) {
                sent(&issuer.metadata_url());
            }
        }
    }
    assert!(read > 250, "{read}");
    for text in [
        "https://id.example",
        "https://[2001:db8::1]:8443?a",
        "https://192.0.2.1",
    ] {
        sent(&HttpsUrl::parse(text).unwrap());
    }
}

/// The runtime has one thread for lookups, and it is busy. Break: only drop the task of the lookup,
/// which then begins later.
#[test]
fn a_lookup_that_did_not_begin_ends_with_its_request() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (gate, open) = Gate::new();
        let busy = tokio::task::spawn_blocking(move || gate.wait());
        let begun = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&begun);
        let net = Net::new(
            move |_, _| {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            },
            |_| panic!("no address was found"),
        );
        let client = ProviderClient::with_net(id().roots(), "test", net);
        let (routes, settings) = (direct(), registration());
        {
            let mut ask = std::pin::pin!(client.provider(&settings, way(&routes), long()));
            let first = std::future::poll_fn(|context| {
                std::task::Poll::Ready(ask.as_mut().poll(context).is_pending())
            });
            assert!(first.await);
        }
        drop(open);
        busy.await.unwrap();
        // The thread takes its work in order, so an earlier lookup would have begun.
        tokio::task::spawn_blocking(|| {}).await.unwrap();
        assert_eq!(begun.load(Ordering::SeqCst), 0);
        let read = client.provider(&settings, way(&routes), long()).await;
        assert_eq!(read.unwrap_err().reason, AskReason::Lookup);
        assert_eq!(begun.load(Ordering::SeqCst), 1);
    });
}

/// Two addresses that never answer, on a clock that runs only while nothing else does. Break: let the
/// first address have the whole time.
#[tokio::test(start_paused = true)]
async fn an_address_that_never_answers_leaves_time_for_the_next() {
    let dialed = Arc::new(Mutex::new(Vec::new()));
    let begun = Instant::now();
    let times = Arc::clone(&dialed);
    let net = Net::new(
        |_, port| Ok((1..=2).map(|end| ([192, 0, 2, end], port).into()).collect()),
        move |_| {
            times.lock().unwrap().push(begun.elapsed().as_secs());
            Box::pin(std::future::pending())
        },
    );
    let client = ProviderClient::with_net(id().roots(), "test", net);
    let routes = direct();
    let end = AskDeadline::start();
    let read = client.provider(&registration(), way(&routes), end).await;
    assert_eq!(read.unwrap_err().reason, AskReason::Connect);
    assert_eq!(*dialed.lock().unwrap(), [0, 5]);
    // The rest of the 15 seconds is less than the time of two addresses.
    let read = client.provider(&registration(), way(&routes), end).await;
    assert_eq!(read.unwrap_err().reason, AskReason::TimedOut);
    assert_eq!(begun.elapsed().as_secs(), 15);
}

/// Each of the two takes 8 of the 15 seconds. The second answer is ready once the time is over. Break:
/// a new end for each request.
#[tokio::test]
async fn the_requests_of_a_login_share_one_end() {
    let identity = id();
    let gates = [Gate::new(), Gate::new()];
    let slow = |at: usize, body: &str| Act::SayBehind(gates[at].0.clone(), ok(body));
    let host = Host::start(&identity, vec![slow(0, METADATA), slow(1, "{\"keys\":[]}")]);
    let client = Script::to(&host).client(&identity);
    let (routes, settings) = (direct(), registration());
    let clock = Clockwork::stopped();
    let end = AskDeadline::start();
    let half = Duration::from_secs(8);
    let stage = |at: usize| {
        let (host, open) = (&host, &gates[at].1);
        async move {
            while !matches!(host.reached().await, Event::Request(..)) {}
            tokio::time::advance(half).await;
            open.send(()).unwrap();
        }
    };
    let ask = client.provider(&settings, way(&routes), end);
    let read = clock.moves(Duration::ZERO, ask, stage(0)).await.unwrap();
    let ask = client.keys(&read, way(&routes), end);
    let keys = clock.moves(Duration::ZERO, ask, stage(1)).await;
    let keys = keys.unwrap_err();
    assert_eq!(
        (keys.step, keys.reason),
        (AskStep::Keys, AskReason::TimedOut)
    );
}

/// The time ends while the socket opens. Breaks: look at the clock only after a poll, or only before
/// it.
#[tokio::test]
async fn nothing_is_written_after_the_end() {
    let identity = id();
    let host = Host::start(&identity, vec![Act::Say(ok(&tokens()))]);
    let script = Script::to(&host);
    let port = host.port;
    let net = Net::new(
        |_, port| Ok(vec![([192, 0, 2, 1], port).into()]),
        move |_| {
            Box::pin(async move {
                let socket = tokio::net::TcpStream::connect(("127.0.0.1", port)).await;
                tokio::time::advance(TOO_LONG).await;
                socket
            })
        },
    );
    let _clock = Clockwork::stopped();
    let client = ProviderClient::with_net(identity.roots(), "test", net);
    let routes = direct();
    let code = grant(&with_userinfo(), Purpose::Login);
    let read = client
        .redeem(code, way(&routes), AskDeadline::start())
        .await;
    assert_eq!(read.unwrap_err().reason, AskReason::TimedOut);
    assert_eq!(host.event(), Event::NoTls);

    // The time ends in the same poll that ends the request, for another reason.
    let refusing = Net::new(
        |_, port| Ok(vec![([192, 0, 2, 1], port).into()]),
        |_| {
            Box::pin(async {
                let mut jump = Box::pin(tokio::time::advance(TOO_LONG));
                std::future::poll_fn(|context| {
                    let _ = jump.as_mut().poll(context);
                    std::task::Poll::Ready(())
                })
                .await;
                Err(std::io::ErrorKind::ConnectionRefused.into())
            })
        },
    );
    let client = ProviderClient::with_net(identity.roots(), "test", refusing);
    let end = AskDeadline::start();
    let read = client.provider(&registration(), way(&routes), end).await;
    assert_eq!(read.unwrap_err().reason, AskReason::TimedOut);

    // An end that passed before the start: no lookup, too.
    let over = AskDeadline::after(Duration::ZERO);
    let client = script.client(&identity);
    let read = client.provider(&registration(), way(&routes), over).await;
    assert_eq!(read.unwrap_err().reason, AskReason::TimedOut);
    assert!(script.lookups().is_empty());
}

/// Break: run the connection in a task of its own.
#[tokio::test]
async fn a_request_that_is_dropped_closes_its_socket() {
    let identity = id();
    let host = Host::start(&identity, vec![Act::Say(Vec::new())]);
    let client = Script::to(&host).client(&identity);
    let task = tokio::spawn(async move {
        let routes = Routes::direct();
        let _ = client.provider(&registration(), way(&routes), long()).await;
    });
    let host = tokio::task::spawn_blocking(move || {
        host.request();
        host
    })
    .await
    .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(host.event(), Event::Closed);
}

/// The five requests give up, and four lookups still run. Breaks: give the place back with the
/// request; no bound at all.
#[tokio::test]
async fn a_lookup_keeps_its_place_until_it_ends() {
    let begun = Arc::new(AtomicUsize::new(0));
    let (gate, open) = Gate::new();
    let count = Arc::clone(&begun);
    let net = Net::new(
        move |_, _| {
            count.fetch_add(1, Ordering::SeqCst);
            gate.wait();
            Err(std::io::ErrorKind::NotFound.into())
        },
        |_| panic!("no address was found"),
    );
    let client = ProviderClient::with_net(id().roots(), "test", net);
    let ask = || {
        let client = client.clone();
        async move {
            let routes = Routes::direct();
            let end = AskDeadline::start();
            let read = client.provider(&registration(), way(&routes), end).await;
            read.unwrap_err().reason
        }
    };
    let clock = Clockwork::stopped();
    let four = async { tokio::join!(ask(), ask(), ask(), ask()) };
    let (a, b, c, d) = clock.moves(TOO_LONG, four, counted(&begun, 4)).await;
    assert_eq!([a, b, c, d], [const { AskReason::TimedOut }; 4]);
    let fifth = clock.moves(TOO_LONG, ask(), a_while()).await;
    assert_eq!(fifth, AskReason::TimedOut);
    assert_eq!(begun.load(Ordering::SeqCst), 4);
    drop(open);
    assert_eq!(ask().await, AskReason::Lookup);
    assert_eq!(begun.load(Ordering::SeqCst), 5);
}

/// The answer never comes to an end, and no head of it is long. Break: count the body alone.
#[tokio::test]
async fn all_that_a_connection_gives_has_a_bound() {
    let early = format!(
        "HTTP/1.1 103 Early Hints\r\nlink: {}\r\n\r\n",
        "a".repeat(4096)
    );
    let flood = Act::Repeat(Vec::new(), early.clone().into(), Duration::ZERO);
    assert_eq!(
        metadata_of(flood, long()).await.unwrap_err(),
        AskReason::TooLong
    );
    // The bound is passed in the body, which is within its own bound. With fewer heads before it, the
    // same body is good.
    for (heads, good) in [(200, true), (240, false)] {
        let mut answer = early.repeat(heads).into_bytes();
        answer.extend(ok(&padded(200 * 1024)));
        match metadata_of(Act::Say(answer), long()).await {
            Ok(_) => assert!(good),
            Err(reason) => assert_eq!((reason, good), (AskReason::TooLong, false)),
        }
    }
}

/// The stream is ready and the time is over, as where the end of TLS and the first octet of the request
/// fall into one poll. Break: write with no look at the clock.
#[tokio::test(start_paused = true)]
async fn a_credential_does_not_leave_after_the_end() {
    use tokio::io::AsyncReadExt as _;
    let url = HttpsUrl::parse("https://id.example/token").unwrap();
    let request = || {
        let mut ask = Ask::get(&url);
        ask.authorization = Some("Basic c2VjcmV0".to_owned().into());
        ask.form = Some("code=code-1".to_owned().into());
        ask.request("test").unwrap()
    };
    for (left, sent) in [(1, true), (0, false)] {
        let (client, mut provider) = tokio::io::duplex(4096);
        let end = Instant::now() + Duration::from_secs(left);
        let _ = tokio::time::timeout(Duration::from_millis(1), talk(client, request(), true, end))
            .await;
        let mut octets = Vec::new();
        provider.read_to_end(&mut octets).await.unwrap();
        assert_eq!(!octets.is_empty(), sent);
    }
}

/// Break: put the value in as any other.
#[test]
fn the_credential_is_marked_as_sensitive() {
    let url = HttpsUrl::parse("https://id.example/token").unwrap();
    let mut ask = Ask::get(&url);
    ask.authorization = Some("Bearer MARKED".to_owned().into());
    let request = ask.request("test").unwrap();
    assert_eq!(request.headers()["authorization"], "Bearer MARKED");
    assert!(request.headers()["authorization"].is_sensitive());
    assert!(!format!("{request:?}").contains("MARKED"));
}

/// The metadata with blanks up to `length` octets.
fn padded(length: usize) -> String {
    format!("{METADATA}{}", " ".repeat(length - METADATA.len()))
}

fn chunked(body: &str, trailers: &str) -> Vec<u8> {
    let mut answer = String::from("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n");
    for part in body.as_bytes().chunks(50_000) {
        let part = std::str::from_utf8(part).unwrap();
        answer.push_str(&format!("{:x}\r\n{part}\r\n", part.len()));
    }
    answer.push_str(&format!("0\r\n{trailers}\r\n"));
    answer.into_bytes()
}

/// The reader of the metadata has the same bound and another reason. Breaks: read all and compare
/// then; trust the length that the host says.
#[tokio::test]
async fn a_large_answer_is_refused_where_it_passes_the_bound() {
    let until_close = |body: &str| format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes();
    let (most, more) = (padded(ANSWER_MAX), padded(ANSWER_MAX + 1));
    for good in [ok(&most), chunked(&most, ""), until_close(&most)] {
        assert!(metadata_of(Act::SayAndEnd(good), long()).await.is_ok());
    }
    for bad in [ok(&more), chunked(&more, ""), until_close(&more)] {
        let read = metadata_of(Act::SayAndEnd(bad), long()).await;
        assert_eq!(read.unwrap_err(), AskReason::TooLong);
    }
    // A length past the bound is enough, with no octet of the body.
    let length = ANSWER_MAX + 1;
    let said = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n");
    assert_eq!(refused(said).await, AskReason::TooLong);
    // One that never ends.
    let head = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    let flood = Act::Repeat(head, vec![b' '; 10_000], Duration::ZERO);
    let read = metadata_of(flood, long()).await;
    assert_eq!(read.unwrap_err(), AskReason::TooLong);
}

/// Break: no bound for the trailers.
#[tokio::test]
async fn the_head_and_the_trailers_have_a_bound() {
    let field = |length| format!("x: {}\r\n", "a".repeat(length));
    let small = chunked(METADATA, "content-encoding: gzip\r\n");
    assert!(metadata_of(Act::Say(small), long()).await.is_ok());
    let large = chunked(METADATA, &field(70 * 1024));
    assert_eq!(refused(large).await, AskReason::Cut);
    let head = format!("HTTP/1.1 200 OK\r\n{}", field(70 * 1024));
    assert_eq!(refused(head).await, AskReason::Head);
    assert_eq!(refused("no HTTP\r\n\r\n").await, AskReason::Head);
}

/// Breaks: read the first field alone; take a coding that this server cannot count.
#[tokio::test]
async fn a_compressed_answer_is_refused() {
    let with_fields = |fields: &str| {
        let length = METADATA.len();
        format!("HTTP/1.1 200 OK\r\n{fields}content-length: {length}\r\n\r\n{METADATA}")
    };
    for fields in [
        "content-encoding: gzip\r\n",
        "content-encoding: identity\r\ncontent-encoding: br\r\n",
        "content-encoding: identity, GZIP\r\n",
        "content-encoding: \u{e9}\r\n",
    ] {
        assert_eq!(
            refused(with_fields(fields)).await,
            AskReason::Encoded,
            "{fields}"
        );
    }
    let plain = with_fields("content-encoding: Identity\r\ncontent-encoding:\r\n");
    assert!(metadata_of(Act::Say(plain.into()), long()).await.is_ok());
    for kind in ["application/jwt", "Application/JWT ; charset=utf-8"] {
        let signed = with_fields(&format!("content-type: {kind}\r\n"));
        assert_eq!(refused(signed).await, AskReason::Jwt);
    }
}

/// The JSON is whole each time, so only the end of the answer is missing. Break: take a body that was
/// cut.
#[tokio::test]
async fn an_answer_that_is_cut_is_refused() {
    let long_length = METADATA.len() + 1;
    let short = format!("HTTP/1.1 200 OK\r\ncontent-length: {long_length}\r\n\r\n{METADATA}");
    let until_close = format!("HTTP/1.1 200 OK\r\n\r\n{METADATA}");
    let no_last_chunk = chunked(METADATA, "");
    let no_last_chunk = no_last_chunk[..no_last_chunk.len() - 5].to_vec();
    for act in [
        Act::SayAndEnd(short.into()),
        Act::SayAndEnd(no_last_chunk),
        Act::SayAndDrop(until_close.into()),
        Act::SayAndEnd(Vec::new()),
        Act::SayAndEnd(b"HTTP/1.1 200 OK\r\n".to_vec()),
    ] {
        let read = metadata_of(act, long()).await;
        assert_eq!(read.unwrap_err(), AskReason::Cut);
    }
}

/// The other host is there and would answer. Break: follow the redirect.
#[tokio::test]
async fn no_redirect_is_followed() {
    let identity = Identity::of(&["id.example", "other.example"]);
    for status in [301, 302, 303, 307, 308] {
        for location in ["https://other.example/token", "/token2"] {
            let other = Host::start(&identity, vec![Act::Say(ok(&tokens()))]);
            // The host says no length of the body: the answer is refused before it.
            let answer = format!("HTTP/1.1 {status} Moved\r\nlocation: {location}\r\n\r\n");
            let host = Host::start(
                &identity,
                vec![Act::Say(answer.into()), Act::Say(ok(&tokens()))],
            );
            let script = Script::to(&host).with("other.example", Some(other.port));
            let client = script.client(&identity);
            let routes = direct();
            let code = grant(&with_userinfo(), Purpose::Login);
            let read = client.redeem(code, way(&routes), long()).await.unwrap_err();
            assert_eq!(
                (read.step, read.reason),
                (AskStep::Token, AskReason::Redirect)
            );
            assert_eq!(host.requests(1).len(), 1);
            assert_eq!((script.sockets(), script.lookups().len()), (1, 1));
            assert!(other.silent());
        }
    }
}

/// None of them has a body that ends, so a client that reads one waits. Break: read the body first.
#[tokio::test]
async fn another_status_ends_the_request() {
    for status in [101, 201, 204, 206, 400, 401, 404, 500, 503] {
        let answer = format!("HTTP/1.1 {status} x\r\ncontent-length: 9\r\n\r\n");
        assert_eq!(refused(answer).await, AskReason::Status(status));
    }
    // What comes before the answer is no answer.
    let mut early = b"HTTP/1.1 103 Early Hints\r\nlink: x\r\n\r\n".to_vec();
    early.extend(ok(METADATA));
    assert!(metadata_of(Act::Say(early), long()).await.is_ok());
}

/// Breaks: a verifier that says yes; a request before the end of the handshake.
#[tokio::test]
async fn a_wrong_certificate_gets_no_octet_of_the_request() {
    let old = Identity::changed(&["id.example"], |params| {
        params.not_before = date_time_ymd(2019, 1, 1);
        params.not_after = date_time_ymd(2020, 1, 1);
    });
    let new = Identity::changed(&["id.example"], |params| {
        params.not_before = date_time_ymd(4000, 1, 1);
        params.not_after = date_time_ymd(4001, 1, 1);
    });
    let stranger = Identity::common_name(&["id.example"], "another authority");
    for (identity, trusted, problem) in [
        (
            Identity::of(&["other.example"]),
            None,
            HandshakeProblem::WrongName,
        ),
        (
            Identity::of(&["192.0.2.1"]),
            None,
            HandshakeProblem::WrongName,
        ),
        (id(), Some(stranger), HandshakeProblem::UnknownIssuer),
        (old, None, HandshakeProblem::Expired),
        (new, None, HandshakeProblem::NotYetValid),
    ] {
        let host = Host::start(&identity, vec![Act::Say(ok(&tokens()))]);
        let client = Script::to(&host).client(trusted.as_ref().unwrap_or(&identity));
        let routes = direct();
        let code = grant(&with_userinfo(), Purpose::Login);
        let read = client.redeem(code, way(&routes), long()).await;
        assert_eq!(read.unwrap_err().reason, AskReason::Tls(problem));
        assert_eq!(host.event(), Event::NoTls);
    }
}

/// An endpoint with `http` stops at the reader, so nothing goes to it. Break: take the scheme.
#[tokio::test]
async fn an_endpoint_in_the_clear_gets_no_request() {
    for (name, field) in [
        ("token_endpoint", Field::TokenEndpoint),
        ("jwks_uri", Field::JwksUri),
        ("userinfo_endpoint", Field::UserinfoEndpoint),
    ] {
        let identity = id();
        let clear = json!({name: "http://id.example/x"});
        let document = with(serde_json::from_str(METADATA).unwrap(), clear).to_string();
        let host = Host::start(&identity, vec![Act::Say(ok(&document))]);
        let script = Script::to(&host);
        let routes = direct();
        let client = script.client(&identity);
        let read = client.provider(&registration(), way(&routes), long()).await;
        let problem = MetadataProblem::Address(field, UrlProblem::NotHttps);
        assert_eq!(read.unwrap_err().reason, AskReason::Metadata(problem));
        assert_eq!(script.sockets(), 1);
    }
}

/// Both addresses lead to a host that would answer. Break: try the next address after a failure of
/// the request.
#[tokio::test]
async fn a_token_request_is_sent_once() {
    let identity = id();
    let answers = vec![Act::SayAndDrop(Vec::new()), Act::Say(ok(&tokens()))];
    let host = Host::start(&identity, answers);
    let script = Script::to(&host).with("id.example", Some(host.port));
    let routes = direct();
    let code = grant(&with_userinfo(), Purpose::Login);
    let read = script
        .client(&identity)
        .redeem(code, way(&routes), long())
        .await;
    assert_eq!(read.unwrap_err().reason, AskReason::Cut);
    assert_eq!(host.requests(1).len(), 1);
    assert_eq!(script.sockets(), 1);

    // An address where nobody listens got no octet, so the next one is asked.
    let host = Host::start(&identity, vec![Act::Say(ok(&tokens()))]);
    let script = Script::default()
        .with("id.example", None)
        .with("id.example", Some(host.port));
    let code = grant(&with_userinfo(), Purpose::Login);
    let read = script
        .client(&identity)
        .redeem(code, way(&routes), long())
        .await;
    assert!(read.is_ok());
    assert_eq!(script.sockets(), 2);
    // And with no address at all.
    let nobody = Script::default().with("id.example", None);
    let client = nobody.client(&identity);
    let read = client.provider(&registration(), way(&routes), long()).await;
    assert_eq!(read.unwrap_err().reason, AskReason::Connect);
}

/// Break: read the body of a refusal in each step.
#[tokio::test]
async fn a_refusal_of_the_token_endpoint_says_why() {
    let body = r#"{"error":"invalid_grant"}"#;
    for (status, body, reason) in [
        (400, body, AskReason::Refused(OauthError::InvalidGrant)),
        (401, body, AskReason::Refused(OauthError::InvalidGrant)),
        (400, "<html>", AskReason::Status(400)),
        (403, body, AskReason::Status(403)),
    ] {
        let identity = id();
        let length = body.len();
        let answer = format!("HTTP/1.1 {status} x\r\ncontent-length: {length}\r\n\r\n{body}");
        let host = Host::start(&identity, vec![Act::Say(answer.into())]);
        let routes = direct();
        let code = grant(&with_userinfo(), Purpose::Login);
        let client = Script::to(&host).client(&identity);
        let read = client.redeem(code, way(&routes), long()).await;
        assert_eq!(read.unwrap_err().reason, reason);
    }
}

/// The userinfo request of a login whose ID token has these claims, to a host that does `act`.
async fn userinfo(
    provider: &Arc<Provider>,
    claims: &Value,
    act: Act,
) -> (Result<(), AskProblem>, Script) {
    let identity = id();
    let host = Host::start(&identity, vec![act]);
    let script = Script::to(&host);
    let routes = direct();
    let redemption = crate::Redemption::read(
        grant(provider, Purpose::Login),
        tokens_of(claims).as_bytes(),
    )
    .unwrap();
    let keys = keys();
    let checked = redemption
        .login(&keys, UnixSeconds::new(NOW), Clock::Synchronized)
        .unwrap();
    let client = script.client(&identity);
    let read = client.userinfo(checked, way(&routes), long()).await;
    (read.map(drop), script)
}

#[tokio::test]
async fn userinfo_of_another_person_or_with_no_endpoint_gives_no_person() {
    let other = r#"{"sub":"other","groups":["admins"]}"#;
    let (read, _) = userinfo(&with_userinfo(), &claims(), Act::Say(ok(other))).await;
    let problem = read.unwrap_err();
    assert_eq!(problem.step, AskStep::Userinfo);
    let another = AskReason::Userinfo(UserinfoProblem::AnotherPerson);
    assert_eq!(problem.reason, another);

    let refused = b"HTTP/1.1 401 x\r\ncontent-length: 0\r\n\r\n".to_vec();
    let (read, _) = userinfo(&with_userinfo(), &claims(), Act::Say(refused)).await;
    assert_eq!(read.unwrap_err().reason, AskReason::Status(401));

    let silent = provider(registration_parts(), json!({})).unwrap();
    let (read, script) = userinfo(&silent, &claims(), Act::Say(ok(other))).await;
    assert_eq!(read.unwrap_err().reason, AskReason::NoUserinfo);
    assert_eq!(script.sockets(), 0);
}

/// Any form of the claim counts. Break: ask wherever there is an endpoint.
#[tokio::test]
async fn an_id_token_with_groups_keeps_the_access_token_here() {
    for groups in [json!(["home"]), json!([]), json!(7)] {
        let claims = with(claims(), json!({"groups": groups}));
        let (read, script) = userinfo(&with_userinfo(), &claims, Act::Say(ok("{}"))).await;
        assert_eq!(read, Ok(()));
        assert_eq!((script.sockets(), script.lookups().len()), (0, 0));
    }
}

fn proxied(kind: ProxyKind, bypass: &[&str], user: Option<&str>) -> Routes {
    let bypass = bypass.iter().map(|entry| Bypass::parse(entry).unwrap());
    Routes::new(
        Some(Proxy::new(kind, ([192, 0, 2, 9], 3128).into()).unwrap()),
        vec![RequestKind::SignIn],
        bypass.collect(),
        user.map(str::to_owned),
    )
    .unwrap()
}

/// The proxy gets the name, its own login and no octet of the request. Breaks: look the name up; go
/// direct where the proxy refuses; send the password of the proxy to the provider.
#[tokio::test]
async fn a_request_goes_through_the_proxy_with_the_name() {
    let identity = id();
    let password = Credential::Password(Secret::new("proxy-pass"));
    let routes = proxied(
        ProxyKind::Http,
        &["192.0.2.0/24", "other.example"],
        Some("me"),
    );
    let way = AskWay {
        password: Some(&password),
        ..way(&routes)
    };
    let front = |front| Host::behind(front, &identity, vec![Act::Say(ok(METADATA))]);
    let host = front(Front::Proxy);
    // The one lookup of the script has no name, and each address goes to the proxy.
    let through = |host: &Host| {
        Script::default()
            .with("nobody", None)
            .with("x", Some(host.port))
    };
    let net = |host: &Host| {
        let script = through(host);
        let (port, opened) = (host.port, Arc::clone(&script.opened));
        let looked_up = Arc::clone(&script.looked_up);
        let net = Net::new(
            move |name, _| {
                looked_up.lock().unwrap().push(name.to_owned());
                Err(std::io::ErrorKind::NotFound.into())
            },
            move |at| {
                opened.lock().unwrap().push(at);
                Box::pin(tokio::net::TcpStream::connect(("127.0.0.1", port)))
            },
        );
        (
            ProviderClient::with_net(identity.roots(), "test", net),
            script,
        )
    };
    let (client, script) = net(&host);
    client.provider(&registration(), way, long()).await.unwrap();
    let Event::Tunnel(head) = host.event() else {
        panic!("no tunnel");
    };
    assert!(
        head.starts_with("CONNECT id.example:443 HTTP/1.1\r\n"),
        "{head}"
    );
    // base64 of `me:proxy-pass`.
    assert!(head.contains("Basic bWU6cHJveHktcGFzcw=="), "{head}");
    let request = host.request();
    assert!(request.starts_with("GET /o/tadoru/"), "{request}");
    assert!(
        !request.to_lowercase().contains("authorization"),
        "{request}"
    );
    assert!(script.lookups().is_empty());
    assert_eq!(
        *script.opened.lock().unwrap(),
        [([192, 0, 2, 9], 3128).into()]
    );

    let host = front(Front::ProxyThatRefuses);
    let (client, script) = net(&host);
    let read = client.provider(&registration(), way, long()).await;
    let reason = read.unwrap_err().reason;
    assert!(matches!(reason, AskReason::Proxy(_)), "{reason:?}");
    assert!(!format!("{reason:?} {reason}").contains("proxy-pass"));
    assert_eq!((script.sockets(), script.lookups().len()), (1, 0));

    let host = front(Front::ProxyThatStalls);
    let (client, _) = net(&host);
    let clock = Clockwork::stopped();
    let settings = registration();
    let ask = client.provider(&settings, way, AskDeadline::start());
    let stage = async { assert!(matches!(host.reached().await, Event::Tunnel(_))) };
    let read = clock.moves(TOO_LONG, ask, stage).await;
    assert_eq!(read.unwrap_err().reason, AskReason::TimedOut);
}

/// Each endpoint has the route of its own host. Break: the route of the issuer for all.
#[tokio::test]
async fn the_route_is_the_one_of_the_host_that_is_asked() {
    let identity = Identity::of(&["id.example", "keys.lan"]);
    let document = with(
        serde_json::from_str(METADATA).unwrap(),
        json!({"jwks_uri": "https://keys.lan/keys"}),
    );
    let host = Host::start(
        &identity,
        vec![
            Act::Say(ok(&document.to_string())),
            Act::Say(ok(r#"{"keys":[]}"#)),
        ],
    );
    let script = Script::to(&host)
        .with("keys.lan", Some(host.port))
        .closed([192, 0, 2, 9]);
    let client = script.client(&identity);
    let bypassed = proxied(ProxyKind::Socks5, &["id.example"], None);
    let read = client
        .provider(&registration(), way(&bypassed), long())
        .await;
    let read = read.unwrap();
    assert_eq!(script.lookups(), ["id.example"]);
    // The host of the keys is not in the list, so it goes to the proxy, which is not there.
    let keys = client.keys(&read, way(&bypassed), long()).await;
    let reason = keys.unwrap_err().reason;
    assert!(matches!(reason, AskReason::Proxy(_)), "{reason:?}");
    let last = script.opened.lock().unwrap().last().copied();
    assert_eq!(last, Some(([192, 0, 2, 9], 3128).into()));
    assert_eq!(script.lookups(), ["id.example"]);
}

/// Break: send the name of Tor to an HTTP proxy, which can ask the public DNS for it.
#[tokio::test]
async fn a_name_under_onion_goes_to_a_socks_proxy_alone() {
    let mut parts = registration_parts();
    parts.metadata_url = Some(HttpsUrl::parse("https://abc.onion/x").unwrap());
    let registration = Arc::new(Registration::new(parts).unwrap());
    let script = Script::default();
    let client = script.client(&id());
    for routes in [direct(), proxied(ProxyKind::Http, &[], None)] {
        let read = client.provider(&registration, way(&routes), long()).await;
        assert_eq!(read.unwrap_err().reason, AskReason::NoRoute);
    }
    assert_eq!((script.sockets(), script.lookups().len()), (0, 0));
}

/// Breaks: look an address up; give the port or the name of the address to TLS.
#[tokio::test]
async fn an_address_needs_no_lookup_and_a_certificate_of_its_own() {
    let identity = Identity::of(&["192.0.2.1"]);
    let host = Host::start(&identity, vec![Act::Say(ok(METADATA))]);
    let script = Script::default().with("unused", Some(host.port));
    let mut parts = registration_parts();
    parts.metadata_url = Some(HttpsUrl::parse("https://192.0.2.1:8443/x").unwrap());
    let registration = Arc::new(Registration::new(parts).unwrap());
    let routes = direct();
    let client = script.client(&identity);
    client
        .provider(&registration, way(&routes), long())
        .await
        .unwrap();
    assert!(script.lookups().is_empty());
    let Event::Request(request, named) = host.event() else {
        panic!("no request");
    };
    assert!(
        request.contains("\r\nhost: 192.0.2.1:8443\r\n"),
        "{request}"
    );
    assert_eq!(named, None);
}

/// Addresses that no provider runs on, one of them the metadata service of a cloud machine, in each
/// spelling that reaches the same place.
const NEVER: [&str; 16] = [
    "0.0.0.0",
    "0.1.2.3",
    "169.254.0.1",
    "169.254.169.254",
    "224.0.0.1",
    "239.255.255.250",
    "255.255.255.255",
    "::",
    "fe80::1",
    "ff02::1",
    "::ffff:169.254.169.254",
    "::ffff:0.0.0.0",
    "::ffff:224.0.0.1",
    "::169.254.169.254",
    "64:ff9b::a9fe:a9fe",
    "64:ff9b::e000:1",
];

/// Inside addresses, where a provider often runs, and public ones.
const ALLOWED: [&str; 9] = [
    "127.0.0.1",
    "10.0.0.1",
    "192.168.1.1",
    "::1",
    "fd00::1",
    "::ffff:10.0.0.1",
    "64:ff9b::a00:1",
    "192.0.2.1",
    "2001:db8::1",
];

/// Break: judge the address as it is written, without the IPv4 address that it carries.
#[tokio::test]
async fn a_name_with_an_address_that_no_provider_has_opens_no_socket() {
    for address in NEVER {
        let script = Script::default().at("id.example", address.parse().unwrap(), 443);
        let client = script.client(&id());
        let routes = direct();
        let read = client.provider(&registration(), way(&routes), long()).await;
        let reason = read.unwrap_err().reason;
        assert_eq!(reason, AskReason::Address, "{address}");
        assert_eq!(script.sockets(), 0, "{address}");
    }
}

/// The addresses of one lookup are judged one by one, and the socket goes to one that was judged,
/// with no second lookup. Break: judge the first address alone, or look up once more to connect.
#[tokio::test]
async fn each_address_of_a_lookup_is_judged_and_the_socket_takes_a_judged_one() {
    let identity = id();
    let host = Host::start(&identity, vec![Act::Say(ok(METADATA))]);
    let good: IpAddr = [192, 0, 2, 1].into();
    let script = Script::default()
        .at("id.example", [169, 254, 169, 254].into(), host.port)
        .at("id.example", "fe80::1".parse().unwrap(), host.port)
        .at("id.example", good, host.port);
    let routes = direct();
    let client = script.client(&identity);
    let read = client.provider(&registration(), way(&routes), long()).await;
    assert!(read.is_ok());
    let opened: Vec<IpAddr> = script
        .opened
        .lock()
        .unwrap()
        .iter()
        .map(SocketAddr::ip)
        .collect();
    assert_eq!(opened, [good]);
    assert_eq!(script.lookups(), ["id.example"]);
}

/// Break: refuse each address that is not public.
#[tokio::test]
async fn an_inside_address_is_still_asked() {
    for address in ALLOWED {
        let identity = id();
        let host = Host::start(&identity, vec![Act::Say(ok(METADATA))]);
        let script = Script::default().at("id.example", address.parse().unwrap(), host.port);
        let routes = direct();
        let client = script.client(&identity);
        let read = client.provider(&registration(), way(&routes), long()).await;
        assert!(read.is_ok(), "{address}");
    }
}

/// An address that stands in the settings is judged too, whatever way it goes. Break: judge what a
/// lookup gave and nothing else, or judge on the direct way alone.
#[tokio::test]
async fn an_address_in_the_settings_is_judged_on_each_way() {
    for address in NEVER {
        let host = match address.contains(':') {
            true => format!("[{address}]"),
            false => address.to_owned(),
        };
        let mut parts = registration_parts();
        parts.metadata_url = Some(HttpsUrl::parse(&format!("https://{host}/x")).unwrap());
        let registration = Arc::new(Registration::new(parts).unwrap());
        for routes in [direct(), proxied(ProxyKind::Socks5, &[], None)] {
            let script = Script::default();
            let client = script.client(&id());
            let read = client.provider(&registration, way(&routes), long()).await;
            let reason = read.unwrap_err().reason;
            assert_eq!(reason, AskReason::Address, "{address}");
            assert_eq!(script.sockets(), 0, "{address}");
        }
    }
}

/// The provider sends the secrets of the client back in each place that it has. Break: the text of a
/// library in a reason.
#[tokio::test]
async fn no_reason_holds_what_the_provider_sent_back() {
    use std::error::Error as _;
    let body = r#"{"error":"MARKED","error_description":"MARKED"}"#;
    let length = body.len();
    let json = |body: &str| ok(body);
    let answers = [
        format!("HTTP/1.1 400 MARKED\r\ncontent-length: {length}\r\n\r\n{body}").into_bytes(),
        b"HTTP/1.1 302 MARKED\r\nlocation: https://MARKED.example/\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nMARKED\r\n\r\n".to_vec(),
        b"MARKED".to_vec(),
        b"HTTP/1.1 200 OK\r\ncontent-encoding: MARKED\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\ncontent-length: MARKED\r\n\r\n".to_vec(),
        json("MARKED"),
        json(r#"{"MARKED":1,"MARKED":2}"#),
        json(r#"{"token_type":"MARKED"}"#),
        json(r#"{"token_type":"Bearer","access_token":"MARKED \n"}"#),
    ];
    for (at, answer) in answers.into_iter().enumerate() {
        let identity = id();
        let host = Host::start(&identity, vec![Act::SayAndEnd(answer)]);
        let routes = direct();
        let code = grant(&with_userinfo(), Purpose::Login);
        let client = Script::to(&host).client(&identity);
        let problem = client.redeem(code, way(&routes), long()).await.unwrap_err();
        assert!(problem.source().is_none());
        let text = format!("{problem:?} {problem} {client:?}").to_lowercase();
        assert!(!text.contains("marked"), "{at}: {text}");
    }
    let identity = Identity::common_name(&["marked.example"], "MARKED");
    let host = Host::start(&identity, vec![Act::Say(Vec::new())]);
    let client = Script::to(&host).client(&identity);
    let routes = direct();
    let read = client.provider(&registration(), way(&routes), long()).await;
    let problem = read.unwrap_err();
    assert_eq!(problem.reason, AskReason::Tls(HandshakeProblem::WrongName));
    let text = format!("{problem:?} {problem}").to_lowercase();
    assert!(!text.contains("marked"), "{text}");
}

/// What a subscriber of the server gets at the level `trace`.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, octets: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend(octets);
        Ok(octets.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The host has a certificate with a mark in it, and sends the mark in its answer. First the same
/// TLS configuration shows that the library does log the certificate. Then a request logs nothing.
/// Break: poll the request with no dispatcher around it.
#[tokio::test]
async fn a_request_leaves_no_record_of_the_libraries_in_the_log() {
    // The bridge is for the whole process, and the subscriber for this thread.
    let _ = tracing_log::LogTracer::init();
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let taken = || String::from_utf8(std::mem::take(&mut *log.0.lock().unwrap())).unwrap();

    let identity = Identity::common_name(&["id.example"], "MARKED");
    // The certificate is logged as hexadecimal.
    let mark = "4d41524b4544";
    let host = Host::start(
        &identity,
        vec![
            Act::Say(Vec::new()),
            Act::Say(ok(METADATA)),
            Act::Say(ok("MARKED")),
        ],
    );
    let script = Script::to(&host);
    let client = script.client(&identity);
    let socket = tokio::net::TcpStream::connect(("127.0.0.1", host.port))
        .await
        .unwrap();
    let name = "id.example".try_into().unwrap();
    let stream = client.tls().connect(name, socket).await.unwrap();
    let logged = taken();
    assert!(logged.contains(mark), "{logged}");
    drop(stream);
    let _ = taken();

    let routes = direct();
    let end = long();
    client
        .provider(&registration(), way(&routes), end)
        .await
        .unwrap();
    let code = grant(&with_userinfo(), Purpose::Login);
    assert!(client.redeem(code, way(&routes), end).await.is_err());
    assert_eq!(taken(), "");
    // The log still takes what comes after a request.
    tracing::trace!("after");
    assert!(taken().contains("after"));
}
