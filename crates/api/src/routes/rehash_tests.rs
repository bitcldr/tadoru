//! The new hash of a password whose stored one has weaker settings than this build: which login makes it, what it
//! leaves as it is, and that no failure of it reaches the login.

use std::sync::Mutex;

use argon2::password_hash::PasswordHasher as _;

use super::*;
use crate::auth::rehash::End;

const SAID: &str = "got the stronger settings";
const KEPT: &str = "keeps its weaker settings";
const PEER: &str = "192.0.2.9";
const LONG: Duration = Duration::from_secs(20);

/// A hash of `password` with this memory in KiB and these passes.
fn hash_of(password: &str, memory: u32, passes: u32) -> String {
    let costs = argon2::Params::new(memory, passes, 1, None).unwrap();
    let hasher = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, costs);
    let hash: argon2::password_hash::phc::PasswordHash =
        hasher.hash_password(password.as_bytes()).unwrap();
    hash.to_string()
}

/// A hash with settings weaker than those of this build.
fn weak(password: &str) -> String {
    let hash = hash_of(password, 1024, 1);
    assert!(tadoru_core::verifier_is_weaker(&hash));
    hash
}

fn tester(state: &crate::ApiState) -> state::Account {
    state.auth.account_named("tester").unwrap().unwrap()
}

fn stored(state: &crate::ApiState) -> String {
    tester(state).verifier.unwrap()
}

/// Give the tester `verifier` and nothing else.
fn give(state: &crate::ApiState, verifier: &str) {
    let now = tester(state);
    let was = now.verifier.unwrap();
    assert!(state.auth.renew_verifier(&now.id, &was, verifier).unwrap());
}

/// A door as `door()`, whose tester has a weak hash of [`PASSWORD`], with the id of the tester and that hash.
fn weak_door() -> (
    tempfile::TempDir,
    crate::ApiState,
    axum::Router,
    String,
    String,
) {
    let (dir, state, router) = door();
    let before = weak(PASSWORD);
    give(&state, &before);
    let id = tester(&state).id;
    (dir, state, router, id, before)
}

/// Wait until no new hash of the account runs.
async fn ended(state: &crate::ApiState, id: &str) {
    let rehashes = &state.attempts.rehashes;
    assert!(crate::testing::within(LONG, || !rehashes.runs(id)).await);
}

async fn logs_in(router: &axum::Router, password: &str) {
    let (status, answer) = call(router, Coded::login(password, None)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

fn lines(kept: &crate::testing::Kept, text: &str) -> usize {
    let log = kept.text();
    log.lines().filter(|line| line.contains(text)).count()
}

/// The account without its verifier, the sessions, the tokens and the history.
fn beside(state: &crate::ApiState) -> impl PartialEq + std::fmt::Debug + use<> {
    let mut account = tester(state);
    account.verifier = None;
    (
        account,
        state.auth.tokens().unwrap(),
        state.auth.account_changes(1000).unwrap(),
        state.auth.session_acts(1000).unwrap(),
    )
}

/// A good login gives an account with a weak hash one with the settings of this build, of the same password. The
/// log says so once with the name, and holds no hash and no password. A second login makes no new one.
/// Breaks: no new hash at a login. A new hash at each login. The line holds the hash.
#[tokio::test]
async fn a_good_login_renews_a_weaker_hash() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, state, router, id, before) = weak_door();
    logs_in(&router, PASSWORD).await;
    ended(&state, &id).await;
    let after = stored(&state);
    assert_ne!(after, before);
    assert!(!tadoru_core::verifier_is_weaker(&after));
    let password = tadoru_core::Secret::new(PASSWORD);
    assert!(tadoru_core::verify_password(&password, &after).unwrap());

    logs_in(&router, PASSWORD).await;
    ended(&state, &id).await;
    assert_eq!(stored(&state), after);
    assert_eq!(hooks::new_hashes(&id), 1);
    let log = kept.text();
    assert_eq!((lines(&kept, SAID), lines(&kept, KEPT)), (1, 0), "{log}");
    let line = log.lines().find(|line| line.contains(SAID)).unwrap();
    assert!(line.contains("INFO") && line.contains("tester"), "{line}");
    assert!(!log.contains("argon2") && !log.contains(PASSWORD), "{log}");
}

/// A hash that is as strong as one of this build or stronger stays, and so does one with more memory and fewer
/// passes whose work is not less. Break: each hash that is not of the settings of this build is replaced.
#[tokio::test]
async fn a_hash_that_is_not_weaker_stays() {
    let (_dir, state, router) = door();
    let id = tester(&state).id;
    for (memory, passes) in [(19_456, 2), (19_456, 3), (20_480, 2), (47_104, 1)] {
        let strong = hash_of(PASSWORD, memory, passes);
        give(&state, &strong);
        logs_in(&router, PASSWORD).await;
        ended(&state, &id).await;
        assert_eq!(stored(&state), strong);
    }
    assert_eq!(hooks::new_hashes(&id), 0);
}

/// A wrong password renews nothing. With a second factor, the right password with no code or with a wrong one
/// renews nothing either, and the right code does.
/// Breaks: the new hash begins at the check of the password. It begins at a wrong password.
#[tokio::test]
async fn only_a_whole_good_login_renews() {
    let coded = Coded::new();
    let (state, id) = (&coded.state, coded.tester.clone());
    let before = weak(PASSWORD);
    give(state, &before);
    for (password, tried, answers) in [
        (WRONG, None, None),
        (WRONG, Some(code(0)), None),
        (PASSWORD, None, Some(NEEDED)),
        (PASSWORD, Some(wrong_code()), Some(NOT_RIGHT)),
    ] {
        let answer = coded.ask(Coded::login(password, tried.as_deref())).await;
        assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{answer:?}");
        if let Some((status, name)) = answers {
            assert!(is(&answer, status, name), "{answer:?}");
        }
        ended(state, &id).await;
        assert_eq!(stored(state), before, "{password} {tried:?}");
    }
    assert_eq!(hooks::new_hashes(&id), 0);
    let answer = coded.ask(Coded::login(PASSWORD, Some(&code(0)))).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    ended(state, &id).await;
    assert!(!tadoru_core::verifier_is_weaker(&stored(state)));
    assert_eq!(hooks::new_hashes(&id), 1);
}

/// The new hash is no new password: the mark, the time of the change, the history, the tokens and the sessions
/// are those of before. Break: the write goes through the change of a password.
#[tokio::test]
async fn a_new_hash_changes_nothing_beside_itself() {
    let (_dir, state, router, id, before) = weak_door();
    let session = person(&state.auth);
    let was = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&was);
    let late = state.clone();
    hooks::after_the_new_hash(&id, move |_| {
        *seen.lock().unwrap() = Some(beside(&late));
    });
    logs_in(&router, PASSWORD).await;
    ended(&state, &id).await;
    assert_ne!(stored(&state), before);
    assert_eq!(was.lock().unwrap().take(), Some(beside(&state)));
    let asks = session.uri("/api/session").body(Body::empty()).unwrap();
    assert_eq!(call(&router, asks).await.0, StatusCode::OK);
}

/// A login, a new token and a new own password that wait for their hash while the stored hash is renewed end as
/// good ones. The login began before the renewal, so it makes no second new hash.
/// Breaks: the write gives a new mark. A login hashes with no look at the hash that is stored now.
#[tokio::test]
async fn a_proof_that_began_before_a_new_hash_still_holds() {
    for of in ["login", "token", "own"] {
        let (_dir, state, router, id, before) = weak_door();
        let asks = |password: &str| match of {
            "login" => Coded::login(password, None),
            "token" => mint(person(&state.auth), password),
            _ => own_password(&state, person(&state.auth), password),
        };
        let after = hash_of(PASSWORD, 19_456, 2);
        let (status, answer) = during(
            &state,
            &router,
            asks(WRONG),
            || asks(PASSWORD),
            || async {
                assert!(state.auth.renew_verifier(&id, &before, &after).unwrap());
            },
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{of}: {answer}");
        ended(&state, &id).await;
        assert_eq!(stored(&state) == after, of != "own", "{of}");
        assert_eq!(hooks::new_hashes(&id), 0, "{of}");
    }
}

/// A password that changes while the new hash is made keeps its own hash, and the old password is out. The log
/// has no line. Break: the write asks for the account alone.
#[tokio::test]
async fn a_password_that_changes_during_the_new_hash_stays() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, state, _, id, _) = weak_door();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let next = "another long passphrase";
    let changed = weak(next);
    let (account, verifier) = (id.clone(), changed.clone());
    hooks::after_the_new_hash(&id, move |store| {
        let by = Acting::cli("test", "test");
        let now = UnixSeconds::new(now_seconds());
        let vouch = state::Vouch::Host;
        store
            .set_password(&account, &verifier, None, vouch, &by, now)
            .unwrap();
    });
    logs_in(&router, PASSWORD).await;
    ended(&state, &id).await;
    assert_eq!(hooks::new_hashes(&id), 1);
    assert_eq!(stored(&state), changed);
    assert_eq!((lines(&kept, SAID), lines(&kept, KEPT)), (0, 0));
    let (status, _) = call(&router, Coded::login(PASSWORD, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The address logged in with the old password alone, so past the count it waits.
    past_the_count(&state, &id);
    let (status, answer) = call(&router, Coded::login(next, None)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{answer}");
}

fn past_the_count(state: &crate::ApiState, id: &str) {
    for _ in 0..100 {
        state.attempts.account_failed(Some((id, "tester")));
    }
}

/// `request` from the address `from`.
fn from(address: &str, mut request: Request<Body>) -> Request<Body> {
    let address: std::net::IpAddr = address.parse().unwrap();
    let peer = tadoru_core::PeerAddress::new((address, 40_000).into()).unwrap();
    request
        .extensions_mut()
        .insert(crate::guard::DoorPeer::new(peer));
    request
}

/// An address that logged in before the new hash keeps its place past the count of the failed logins, and
/// another one waits. Break: the new hash is not told to the count.
#[tokio::test]
async fn an_address_that_logged_in_keeps_its_place_after_the_new_hash() {
    let (_dir, state, _, id, before) = weak_door();
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    logs_in(&router, PASSWORD).await;
    ended(&state, &id).await;
    assert_ne!(stored(&state), before);
    past_the_count(&state, &id);
    for (address, expected) in [
        ("198.51.100.7", StatusCode::TOO_MANY_REQUESTS),
        (PEER, StatusCode::OK),
    ] {
        let request = from(address, Coded::login(PASSWORD, None));
        let (status, answer) = call(&router, request).await;
        assert_eq!(status, expected, "{address}: {answer}");
    }
}

/// The answer of a login does not wait for the new hash, and a second login while it runs makes no other one.
/// Breaks: the login waits for the new hash. Each login makes one.
#[tokio::test]
async fn two_logins_at_once_make_one_new_hash() {
    let (_dir, state, router, id, before) = weak_door();
    let (go, gone) = std::sync::mpsc::channel();
    let went = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let is_through = Arc::clone(&went);
    hooks::after_the_new_hash(&id, move |_| {
        // A login that waits for this is let go in the end, and the test then fails and does not hang.
        let _ = gone.recv_timeout(Duration::from_secs(10));
        is_through.store(true, Ordering::SeqCst);
    });
    logs_in(&router, PASSWORD).await;
    assert!(crate::testing::within(LONG, || hooks::new_hashes(&id) == 1).await);
    logs_in(&router, PASSWORD).await;
    assert!(!went.load(Ordering::SeqCst), "a login waited");
    assert_eq!(stored(&state), before);
    // Another new hash of the second login has its place by now or comes to it, and is seen a moment later.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let all = u32::try_from(crate::HASHING_AT_ONCE).unwrap();
    let places = tokio::time::timeout(LONG, state.hashing.acquire_many(all)).await;
    drop(places.expect("each hash gives its place back").unwrap());
    let is_another = || hooks::new_hashes(&id) > 1;
    assert!(!crate::testing::within(Duration::from_millis(500), is_another).await);
    go.send(()).unwrap();
    ended(&state, &id).await;
    assert_ne!(stored(&state), before);
    assert_eq!(hooks::new_hashes(&id), 1);
}

/// A store that refuses the write leaves the login good. The log says it once an hour for the account, with the
/// name and with no hash and no password, also where the store fails before the hash the next time. Each try gives
/// its turn back, so a later one can begin.
/// The table breaks at once. A held lock of the file would hold the write queue of the whole process, and with
/// it each other test.
/// Breaks: a line for each login. No line. The turn of the account stays taken.
#[tokio::test]
async fn a_store_that_refuses_the_write_fails_no_login() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, state, router, id, _) = weak_door();
    let account = tester(&state);
    let root = state.auth.path().parent().unwrap().to_owned();
    hooks::after_the_new_hash(&id, move |_| {
        state::auth::testing::break_table(&root, "accounts").unwrap();
    });
    logs_in(&router, PASSWORD).await;
    ended(&state, &id).await;
    assert_eq!(hooks::new_hashes(&id), 1);
    assert_eq!(lines(&kept, KEPT), 1, "{}", kept.text());

    let password = tadoru_core::Secret::new(PASSWORD);
    crate::routes::login::renew_weaker(&state, &account, password);
    assert!(state.attempts.rehashes.runs(&id));
    ended(&state, &id).await;
    assert_eq!(hooks::new_hashes(&id), 1);
    let log = kept.text();
    assert_eq!((lines(&kept, KEPT), lines(&kept, SAID)), (1, 0), "{log}");
    let line = log.lines().find(|line| line.contains(KEPT)).unwrap();
    assert!(line.contains("WARN") && line.contains("tester"), "{line}");
    assert!(!log.contains("argon2") && !log.contains(PASSWORD), "{log}");
}

/// A store that does not answer takes the place of the hash and the password only for the budget of a read: while it
/// is still held, the task ends and every place is free. The log says it, and the account keeps its hash.
/// Breaks: the second look at the account waits for the store with no end.
#[tokio::test]
async fn a_store_that_does_not_answer_holds_no_place() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, mut state, _, id, before) = weak_door();
    state.auth_reads = Arc::new(crate::auth::Reads::new(4, Duration::from_millis(200)));
    let account = tester(&state);
    let places = state.hashing.available_permits();
    let held = state::auth::testing::hold(&state.auth);
    let password = tadoru_core::Secret::new(PASSWORD);
    crate::routes::login::renew_weaker(&state, &account, password);
    let rehashes = &state.attempts.rehashes;
    let has_ended = crate::testing::within(Duration::from_secs(10), || !rehashes.runs(&id)).await;
    let free = state.hashing.available_permits();
    drop(held);
    assert!(has_ended, "the task waits for the store");
    assert_eq!(free, places);
    assert_eq!(stored(&state), before);
    assert_eq!(hooks::new_hashes(&id), 0);
    assert_eq!(lines(&kept, KEPT), 1, "{}", kept.text());
}

/// Where no place for a hash comes free, the task ends by itself within its wait, with the password that it
/// holds, and the account keeps its hash. The next login tries again.
/// Breaks: the task waits with no end. It hashes with no place.
#[tokio::test]
async fn a_new_hash_with_no_place_ends() {
    let (kept, _logging) = crate::testing::capture();
    let (_dir, state, router, id, before) = weak_door();
    let all = u32::try_from(state.hashing.available_permits()).unwrap();
    let held = Arc::clone(&state.hashing).acquire_many_owned(all).await;
    let password = tadoru_core::Secret::new(PASSWORD);
    crate::routes::login::renew_weaker(&state, &tester(&state), password);
    assert!(state.attempts.rehashes.runs(&id));
    ended(&state, &id).await;
    assert_eq!(hooks::new_hashes(&id), 0);
    assert_eq!(stored(&state), before);
    assert_eq!(lines(&kept, KEPT), 1, "{}", kept.text());
    drop(held);
    // The quiet of one end hides no other.
    let turn = state.attempts.rehashes.turn(&id).unwrap();
    assert!(!turn.has_line(End::NoPlace, Instant::now()));
    drop(turn);
    logs_in(&router, PASSWORD).await;
    ended(&state, &id).await;
    assert_ne!(stored(&state), before);
    assert_eq!(lines(&kept, SAID), 1, "{}", kept.text());
}
