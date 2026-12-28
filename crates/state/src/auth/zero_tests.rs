//! What a delete of the part `auth` leaves in the state file, its write-ahead log and a backup of it.
//! Each scan reads the three while the store stays open, so no close folds the log in
//! for it.

use metrics_exporter_prometheus::PrometheusBuilder;

use super::*;

/// The store asks SQLite to zero the cells that a delete drops and the pages that it frees: `ON`,
/// which reads back as 1. Break: open it with `FAST`.
#[test]
fn the_store_zeroes_what_a_delete_frees() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    let mut connection = store.locked();
    // The authorizer of the part denies this pragma, so the test takes it off the connection of
    // the store, which goes with the store at the end of the test.
    connection
        .authorizer(None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>)
        .unwrap();
    let set: i64 = connection
        .query_row("PRAGMA secure_delete", [], |row| row.get(0))
        .unwrap();
    assert_eq!(set, 1);
}

/// A tail that makes a value as long as an argon2id verifier.
const TAIL: &str = "-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A verifier that names `what`, unique in the file.
fn verifier_of(what: &str) -> String {
    format!("$argon2id$v=19$m=19456,t=2,p=1$MARK-{what}{TAIL}")
}

fn by() -> Acting {
    tadoru_core::Acting::cli("test", "test")
}

fn store() -> (tempfile::TempDir, AuthStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    (dir, store)
}

/// An account named `name` with the verifier of [`verifier_of`].
fn account(store: &AuthStore, name: &str, role: Role) -> Account {
    store
        .create_account(
            name,
            role,
            None,
            Some(&verifier_of(name)),
            Vouch::Host,
            &by(),
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap()
}

/// A session of `account` whose verifier and forgery token name `id`, which ends at `expires_at`.
fn session(store: &AuthStore, id: &str, account: &Account, expires_at: i64) -> Session {
    let session = Session {
        id: id.to_string(),
        verifier: verifier_of(&format!("{id}-verifier")),
        account: account.id.clone(),
        csrf: format!("csrf-MARK-{id}{TAIL}"),
        created_at: UnixSeconds::new(100),
        expires_at: UnixSeconds::new(expires_at),
    };
    assert!(
        store
            .start_session(
                &session,
                &store.account(&session.account).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done()
    );
    session
}

/// A token of `kind` whose verifier names `id`.
fn token(store: &AuthStore, id: &str, kind: TokenKind, account: Option<&Account>) -> Token {
    let token = Token {
        id: id.to_string(),
        verifier: verifier_of(id),
        kind,
        label: None,
        account: account.map(|account| account.id.clone()),
        created_at: UnixSeconds::new(100),
        expires_at: Some(UnixSeconds::new(10_000)),
        spent_at: None,
    };
    match token.kind {
        TokenKind::Setup => store.put_setup_token(&token),
        TokenKind::Api => store.put_token(&token, &by(), UnixSeconds::new(100)),
    }
    .unwrap();
    token
}

/// The octets of the state file under `dir` (`file`), of its write-ahead log (`log`), and of a
/// backup taken now (`backup`), read while the store stays open.
pub(super) fn places(dir: &Path) -> [(&'static str, Vec<u8>); 3] {
    let path = dir.join(sqlite_base::part::FILE);
    let copies = tempfile::tempdir().unwrap();
    let copy = copies.path().join(sqlite_base::part::FILE);
    crate::backup::online_backup(&path, &copy).unwrap();
    let mut log = path.as_os_str().to_owned();
    log.push("-wal");
    let read = |file: &Path| std::fs::read(file).unwrap_or_default();
    [
        ("file", read(&path)),
        ("log", read(Path::new(&log))),
        ("backup", read(&copy)),
    ]
}

/// The three of [`places`] as text, for the search of `str`, which is far faster in a build of the
/// tests than a loop over the octets. Each octet that is no text becomes another character, and
/// every run of ASCII stays as it is.
fn texts(dir: &Path) -> [(&'static str, String); 3] {
    places(dir).map(|(place, octets)| (place, String::from_utf8_lossy(&octets).into_owned()))
}

/// Where `marker`, which is ASCII, stands in `texts`.
fn within(texts: &[(&'static str, String); 3], marker: &str) -> Vec<&'static str> {
    assert!(marker.is_ascii(), "{marker}");
    texts
        .iter()
        .filter(|(_, text)| text.contains(marker))
        .map(|(place, _)| *place)
        .collect()
}

/// Where `marker` stands: in the file, the log and a backup taken now ([`places`]).
fn found(dir: &Path, marker: &str) -> Vec<&'static str> {
    within(&texts(dir), marker)
}

/// Every place where one of `markers` stands, with its marker.
fn left(dir: &Path, markers: &[String]) -> Vec<(String, &'static str)> {
    let texts = texts(dir);
    markers
        .iter()
        .flat_map(|marker| {
            within(&texts, marker)
                .into_iter()
                .map(move |place| (marker.clone(), place))
        })
        .collect()
}

/// Fold what the store wrote into its file, and check that each of `markers` stands there, so a
/// test then shows the delete taking it from the file as well as from the log.
fn settled(store: &AuthStore, dir: &Path, markers: &[String]) {
    assert_eq!(store.cut_log(), LogCut::Cut);
    for marker in markers {
        assert_eq!(found(dir, marker), ["file", "backup"], "{marker}");
    }
}

/// The verifiers and forgery tokens of `session`.
fn of_session(session: &Session) -> Vec<String> {
    vec![session.verifier.clone(), session.csrf.clone()]
}

/// A removed account leaves no verifier of its own, of its token or of its session, in the file,
/// the log or a backup, and the account beside it keeps its own. Break: no cut after the removal
/// (the old page stays in the file).
#[test]
fn a_removed_account_leaves_no_verifier() {
    let (dir, store) = store();
    let alice = account(&store, "alice", Role::Operator);
    let bob = account(&store, "bob", Role::Operator);
    let bobs = token(&store, "bob-token", TokenKind::Api, Some(&bob));
    let mut markers = of_session(&session(&store, "bob-session", &bob, 9_000));
    markers.extend([verifier_of("bob"), bobs.verifier]);
    settled(&store, dir.path(), &markers);

    assert!(matches!(
        store
            .remove_account(&bob.id, &by(), UnixSeconds::new(200))
            .unwrap(),
        Removed::Applied(_)
    ));
    assert_eq!(left(dir.path(), &markers), []);
    assert_eq!(
        found(dir.path(), &verifier_of(&alice.name)),
        ["file", "backup"]
    );
    assert_eq!(store.log_cut_pending(), None);
}

/// A new password leaves no old verifier, whether the new one is as long as the old one, at a time
/// of the same width, so the row keeps its length and SQLite writes it over in place, or longer,
/// which moves the row; and the sessions and the API tokens of the old password go. Break: no cut
/// after the change.
#[test]
fn a_new_password_leaves_no_old_verifier() {
    assert_eq!(verifier_of("nob").len(), verifier_of("bob").len());
    for new in [
        verifier_of("nob"),
        format!("{}{TAIL}", verifier_of("longer")),
    ] {
        let (dir, store) = store();
        let bob = account(&store, "bob", Role::Operator);
        let mut markers = of_session(&session(&store, "old-password", &bob, 9_000));
        markers.push(verifier_of("bob"));
        markers.push(token(&store, "old-token", TokenKind::Api, Some(&bob)).verifier);
        settled(&store, dir.path(), &markers);

        // 110, as the 100 of the account takes one octet in the row, and 200 two.
        let replaced = store
            .set_password(
                &bob.id,
                &new,
                Some(crate::Stood::Mark(&bob.mark)),
                Vouch::Host,
                &by(),
                UnixSeconds::new(110),
            )
            .unwrap();
        assert!(matches!(replaced, Replaced::Applied { .. }));
        assert_eq!(left(dir.path(), &markers), [], "{new}");
        assert_eq!(found(dir.path(), &new), ["file", "backup"]);
    }
}

/// An ended session leaves neither its verifier nor its forgery token, and the session beside it
/// stays. Break: no cut after the end of a session.
#[test]
fn an_ended_session_leaves_nothing() {
    let (dir, store) = store();
    let bob = account(&store, "bob", Role::Operator);
    let ended = of_session(&session(&store, "ended", &bob, 9_000));
    let kept = of_session(&session(&store, "kept", &bob, 9_000));
    settled(&store, dir.path(), &ended);

    assert!(
        store
            .forget_session("ended", None, tadoru_core::UnixSeconds::new(100))
            .unwrap()
    );
    assert_eq!(left(dir.path(), &ended), []);
    assert_eq!(found(dir.path(), &kept[1]), ["file", "backup"]);
}

/// Five accounts, for a test that needs more sessions than one account keeps.
fn crowd(store: &AuthStore) -> Vec<Account> {
    (0..5)
        .map(|n| account(store, &format!("crowd-{n}"), Role::Operator))
        .collect()
}

/// A prune of 300 sessions that ran out frees whole pages, and leaves no verifier or forgery token
/// of them in the file, the log or a backup. Breaks: `FAST` (the freed pages keep their rows,
/// in the file and in the backup), or no cut after the prune.
#[test]
fn a_prune_of_sessions_leaves_nothing_in_the_pages_it_frees() {
    let (dir, store) = store();
    let crowd = crowd(&store);
    let mut markers = Vec::new();
    for n in 0..300 {
        markers.extend(of_session(&session(
            &store,
            &format!("over-{n:03}"),
            &crowd[n % crowd.len()],
            150,
        )));
    }
    settled(&store, dir.path(), &markers[..2]);
    assert_eq!(free_pages(dir.path()), 0);

    assert_eq!(store.prune_sessions(UnixSeconds::new(200)).unwrap(), 300);
    let freed = free_pages(dir.path());
    assert!(
        freed > 0,
        "the prune freed no page, so the test shows nothing"
    );
    assert_eq!(left(dir.path(), &markers), []);
}

/// A revoked token leaves no verifier: an API token, and a setup token that a first start made.
/// Break: no cut after the revocation.
#[test]
fn a_revoked_token_leaves_no_verifier() {
    let (dir, store) = store();
    let bob = account(&store, "bob", Role::Operator);
    let api = token(&store, "api-token", TokenKind::Api, Some(&bob));
    let setup = token(&store, "setup-token", TokenKind::Setup, None);
    let markers = [api.verifier.clone(), setup.verifier.clone()];
    settled(&store, dir.path(), &markers);

    let asker = Asker {
        account: bob.id.clone(),
        credential: AccountCredential::Token(api.id.clone()),
    };
    let gone = store.forget_token(&asker, &api.id, &by(), &|| UnixSeconds::new(200));
    assert_eq!(gone.unwrap(), TokenRevoked::Revoked);
    assert!(store.forget_setup_token(&setup.id).unwrap());
    assert_eq!(left(dir.path(), &markers), []);
}

/// The setup mend of an administrator nobody can log in as leaves neither the verifier that it
/// replaced nor the sessions and the API tokens that it ended. Break: no cut after the redemption.
#[test]
fn the_setup_mend_leaves_no_old_verifier() {
    let (dir, store) = store();
    let damaged = verifier_of("damaged").replace("$argon2id$", "not a verifier ");
    let admin = store
        .create_account(
            "dfisenko",
            Role::Admin,
            None,
            Some(&damaged),
            Vouch::Host,
            &by(),
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
    assert!(!super::tests::can_log_in(&store));
    let mut markers = of_session(&session(&store, "older", &admin, 9_000));
    markers.push(damaged);
    markers.push(token(&store, "older-token", TokenKind::Api, Some(&admin)).verifier);
    token(&store, "setup", TokenKind::Setup, None);
    settled(&store, dir.path(), &markers);

    let mended = store
        .redeem_setup_token("setup", "dfisenko", super::tests::verifier(), None, || {
            UnixSeconds::new(200)
        })
        .unwrap();
    assert!(matches!(mended, Ok(SetUp::Mended(_))));
    assert_eq!(left(dir.path(), &markers), []);
}

/// The end of every session, as a restore does, leaves none of them. Break: no cut after it.
#[test]
fn the_end_of_every_session_leaves_none() {
    let (dir, store) = store();
    let bob = account(&store, "bob", Role::Operator);
    let mut markers = Vec::new();
    for n in 0..5 {
        markers.extend(of_session(&session(&store, &format!("s{n}"), &bob, 9_000)));
    }
    settled(&store, dir.path(), &markers);
    assert_eq!(store.forget_every_session().unwrap(), 5);
    assert_eq!(left(dir.path(), &markers), []);
}

/// What `run` records, in the text that `/metrics` serves.
fn rendered(run: impl FnOnce()) -> String {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, run);
    handle.render()
}

/// The value of the series `series` in `text`.
fn value(text: &str, series: &str) -> Option<f64> {
    text.lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
}

/// Well below the 30 seconds that the store of a command waits for another writer, so a cut that
/// waits for a reader misses it.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// A connection that reads the state file under `dir`, and holds its read until it goes.
pub(super) fn held_reader(dir: &Path) -> Connection {
    let reader = Connection::open(dir.join(sqlite_base::part::FILE)).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM accounts", [], |row| row.get(0))
        .unwrap();
    reader
}

/// How long the connection of `store` waits for another writer, in milliseconds.
fn waits(store: &AuthStore) -> i64 {
    store
        .locked()
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .unwrap()
}

/// The wait of the store of a command for another writer, in milliseconds, which a cut sets back.
fn command_waits() -> i64 {
    i64::try_from(COMMAND_WAIT.as_millis()).unwrap()
}

/// The pages on the free list of the state file under `dir`, read by a connection of its own: the
/// authorizer of the part denies the pragma to the store.
fn free_pages(dir: &Path) -> i64 {
    Connection::open(dir.join(sqlite_base::part::FILE))
        .unwrap()
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap()
}

/// A reader that holds the file keeps the cut from its end: the delete answers at once, as it
/// committed, the cut is pending with its reason and the gauge reads 1, and the old page stays in
/// the file. A retry while the reader holds answers at once too, and the store waits again for
/// another writer after each. Once the reader ends, the retry cuts with no new write, and the
/// gauge reads 0. Breaks: a cut that waits for the reader; a wait that is not set back; answer the
/// error of the cut; a retry that does nothing without a write; a gauge that is not set.
#[test]
fn a_reader_holds_the_cut_and_the_retry_ends_it() {
    let (dir, store) = store();
    let bob = account(&store, "bob", Role::Operator);
    let markers = of_session(&session(&store, "held", &bob, 9_000));
    settled(&store, dir.path(), &markers);
    let reader = held_reader(dir.path());

    let began = std::time::Instant::now();
    let text = rendered(|| {
        assert!(
            store
                .forget_session("held", None, tadoru_core::UnixSeconds::new(100))
                .unwrap()
        )
    });
    assert!(
        began.elapsed() < DEADLINE,
        "the delete waited {:?}",
        began.elapsed()
    );
    assert_eq!(value(&text, names::LOG_CUT_PENDING), Some(1.0), "{text}");
    assert_eq!(
        store.log_cut_pending().as_deref(),
        Some("another connection reads or writes the file")
    );
    assert_eq!(waits(&store), command_waits());
    assert_eq!(store.session("held").unwrap(), None);
    assert!(found(dir.path(), &markers[1]).contains(&"file"));

    let began = std::time::Instant::now();
    assert!(matches!(store.cut_log(), LogCut::Pending(_)));
    assert!(
        began.elapsed() < DEADLINE,
        "the retry waited {:?}",
        began.elapsed()
    );
    assert_eq!(waits(&store), command_waits());

    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    let text = rendered(|| assert_eq!(store.cut_log(), LogCut::Cut));
    assert_eq!(value(&text, names::LOG_CUT_PENDING), Some(0.0), "{text}");
    assert_eq!(store.log_cut_pending(), None);
    assert_eq!(left(dir.path(), &markers), []);
    assert_eq!(store.cut_log(), LogCut::Clean);
}

/// A recorder installed after a cut that did not end reads 1 once the store publishes the state of
/// its cut, and 0 once a cut ended. Break: publish nothing.
#[test]
fn the_state_of_the_cut_shows_on_a_later_recorder() {
    let (dir, store) = store();
    let bob = account(&store, "bob", Role::Operator);
    session(&store, "later", &bob, 9_000);
    let reader = held_reader(dir.path());
    assert!(matches!(store.cut_log(), LogCut::Pending(_)));
    let text = rendered(|| store.publish_log_cut());
    assert_eq!(value(&text, names::LOG_CUT_PENDING), Some(1.0), "{text}");
    drop(reader);
    assert_eq!(store.cut_log(), LogCut::Cut);
    let text = rendered(|| store.publish_log_cut());
    assert_eq!(value(&text, names::LOG_CUT_PENDING), Some(0.0), "{text}");
}

/// The log of this thread from here on, at the info level and above, kept in memory, until the
/// guard drops.
pub(super) fn captured() -> (
    tracing::subscriber::DefaultGuard,
    std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
) {
    #[derive(Clone, Default)]
    struct Kept(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    // A second dispatcher for the whole binary, so a callsite that another thread met first still
    // reads as wanted here.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    (tracing::subscriber::set_default(subscriber), kept.0)
}

/// A retry that a reader holds after a login alone, with no delete, says that the log was not cut
/// and why, and does not say that it holds a deleted row. Breaks: the line of a delete; a line
/// without the reason.
#[test]
fn a_held_retry_after_a_login_says_why_and_claims_no_delete() {
    let (dir, store) = store();
    let bob = account(&store, "bob", Role::Operator);
    session(&store, "login", &bob, 9_000);
    assert!(found(dir.path(), "csrf-MARK-login").contains(&"log"));
    let reader = held_reader(dir.path());
    let (guard, log) = captured();
    let reason = String::from("another connection reads or writes the file");
    assert_eq!(store.cut_log(), LogCut::Pending(reason.clone()));
    drop(guard);
    drop(reader);
    let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("could not be cut") && text.contains(&reason),
        "{text}"
    );
    assert!(!text.contains("removed"), "{text}");
    assert_eq!(store.log_cut_pending(), Some(reason));
}

/// A cut that fails for a cause other than a reader keeps that cause, which the line, the command
/// line and the restore then give, and the next cut ends it. Break: a pending cut that always says
/// that a reader holds the file.
#[test]
fn a_cut_that_fails_for_another_cause_keeps_that_cause() {
    let (dir, store) = store();
    let bob = account(&store, "bob", Role::Operator);
    let markers = of_session(&session(&store, "failed", &bob, 9_000));
    settled(&store, dir.path(), &markers);
    FAIL_NEXT_CUT.with(|fail| fail.set(true));
    assert!(
        store
            .forget_session("failed", None, tadoru_core::UnixSeconds::new(100))
            .unwrap()
    );
    assert_eq!(
        store.log_cut_pending().as_deref(),
        Some("a test failed the cut")
    );
    assert_eq!(store.cut_log(), LogCut::Cut);
    assert_eq!(store.log_cut_pending(), None);
    assert_eq!(left(dir.path(), &markers), []);
}

/// The writes of a long reader's hold stay in the log until it ends, and the cut after it ends
/// within a deadline, with the log empty after it. The store bounds what the log keeps on the disk
/// after SQLite resets it. Break: no bound on the log.
#[test]
fn a_cut_after_a_long_reader_ends_within_a_deadline() {
    let (dir, store) = store();
    let limit: i64 = store
        .locked()
        .query_row("PRAGMA journal_size_limit", [], |row| row.get(0))
        .unwrap();
    assert_eq!(limit, LOG_LIMIT);
    let crowd = crowd(&store);
    assert_eq!(store.cut_log(), LogCut::Cut);
    let reader = held_reader(dir.path());
    let mut markers = Vec::new();
    for n in 0..300 {
        markers.extend(of_session(&session(
            &store,
            &format!("held-{n:03}"),
            &crowd[n % crowd.len()],
            150,
        )));
    }
    assert_eq!(store.prune_sessions(UnixSeconds::new(200)).unwrap(), 300);
    assert!(store.log_cut_pending().is_some());
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);

    let began = std::time::Instant::now();
    assert_eq!(store.cut_log(), LogCut::Cut);
    assert!(
        began.elapsed() < DEADLINE,
        "the cut took {:?}",
        began.elapsed()
    );
    assert_eq!(left(dir.path(), &markers), []);
}

/// A second process, such as `tadoru accounts`, whose cut a reader held and which then ended,
/// leaves frames that the server's retry cuts, although the server owes no cut of its own. Break:
/// a retry that runs only where its own store owes a cut.
#[test]
fn the_retry_cuts_what_another_store_left() {
    let (dir, server) = store();
    let bob = account(&server, "bob", Role::Operator);
    let markers = of_session(&session(&server, "theirs", &bob, 9_000));
    settled(&server, dir.path(), &markers);
    let command = crate::state_file::testing::command_store(dir.path()).unwrap();
    let reader = Connection::open(dir.path().join(sqlite_base::part::FILE)).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM sessions", [], |row| row.get(0))
        .unwrap();
    assert!(
        command
            .forget_session("theirs", None, tadoru_core::UnixSeconds::new(100))
            .unwrap()
    );
    assert!(command.log_cut_pending().is_some());
    drop(command);
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);

    assert_eq!(server.log_cut_pending(), None);
    assert_eq!(server.cut_log(), LogCut::Cut);
    assert_eq!(left(dir.path(), &markers), []);
}

/// The variable that names the state root of the child of [`a_kill_after_the_commit`].
const CHILD_ROOT: &str = "TADORU_TEST_AUTH_CHILD_ROOT";

/// The child of [`a_kill_after_the_commit`]: it ends a session, and the hook stops it after the
/// commit and before the cut. With no variable set, it does nothing.
#[test]
#[ignore = "run as a child process by a_kill_after_the_commit"]
fn a_child_that_ends_a_session() {
    let Some(root) = std::env::var_os(CHILD_ROOT) else {
        return;
    };
    let store = crate::state_file::testing::command_store(Path::new(&root)).unwrap();
    store
        .forget_session("killed", None, tadoru_core::UnixSeconds::new(100))
        .unwrap();
}

/// A process killed after the commit of a delete and before its cut: the session stays ended, the
/// account and its history stay, and the first cut of the next start takes what the kill left in
/// the file and the log. Break: a retry that runs only where this process owes a cut, which a new
/// process never does.
#[test]
fn a_kill_after_the_commit() {
    let (dir, store) = store();
    let bob = account(&store, "bob", Role::Operator);
    let markers = of_session(&session(&store, "killed", &bob, 9_000));
    settled(&store, dir.path(), &markers);
    drop(store);

    let place = tempfile::tempdir().unwrap();
    let reached = place.path().join("reached");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "auth::zero_tests::a_child_that_ends_a_session",
            "--ignored",
            "--test-threads=1",
        ])
        .env(CHILD_ROOT, dir.path())
        .env(STOP_BEFORE_CUT, &reached)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let began = std::time::Instant::now();
    while !reached.exists() && began.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let running = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(
        reached.exists() && running,
        "the child did not stop before its cut"
    );

    let started = crate::state_file::testing::command_store(dir.path()).unwrap();
    assert_eq!(started.session("killed").unwrap(), None);
    assert!(
        !left(dir.path(), &markers).is_empty(),
        "the kill left no copy"
    );
    assert_eq!(started.cut_log(), LogCut::Cut);
    assert_eq!(left(dir.path(), &markers), []);
    assert_eq!(started.account(&bob.id).unwrap().unwrap().name, "bob");
    assert_eq!(found(dir.path(), &verifier_of("bob")), ["file", "backup"]);
}

/// A cut that fails while a publication of the state of the cut stands between its read and its set
/// of the gauge does not lose its 1: the cut waits for the publication, and sets its own after it.
/// The two run on two threads with one recorder. Break: let the lock of the state go before the set
/// of the gauge in the publication.
#[test]
fn a_publication_beside_a_cut_keeps_the_cut_on_the_gauge() {
    let (dir, store) = store();
    let bob = account(&store, "bob", Role::Operator);
    let markers = of_session(&session(&store, "beside", &bob, 9_000));
    settled(&store, dir.path(), &markers);
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let (read, reached) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let publication = scope.spawn(|| {
            AFTER_PUBLISH_READ.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    read.send(()).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(300));
                }));
            });
            metrics::with_local_recorder(&recorder, || store.publish_log_cut());
        });
        reached.recv().unwrap();
        FAIL_NEXT_CUT.with(|fail| fail.set(true));
        metrics::with_local_recorder(&recorder, || {
            assert!(
                store
                    .forget_session("beside", None, tadoru_core::UnixSeconds::new(100))
                    .unwrap()
            );
        });
        publication.join().unwrap();
    });
    let text = handle.render();
    assert!(store.log_cut_pending().is_some());
    assert_eq!(value(&text, names::LOG_CUT_PENDING), Some(1.0), "{text}");
}

/// A cut whose checkpoint fails with an error of SQLite, here a transaction that stands open on the
/// connection of the store, keeps that error as its reason, and the store waits again for another
/// writer after it. The control: once the transaction ends, the cut ends. Break: answer the error
/// before the wait is set back.
#[test]
fn a_checkpoint_that_fails_keeps_its_error_and_sets_the_wait_back() {
    let (dir, store) = store();
    account(&store, "bob", Role::Operator);
    assert!(found(dir.path(), "MARK-bob").contains(&"log"));
    {
        let connection = store.locked();
        connection.execute_batch("BEGIN").unwrap();
        let _: i64 = connection
            .query_row("SELECT count(*) FROM accounts", [], |row| row.get(0))
            .unwrap();
    }
    let cut = store.cut_log();
    let LogCut::Pending(reason) = cut else {
        panic!("the cut ended in a transaction: {cut:?}");
    };
    assert_ne!(reason, "another connection reads or writes the file");
    assert_eq!(store.log_cut_pending(), Some(reason));
    assert_eq!(waits(&store), command_waits());
    store.locked().execute_batch("COMMIT").unwrap();
    assert_eq!(store.cut_log(), LogCut::Cut);
}
