#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::testing::{
    Authority, Dns01Fake, Seen, answers, canned, dns01_answers, dns01_fixture, fixture, hook,
    issue, plan, started,
};
use serde_json::json;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

/// A whole HTTP-01 order: the token is in the table when the authority is asked to check it,
/// and gone after. The certificate is written, made current, and published, and the account
/// record is written.
#[tokio::test]
async fn an_http01_order_serves_its_certificate() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = answers(&authority, "http-01");
    let fixture = fixture();
    let tokens = fixture.sinks.http01.clone();
    let present = Arc::new(Mutex::new(None));
    let seen_present = Arc::clone(&present);
    hook(&authority, move |seen| {
        if seen.path == "/chall/1" {
            *seen_present.lock().unwrap() = tokens.get("tok_1");
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let client = authority.client();
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let outcome = run
        .order(started(&fixture), plan(&authority, ChallengeKind::Http01))
        .await
        .unwrap();
    let Outcome::Served { serial } = outcome else {
        panic!("the order did not serve: {outcome:?}");
    };
    assert!(
        present
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|key| key.starts_with("tok_1."))
    );
    assert_eq!(
        fixture.sinks.http01.get("tok_1"),
        None,
        "the token outlived its order"
    );
    assert_eq!(store.current().unwrap().unwrap().serial, serial);
    assert_eq!(fixture.published.lock().unwrap().len(), 1);
    let account = store.account(&authority.url("/dir")).unwrap().unwrap();
    assert_eq!(account.record.unwrap().account, authority.url("/acct/1"));
}

/// A whole TLS-ALPN-01 order: the challenge configuration of the name goes in before the check
/// and comes out after.
#[tokio::test]
async fn a_tls_alpn01_order_puts_its_challenge_in_and_out() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = answers(&authority, "tls-alpn-01");
    hook(&authority, |_| {});
    let fixture = fixture();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let client = authority.client();
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let outcome = run
        .order(
            started(&fixture),
            plan(&authority, ChallengeKind::TlsAlpn01),
        )
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::Served { .. }), "{outcome:?}");
    assert_eq!(
        *fixture.tls_alpn01.lock().unwrap(),
        [
            ("dns.example.net".to_owned(), true),
            ("dns.example.net".to_owned(), false)
        ]
    );
}

/// The plan of the DNS-01 tests: `example.net` and its wildcard.
fn dns01_plan(authority: &Authority) -> Plan {
    let mut planned = plan(authority, ChallengeKind::Dns01);
    planned.names = vec!["example.net".to_owned(), "*.example.net".to_owned()];
    planned
}

/// Run a DNS-01 order against `authority` with the applier of `fake`, and give its result. The
/// hook issues the chain of both names at finalize, and `at_check` runs at the first check.
async fn dns01_order(
    authority: &Authority,
    fixture: &crate::testing::Fixture,
    store: &Store,
    at_check: impl Fn() + Send + 'static,
) -> Result<Outcome, RunError> {
    let answers = Arc::clone(&authority.answers);
    *authority.on_request.lock().unwrap() = Some(Box::new(move |seen: &Seen| {
        if seen.path == "/chall/1" {
            at_check();
        }
        if seen.path.ends_with("/finalize") {
            let chain = issue(seen, &["example.net", "*.example.net"]);
            if let Some(last) = answers.lock().unwrap().last_mut() {
                last.body = chain;
            }
        }
    }));
    let client = authority.client();
    let run = Run {
        client: &client,
        store,
        sinks: &fixture.sinks,
    };
    run.order(started(fixture), dns01_plan(authority)).await
}

/// The kind and the id of each request of the fake, with whether its line held it.
fn kinds(fake: &Mutex<Dns01Fake>) -> Vec<(&'static str, bool)> {
    fake.lock()
        .unwrap()
        .requests
        .iter()
        .map(|(request, lined)| match request.change {
            Dns01Change::Add { .. } => ("add", *lined),
            Dns01Change::Remove { .. } => ("remove", *lined),
        })
        .collect()
}

/// A whole DNS-01 order of a name and its wildcard: the line of each record is written and
/// synced before its add, both records stand at the first check, at one owner with a value
/// each, and after the order each removal went with its id in its line. The certificate
/// serves, and no record and no line are left.
#[tokio::test]
async fn a_dns01_order_adds_every_record_before_the_check_and_removes_it_after() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = dns01_answers(&authority);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let at_check = Arc::new(Mutex::new(Vec::new()));
    let probed = Arc::new(Mutex::new(0));
    let (seen, standing, counted) = (
        Arc::clone(&at_check),
        Arc::clone(&fake),
        Arc::clone(&probed),
    );
    let outcome = dns01_order(&authority, &fixture, &store, move || {
        let fake = standing.lock().unwrap();
        *seen.lock().unwrap() = fake.records.clone();
        *counted.lock().unwrap() = fake.probes.len();
    })
    .await
    .unwrap();
    assert!(matches!(outcome, Outcome::Served { .. }), "{outcome:?}");
    let standing = at_check.lock().unwrap().clone();
    assert_eq!(standing.len(), 2, "{standing:?}");
    assert!(
        standing
            .iter()
            .all(|(owner, _)| owner == "_acme-challenge.example.net.")
    );
    assert_ne!(standing[0].1, standing[1].1, "a value each");
    assert_eq!(
        *probed.lock().unwrap(),
        2,
        "the wait asked for both before the check"
    );
    assert_eq!(
        kinds(&fake),
        [
            ("add", true),
            ("add", true),
            ("remove", true),
            ("remove", true)
        ]
    );
    assert!(fake.lock().unwrap().records.is_empty());
    assert!(store.challenges().unwrap().is_empty());
}

/// A refused add fails the order with its reason, such as the freeze of its zone, and its line
/// goes, because it wrote nothing. The add before it went to the applier, so its line and its
/// record go after the order: step 5 removes the one line that holds a submitted add.
#[tokio::test]
async fn a_refused_add_fails_the_order_and_names_why() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = dns01_answers(&authority);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let frozen = "zone example-net is frozen since the freeze at serial 7";
    fake.lock().unwrap().script.extend([
        AcmeOutcome::Applied,
        AcmeOutcome::RefusedRetry(frozen.to_owned()),
    ]);
    let error = dns01_order(&authority, &fixture, &store, || {})
        .await
        .expect_err("a refused add fails the order");
    // A refusal for now says that the record cannot go in now, and keeps the reason of the
    // applier, which names the zone and the way out.
    assert!(
        matches!(&error, RunError::Challenge(why)
            if why.contains("the record of *.example.net cannot go in now")
                && why.contains(frozen)),
        "{error:?}"
    );
    assert_eq!(
        kinds(&fake),
        [("add", true), ("add", true), ("remove", true)]
    );
    assert!(store.challenges().unwrap().is_empty());
    assert!(
        !authority
            .seen()
            .iter()
            .any(|seen| seen.path.starts_with("/chall/")),
        "no check was asked for"
    );
}

/// An add that stays unsettled goes again with the same id, and after its last try the order
/// fails. Its line stays through the order, because the add may have applied, and step 5
/// removes it like the line of an applied add: two lines, two removals.
#[tokio::test]
async fn an_unsettled_add_goes_again_and_is_removed_after() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = dns01_answers(&authority);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let unsettled = || AcmeOutcome::Unsettled(String::from("no answer"));
    fake.lock().unwrap().script.extend([
        AcmeOutcome::Applied,
        unsettled(),
        unsettled(),
        unsettled(),
    ]);
    let error = dns01_order(&authority, &fixture, &store, || {})
        .await
        .expect_err("an add that never settled fails the order");
    assert!(
        matches!(&error, RunError::Challenge(why) if why.contains("did not settle")),
        "{error:?}"
    );
    let requests = fake.lock().unwrap().requests.clone();
    let ids: Vec<&str> = requests[1..DNS01_TRIES + 1]
        .iter()
        .map(|(request, _)| request.id.as_str())
        .collect();
    assert!(ids.iter().all(|id| *id == ids[0]), "the same id: {ids:?}");
    assert_eq!(
        kinds(&fake),
        [
            ("add", true),
            ("add", true),
            ("add", true),
            ("add", true),
            ("remove", true),
            ("remove", true)
        ]
    );
    assert!(store.challenges().unwrap().is_empty());
}

/// The records go after a check that fails too. Every line is tried once before a retry. A
/// removal that does not settle goes again in the next round with a new id, written into its
/// line first. A removal refused for now keeps its line, for the next try of the task.
#[tokio::test]
async fn the_records_go_after_a_failed_check_and_a_refused_removal_keeps_its_line() {
    let authority = Authority::start(Vec::new()).await;
    let mut answered = dns01_answers(&authority);
    // The first check is answered with a problem, so the order fails there.
    answered[6] = canned(
        403,
        json!({ "type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT" }),
    );
    *authority.answers.lock().unwrap() = answered;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    fake.lock().unwrap().script.extend([
        AcmeOutcome::Applied,
        AcmeOutcome::Applied,
        // The first round: the removal of the name does not settle, and the one of the
        // wildcard is refused for now. The second round removes the name.
        AcmeOutcome::Unsettled(String::from("no answer")),
        AcmeOutcome::RefusedRetry(String::from("zone example-net is frozen")),
        AcmeOutcome::Applied,
    ]);
    dns01_order(&authority, &fixture, &store, || {})
        .await
        .expect_err("the check failed");
    let requests = fake.lock().unwrap().requests.clone();
    assert_eq!(
        kinds(&fake),
        [
            ("add", true),
            ("add", true),
            ("remove", true),
            ("remove", true),
            ("remove", true)
        ]
    );
    assert_ne!(requests[2].0.id, requests[4].0.id, "a new id for each try");
    let left = store.challenges().unwrap();
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].removal.as_deref(), Some(requests[3].0.id.as_str()));
    assert_eq!(left[0].name.as_deref(), Some("*.example.net"));
    assert_eq!(
        left[0].placement.as_deref(),
        Some(
            crate::store::placement_digest(
                "*.example.net",
                "example-net",
                "_acme-challenge.example.net."
            )
            .as_str()
        )
    );
}

/// An add that a later try refuses after a try that did not settle may have applied, so its
/// line stays, the order fails with the refusal, and step 5 removes its record: three tries
/// of adds, two removals.
#[tokio::test]
async fn an_add_refused_after_an_unsettled_try_keeps_its_line() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = dns01_answers(&authority);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    fake.lock().unwrap().script.extend([
        AcmeOutcome::Applied,
        AcmeOutcome::Unsettled(String::from("no answer")),
        AcmeOutcome::RefusedFinal(String::from("the name now places elsewhere")),
    ]);
    let error = dns01_order(&authority, &fixture, &store, || {})
        .await
        .expect_err("a refused add fails the order");
    assert!(
        matches!(&error, RunError::Challenge(why) if why.contains("places elsewhere")),
        "{error:?}"
    );
    assert_eq!(
        kinds(&fake),
        [
            ("add", true),
            ("add", true),
            ("add", true),
            ("remove", true),
            ("remove", true)
        ]
    );
    assert!(store.challenges().unwrap().is_empty());
}

/// A refused add whose line cannot go says so in the log, and the order still fails with the
/// refusal, not with the failure of the store.
#[tokio::test]
async fn a_line_that_cannot_go_still_names_the_refusal() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = dns01_answers(&authority);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let frozen = "zone example-net is frozen since the freeze at serial 7";
    {
        let mut fake = fake.lock().unwrap();
        fake.script.extend([
            AcmeOutcome::Applied,
            AcmeOutcome::RefusedRetry(frozen.to_owned()),
        ]);
        fake.break_lines_at = Some(1);
    }
    let error = dns01_order(&authority, &fixture, &store, || {})
        .await
        .expect_err("a refused add fails the order");
    assert!(
        matches!(&error, RunError::Challenge(why) if why.contains(frozen)),
        "{error:?}"
    );
}

/// An add whose try runs past the end of the order is removed after it lands, and never before:
/// the order times out while the second add stalls, step 5 waits for that try, and then removes
/// both records.
#[tokio::test]
async fn a_stalled_add_is_removed_after_it_lands() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = dns01_answers(&authority);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    fake.lock()
        .unwrap()
        .delays
        .extend([Duration::ZERO, Duration::from_secs(3)]);
    let client = authority.client();
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let error = run
        .order_limited(
            started(&fixture),
            dns01_plan(&authority),
            Limits {
                order: Duration::from_secs(2),
                ..Limits::default()
            },
            &mut std::collections::HashSet::new(),
        )
        .await
        .outcome
        .expect_err("the order timed out");
    assert_eq!(error, RunError::TimedOut);
    // Past the end of the stalled try, so a try that the order left behind has landed.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        kinds(&fake),
        [
            ("add", true),
            ("add", true),
            ("remove", true),
            ("remove", true)
        ]
    );
    assert!(
        fake.lock().unwrap().records.is_empty(),
        "a record outlived its order"
    );
    assert!(store.challenges().unwrap().is_empty());
}

/// Wait until no try of the add of a line in `store` runs, for 30 seconds at most, so a loaded
/// machine does not end the try after the test looked.
async fn tries_end(store: &Store) {
    let running = || {
        store
            .challenges()
            .unwrap()
            .iter()
            .any(|line| store.add_is_running(&line.add))
    };
    let started = tokio::time::Instant::now();
    while running() {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "a try never ended"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A try of an add that runs past the wait for it after its order goes on as a task of its own:
/// its line stays, a sweep while it runs leaves it alone, and the sweep after it ends removes
/// its record. The other record goes after the order.
#[tokio::test]
async fn a_try_past_its_order_is_kept_and_swept_after_it_ends() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = dns01_answers(&authority);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    fake.lock()
        .unwrap()
        .delays
        .extend([Duration::ZERO, Duration::from_secs(4)]);
    let client = authority.client();
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let limits = Limits {
        order: Duration::from_secs(2),
        running: Duration::from_secs(1),
        removal: Duration::from_secs(5),
    };
    let mut warned = std::collections::HashSet::new();
    let error = run
        .order_limited(
            started(&fixture),
            dns01_plan(&authority),
            limits,
            &mut warned,
        )
        .await
        .outcome
        .expect_err("the order timed out");
    assert_eq!(error, RunError::TimedOut);
    let left = store.challenges().unwrap();
    assert_eq!(left.len(), 1, "the line of the running try stays: {left:?}");
    let requests = || fake.lock().unwrap().requests.len();
    let before = requests();
    assert_eq!(run.sweep_dns01(&mut warned).await.unwrap(), 1);
    assert_eq!(requests(), before, "a sweep took the line of a running try");
    tries_end(&store).await;
    assert_eq!(run.sweep_dns01(&mut warned).await.unwrap(), 0);
    assert!(
        fake.lock().unwrap().records.is_empty(),
        "a record outlived its order"
    );
    assert!(store.challenges().unwrap().is_empty());
}

/// An order that its task drops while a try of an add runs leaves that try running: the sweep
/// removes the other record at once, leaves the line of the running try, and removes its record
/// once it ends.
#[tokio::test]
async fn a_cancelled_order_leaves_its_running_try_to_the_sweep() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = dns01_answers(&authority);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    fake.lock()
        .unwrap()
        .delays
        .extend([Duration::ZERO, Duration::from_secs(3)]);
    let client = authority.client();
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    tokio::select! {
        _ = run.order(started(&fixture), dns01_plan(&authority)) => {
            panic!("the order ended before its cancel");
        }
        () = tokio::time::sleep(Duration::from_millis(1500)) => {}
    }
    let mut warned = std::collections::HashSet::new();
    assert_eq!(run.sweep_dns01(&mut warned).await.unwrap(), 1);
    assert_eq!(store.challenges().unwrap().len(), 1);
    tries_end(&store).await;
    assert_eq!(run.sweep_dns01(&mut warned).await.unwrap(), 0);
    assert!(
        fake.lock().unwrap().records.is_empty(),
        "a record outlived its order"
    );
}

/// The removals get their own deadline after the wait for a slow add: both records go, though
/// the wait took longer than the removals may. The clock stops at the slow add, the last
/// exchange with the authority, so the wait and the removals run on paused time. The order has
/// room for a busy machine before it: else the clock never stops, and a removal takes a delay.
#[tokio::test(flavor = "current_thread")]
async fn the_removals_get_their_own_deadline_after_a_slow_add() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = dns01_answers(&authority);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    {
        let mut fake = fake.lock().unwrap();
        fake.delays.extend([
            Duration::ZERO,
            Duration::from_secs(60),
            Duration::from_millis(600),
            Duration::from_millis(600),
        ]);
        fake.pause_at = Some(1);
    }
    let client = authority.client();
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let limits = Limits {
        order: Duration::from_secs(30),
        running: Duration::from_secs(120),
        removal: Duration::from_secs(2),
    };
    run.order_limited(
        started(&fixture),
        dns01_plan(&authority),
        limits,
        &mut std::collections::HashSet::new(),
    )
    .await
    .outcome
    .expect_err("the order timed out");
    assert!(fake.lock().unwrap().records.is_empty());
    assert!(store.challenges().unwrap().is_empty());
}

/// One add takes one try in a round, whatever the file holds twice, and is counted once.
#[tokio::test]
async fn an_add_named_twice_takes_one_try() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let line = ChallengeLine {
        name: None,
        zone: String::from("example-net"),
        owner: String::from("_acme-challenge.example.net."),
        value: String::from("value"),
        placement: None,
        add: String::from("acme:twice"),
        removal: None,
    };
    store
        .write_challenges(&[line.clone(), line.clone()])
        .unwrap();
    fake.lock()
        .unwrap()
        .script
        .push_back(AcmeOutcome::RefusedRetry(String::from("frozen")));
    let client = Client::new(
        tokio_rustls::rustls::RootCertStore::empty(),
        "test",
        crate::client::Way::direct(),
    );
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let kept = run
        .remove_lines(&[line.clone(), line], &mut std::collections::HashSet::new())
        .await;
    assert_eq!(kept, 1);
    assert_eq!(fake.lock().unwrap().requests.len(), 1);
}

/// A removal refused for good drops its line, with a warning.
#[tokio::test(flavor = "current_thread")]
async fn a_removal_refused_for_good_warns() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let line = ChallengeLine {
        name: None,
        zone: String::from("gone-zone"),
        owner: String::from("_acme-challenge.example.net."),
        value: String::from("value"),
        placement: None,
        add: String::from("acme:final"),
        removal: None,
    };
    store.write_challenges(std::slice::from_ref(&line)).unwrap();
    fake.lock()
        .unwrap()
        .script
        .push_back(AcmeOutcome::RefusedFinal(String::from(
            "zone gone-zone is gone",
        )));
    let client = Client::new(
        tokio_rustls::rustls::RootCertStore::empty(),
        "test",
        crate::client::Way::direct(),
    );
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let (guard, log) = crate::testing::captured();
    let kept = run
        .remove_lines(&[line], &mut std::collections::HashSet::new())
        .await;
    drop(guard);
    assert_eq!(kept, 0);
    let said = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert!(
        said.lines()
            .any(|line| line.contains("WARN")
                && line.contains("cannot be removed, and its line goes")),
        "{said}"
    );
}

/// Step 5 tries every line once before the pause of a retry: with 100 lines whose removals each
/// take half a second and never settle, each line gets a try inside the limit of the removals.
/// A line that is gone from the file gets none.
#[tokio::test(start_paused = true)]
async fn every_line_gets_a_removal_try_before_any_pause() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let lines: Vec<ChallengeLine> = (0..100)
        .map(|at| ChallengeLine {
            name: Some(format!("n{at}.example.net")),
            zone: String::from("example-net"),
            owner: format!("_acme-challenge.n{at}.example.net."),
            value: format!("value-{at}"),
            placement: None,
            add: format!("acme:add-{at}"),
            removal: None,
        })
        .collect();
    store.write_challenges(&lines).unwrap();
    let mut gone = lines[0].clone();
    gone.add = String::from("acme:no-line");
    {
        let mut fake = fake.lock().unwrap();
        for _ in 0..400 {
            fake.script
                .push_back(AcmeOutcome::Unsettled(String::from("no answer")));
            fake.delays.push_back(Duration::from_millis(500));
        }
    }
    let client = Client::new(
        tokio_rustls::rustls::RootCertStore::empty(),
        "test",
        crate::client::Way::direct(),
    );
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let mut every = lines.clone();
    every.push(gone);
    let mut warned = std::collections::HashSet::new();
    let _ = tokio::time::timeout(DNS01_REMOVAL_LIMIT, run.remove_lines(&every, &mut warned)).await;
    let requests = fake.lock().unwrap().requests.clone();
    for line in &lines {
        assert!(
            requests.iter().any(|(request, lined)| *lined
                && matches!(&request.change, Dns01Change::Remove { add, .. } if add.as_str() == line.add)),
            "{} got no try",
            line.add
        );
    }
    assert!(
        !requests.iter().any(|(request, _)| matches!(
            &request.change,
            Dns01Change::Remove { add, .. } if add.as_str() == "acme:no-line"
        )),
        "a removal went without its line"
    );
}

/// A run over the fake applier and its fake name servers, for the tests of the wait.
fn waiting_run<'a>(
    client: &'a Client,
    store: &'a Store,
    fixture: &'a crate::testing::Fixture,
) -> Run<'a> {
    Run {
        client,
        store,
        sinks: &fixture.sinks,
    }
}

/// The records of a name and its wildcard at one owner, as the publish leaves them.
fn published(alias: Option<Dns01Alias>) -> Vec<(Dns01Placement, String)> {
    let owner = alias.as_ref().map_or_else(
        || String::from("_acme-challenge.example.net."),
        |alias| alias.target.clone(),
    );
    ["value-1", "value-2"]
        .iter()
        .map(|value| {
            let placed = Dns01Placement {
                zone: String::from("example-net"),
                owner: owner.clone(),
                alias: alias.clone(),
                negative_ttl: Duration::from_secs(300),
            };
            (placed, (*value).to_owned())
        })
        .collect()
}

/// The alias of the tests: a CNAME at `_acme-challenge.example.net` in `alias-zone`, whose
/// target holds the record.
fn alias() -> Dns01Alias {
    Dns01Alias {
        zone: String::from("alias-zone"),
        owner: String::from("_acme-challenge.example.net."),
        target: String::from("_acme-challenge.challenges.example.org."),
    }
}

/// The wait of a zone whose only name server answers passes on the first query of each record,
/// with no pause, and the order then asks for the first check.
#[tokio::test(start_paused = true)]
async fn the_wait_passes_on_the_first_query() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let client = Client::new(
        tokio_rustls::rustls::RootCertStore::empty(),
        "test",
        crate::client::Way::direct(),
    );
    let started = tokio::time::Instant::now();
    waiting_run(&client, &store, &fixture)
        .wait_dns01(&published(None))
        .await
        .unwrap();
    assert_eq!(started.elapsed(), Duration::ZERO, "no pause");
    let probes = fake.lock().unwrap().probes.clone();
    let values: Vec<&Expect> = probes.iter().map(|(_, expect)| expect).collect();
    assert_eq!(
        values,
        [
            &Expect::Txt {
                owner: String::from("_acme-challenge.example.net."),
                value: String::from("value-1")
            },
            &Expect::Txt {
                owner: String::from("_acme-challenge.example.net."),
                value: String::from("value-2")
            }
        ]
    );
}

/// Slow probes run side by side, and a probe that never ends is cut at the limit of the wait:
/// the wait fails within its limit, with the words of NAT loopback, rather than at the timeout
/// of the order. Forty addresses at 20 seconds each would take a round of 800 seconds alone.
#[tokio::test(start_paused = true)]
async fn slow_probes_end_the_wait_at_its_limit() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let addresses: Vec<std::net::IpAddr> = (1..=40)
        .map(|last| std::net::IpAddr::from([192, 0, 2, last]))
        .collect();
    {
        let mut fake = fake.lock().unwrap();
        let server = NameServer {
            name: String::from("ns.example.net."),
            addresses: addresses.clone(),
        };
        fake.servers
            .insert(String::from("example-net"), vec![server]);
        for address in &addresses[1..] {
            fake.probe_delays.insert(*address, Duration::from_secs(20));
        }
        fake.probe_delays
            .insert(addresses[0], Duration::from_secs(86_400));
    }
    let client = Client::new(
        tokio_rustls::rustls::RootCertStore::empty(),
        "test",
        crate::client::Way::direct(),
    );
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let started = tokio::time::Instant::now();
    let error = run
        .wait_dns01(&published(None))
        .await
        .expect_err("a probe that never ends fails the wait");
    assert!(
        started.elapsed() <= DNS01_WAIT_LIMIT,
        "{:?}",
        started.elapsed()
    );
    let RunError::Challenge(why) = error else {
        panic!("{error:?}");
    };
    assert!(why.contains("192.0.2.1 of zone example-net"), "{why}");
    assert!(!why.contains("192.0.2.2 "), "{why}");
    assert!(why.contains("NAT loopback"), "{why}");
}

/// A lookup of the name servers that never ends fails the wait at its limit.
#[tokio::test(start_paused = true)]
async fn a_lookup_of_the_name_servers_that_never_ends_fails_the_wait_at_its_limit() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    fake.lock().unwrap().servers_delay = Some(Duration::from_secs(86_400));
    let client = Client::new(
        tokio_rustls::rustls::RootCertStore::empty(),
        "test",
        crate::client::Way::direct(),
    );
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let started = tokio::time::Instant::now();
    let error = run
        .wait_dns01(&published(None))
        .await
        .expect_err("a lookup that never ends fails the wait");
    assert!(
        started.elapsed() <= DNS01_WAIT_LIMIT,
        "{:?}",
        started.elapsed()
    );
    let RunError::Challenge(why) = error else {
        panic!("{error:?}");
    };
    assert!(why.contains("are not known"), "{why}");
}

/// With an alias, the name servers of the zone of the alias answer the CNAME first, and only
/// then do the servers of the zone of the record answer the TXT. A lagging server of the zone
/// of the alias fails the wait after its limit, though every server of the zone of the record
/// would answer, and the problem names it.
#[tokio::test(start_paused = true)]
async fn the_alias_is_asked_first_and_a_lagging_server_of_it_fails_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let first = std::net::IpAddr::from([192, 0, 2, 1]);
    let lagging = std::net::IpAddr::from([192, 0, 2, 2]);
    fake.lock().unwrap().servers.insert(
        String::from("alias-zone"),
        vec![NameServer {
            name: String::from("ns.alias.test."),
            addresses: vec![first, lagging],
        }],
    );
    let client = Client::new(
        tokio_rustls::rustls::RootCertStore::empty(),
        "test",
        crate::client::Way::direct(),
    );
    let run = waiting_run(&client, &store, &fixture);
    run.wait_dns01(&published(Some(alias()))).await.unwrap();
    let kinds: Vec<(std::net::IpAddr, bool)> = fake
        .lock()
        .unwrap()
        .probes
        .iter()
        .map(|(address, expect)| (*address, matches!(expect, Expect::Cname { .. })))
        .collect();
    let default = std::net::IpAddr::from([192, 0, 2, 53]);
    assert_eq!(
        kinds,
        [
            (first, true),
            (lagging, true),
            (default, false),
            (default, false)
        ]
    );

    fake.lock().unwrap().probes.clear();
    let old = Probed::Wrong(String::from("the CNAME points at the old target"));
    fake.lock()
        .unwrap()
        .answers
        .insert(lagging, std::iter::repeat_n(old, 100).collect());
    let started = tokio::time::Instant::now();
    let error = run
        .wait_dns01(&published(Some(alias())))
        .await
        .expect_err("a lagging server of the alias fails the wait");
    assert!(started.elapsed() <= DNS01_WAIT_LIMIT);
    assert!(started.elapsed() + DNS01_WAIT_EVERY > DNS01_WAIT_LIMIT);
    let RunError::Challenge(why) = error else {
        panic!("{error:?}");
    };
    assert!(
        why.contains("ns.alias.test. at 192.0.2.2 of zone alias-zone"),
        "{why}"
    );
    assert!(
        why.contains("the CNAME at _acme-challenge.example.net."),
        "{why}"
    );
    assert!(!why.contains("NAT loopback"), "an answer came: {why}");
    let probes = fake.lock().unwrap().probes.clone();
    assert!(
        probes
            .iter()
            .all(|(_, expect)| matches!(expect, Expect::Cname { .. })),
        "the TXT was asked before the alias passed"
    );
    assert!(
        probes
            .iter()
            .filter(|(address, _)| *address == first)
            .count()
            == 1,
        "a passed address is asked again"
    );
}

/// An address that never answers fails the wait after its limit, about 30 probes later, and the
/// problem names it, says that it can be NAT loopback, and names acme_dns01_skip.
#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_fails_the_wait_and_names_nat_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let (fixture, fake) = dns01_fixture(dir.path());
    let silent = std::net::IpAddr::from([192, 0, 2, 53]);
    let none = Probed::NoAnswer(String::from("no answer in 2 seconds"));
    fake.lock()
        .unwrap()
        .answers
        .insert(silent, std::iter::repeat_n(none, 1000).collect());
    let client = Client::new(
        tokio_rustls::rustls::RootCertStore::empty(),
        "test",
        crate::client::Way::direct(),
    );
    let error = waiting_run(&client, &store, &fixture)
        .wait_dns01(&published(None))
        .await
        .expect_err("a silent server fails the wait");
    let RunError::Challenge(why) = error else {
        panic!("{error:?}");
    };
    for words in [
        "ns.example.net. at 192.0.2.53",
        "can be",
        "NAT loopback",
        "acme_dns01_skip",
    ] {
        assert!(why.contains(words), "{words:?} is not in {why}");
    }
    let probes = fake.lock().unwrap().probes.len();
    let rounds = (DNS01_WAIT_LIMIT.as_secs() / DNS01_WAIT_EVERY.as_secs()) as usize;
    // A round at the start and one at the end of each interval of the limit.
    assert_eq!(probes, 2 * (rounds + 1), "two records each round");
}

/// An order held at its finalize step while the source changes, then let finish, is stale: it
/// publishes nothing, and `current` is never written. The end-to-end form with the four
/// transports comes with the task that spawns the run in the binary.
#[tokio::test]
async fn an_order_whose_source_changed_at_finalize_serves_nothing() {
    let authority = Authority::start(Vec::new()).await;
    *authority.answers.lock().unwrap() = answers(&authority, "http-01");
    let fixture = fixture();
    let generation = Arc::clone(&fixture.generation);
    hook(&authority, move |seen| {
        if seen.path.ends_with("/finalize") {
            // A revision changes the source to files while the order is at finalize.
            generation.fetch_add(1, Ordering::SeqCst);
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let client = authority.client();
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let outcome = run
        .order(started(&fixture), plan(&authority, ChallengeKind::Http01))
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Stale);
    assert_eq!(store.current(), Ok(None), "a stale order wrote current");
    assert!(
        !dir.path().join("pki/acme/certificates").exists(),
        "a stale order wrote its certificate"
    );
    assert!(fixture.published.lock().unwrap().is_empty());
}

/// An order the authority refuses ends with its problem, and still takes its token out.
#[tokio::test]
async fn a_refused_order_takes_its_challenge_out() {
    let authority = Authority::start(Vec::new()).await;
    let mut answers = answers(&authority, "http-01");
    answers.truncate(6);
    let mut invalid = canned(
        200,
        json!({
            "status": "invalid",
            "identifier": { "type": "dns", "value": "dns.example.net" },
            "challenges": [{
                "type": "http-01", "url": authority.url("/chall/1"), "token": "tok_1",
                "error": { "type": "urn:ietf:params:acme:error:connection", "detail": "port 80" },
            }],
        }),
    );
    invalid.headers.push(("x-test", String::from("invalid")));
    answers.push(invalid);
    *authority.answers.lock().unwrap() = answers;
    let fixture = fixture();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let client = authority.client();
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let refused = run
        .order(started(&fixture), plan(&authority, ChallengeKind::Http01))
        .await;
    let Err(RunError::Problem(problem)) = refused else {
        panic!("the refusal was lost: {refused:?}");
    };
    assert_eq!(
        problem.kind(),
        Some("urn:ietf:params:acme:error:connection")
    );
    assert_eq!(
        fixture.sinks.http01.get("tok_1"),
        None,
        "the token outlived its order"
    );
}

/// An order dropped while it waits, as the timeout or a stopping server drops it, still takes
/// its challenge out.
#[tokio::test]
async fn a_dropped_order_takes_its_challenge_out() {
    let authority = Authority::start(Vec::new()).await;
    let mut answers = answers(&authority, "http-01");
    answers.truncate(6);
    answers[5] = canned(200, json!({ "status": "processing" })).with("retry-after", "3600");
    *authority.answers.lock().unwrap() = answers;
    let fixture = fixture();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path());
    let client = authority.client();
    let run = Run {
        client: &client,
        store: &store,
        sinks: &fixture.sinks,
    };
    let tokens = fixture.sinks.http01.clone();
    let mut order = Box::pin(run.order(started(&fixture), plan(&authority, ChallengeKind::Http01)));
    // Poll until the token is in its table, then drop the order in its wait.
    let present = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                outcome = &mut order => panic!("the order ended: {outcome:?}"),
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
            if tokens.get("tok_1").is_some() {
                break;
            }
        }
    })
    .await;
    assert!(present.is_ok(), "the token never went in");
    drop(order);
    assert_eq!(tokens.get("tok_1"), None, "the token outlived its order");
}
