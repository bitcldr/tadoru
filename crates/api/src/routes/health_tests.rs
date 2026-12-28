#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use super::*;
use crate::routes::*;
use axum::body::Body;
use axum::http::Request;
use tadoru_core::Role;
use tower::ServiceExt as _;

use crate::routes::tests::{call, get, patch, served, signed};
#[cfg(debug_assertions)]
use crate::routes::tests::{place_log, settled, with_unplaced_log};

/// The DNSSEC part of the health answer names each route once, and it says nothing where every
/// route answered with the signatures.
///
/// The `discovery` object is absent where the node names no host. It says `ok` where every
/// listener is named and a certificate serves, and names each problem otherwise.
#[test]
fn the_discovery_health_names_its_problems() {
    assert!(discovery_health(&tadoru_core::DiscoveryReport::default()).is_none());
    let address: std::net::IpAddr = "192.168.1.2".parse().expect("an address");
    let named = tadoru_core::DiscoveryReport {
        name: Some(String::from("dns.home.arpa")),
        local_answer: vec![address],
        sets: vec![address],
        problems: Vec::new(),
        ..tadoru_core::DiscoveryReport::default()
    };
    assert_eq!(
        serde_json::to_value(discovery_health(&named)).expect("a value"),
        serde_json::json!({
            "ok": false,
            "name": "dns.home.arpa",
            "local_answer": ["192.168.1.2"],
            "sets": ["192.168.1.2"],
        }),
        "no certificate serves"
    );
    let none = tadoru_core::DiscoveryReport {
        sets: Vec::new(),
        problems: vec![String::from(
            "the local zones answer dns.home.arpa with no address",
        )],
        ..named.clone()
    };
    let fitted = tadoru_core::DiscoveryReport {
        certificate: Some(tadoru_core::CertificateFit {
            for_name: false,
            answered: vec![(address, true)],
            upgrades: vec![(address, tadoru_core::Upgrade::Opportunistic)],
        }),
        ..named.clone()
    };
    assert_eq!(
        serde_json::to_value(discovery_health(&fitted)).expect("a value")["ok"],
        true
    );
    assert_eq!(
        serde_json::to_value(discovery_health(&fitted)).expect("a value")["certificate"],
        serde_json::json!({
            "valid_for_name": false,
            "answered": [{"address": "192.168.1.2", "answers": true}],
            "addresses": [{"address": "192.168.1.2", "upgrade": "opportunistic"}],
        })
    );
    let body = serde_json::to_value(discovery_health(&none)).expect("a value");
    assert_eq!(body["ok"], false);
    assert_eq!(body["sets"], serde_json::json!([]));
    assert_eq!(body["problems"].as_array().map(Vec::len), Some(1));
}

/// A dashboard alerts on a field appearing, so an empty list must not be in the answer. The
/// value is tested rather than the route, because the state a test router carries has no probe
/// behind it.
#[test]
fn the_dnssec_health_names_a_route_once_and_stays_quiet_otherwise() {
    let quiet = DnssecHealth {
        ok: true,
        signatures_stripped: Vec::new(),
        no_answer: Vec::new(),
        negative_trust_anchors: Vec::new(),
        anchors: None,
    };
    let body = serde_json::to_value(&quiet).expect("a value");
    assert_eq!(body, serde_json::json!({ "ok": true }), "no empty lists");

    let report = tadoru_core::Report {
        stripping: vec![String::from("corp.example.")],
        no_answer: vec![String::from("upstreams")],
    };
    let loud = DnssecHealth {
        ok: report.ok(),
        signatures_stripped: report.stripping,
        no_answer: report.no_answer,
        negative_trust_anchors: Vec::new(),
        anchors: None,
    };
    assert_eq!(
        serde_json::to_value(&loud).expect("a value"),
        serde_json::json!({
            "ok": false,
            "signatures_stripped": ["corp.example."],
            "no_answer": ["upstreams"],
        }),
        "each route is named under what it did"
    );
}

/// A certificate entry carries its state, its file and its expiry, and a problem only where the
/// last read was refused. The state is judged at the time of the request.
#[test]
fn a_certificate_entry_follows_the_report() {
    use std::time::{Duration, UNIX_EPOCH};
    let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
    let mut report = tadoru_core::CertificateReport {
        origin: tadoru_core::CertificateOrigin::Files,
        file: std::path::PathBuf::from("/etc/letsencrypt/live/dns.example.net/fullchain.pem"),
        validity: Some(tadoru_core::Validity {
            not_before: at(1_700_000_000),
            expires: at(1_800_000_000),
        }),
        problem: None,
        fingerprints: None,
    };
    assert_eq!(
        serde_json::to_value(certificate_health(&report, at(1_790_000_000))).expect("a value"),
        serde_json::json!({
            "ok": true,
            "state": "ok",
            "file": "/etc/letsencrypt/live/dns.example.net/fullchain.pem",
            "expires_at": 1_800_000_000_u64,
        })
    );

    report.problem = Some(String::from(
        "node.toml: tls_certificate_file names x, which does not open",
    ));
    let failed =
        serde_json::to_value(certificate_health(&report, at(1_790_000_000))).expect("a value");
    assert_eq!(failed["ok"], false);
    assert_eq!(failed["state"], "reload_failed");
    assert!(failed["problem"].is_string());

    let expired =
        serde_json::to_value(certificate_health(&report, at(1_800_000_000))).expect("a value");
    assert_eq!(
        expired["state"], "expired",
        "an expiry outranks a failed reload"
    );

    // A server that waits for its first ACME certificate has no expiry, and names the
    // problem of the order that failed.
    let waiting = tadoru_core::CertificateReport {
        origin: tadoru_core::CertificateOrigin::Acme,
        file: std::path::PathBuf::from("pki/acme/current"),
        validity: None,
        problem: None,
        fingerprints: None,
    };
    assert_eq!(
        serde_json::to_value(certificate_health(&waiting, at(1_790_000_000))).expect("a value"),
        serde_json::json!({
            "ok": false,
            "state": "waiting_for_acme",
            "file": "pki/acme/current",
        })
    );
    let failing = tadoru_core::CertificateReport {
        problem: Some(String::from(
            "the newOrder step failed with rateLimited: too many",
        )),
        ..waiting
    };
    let failing =
        serde_json::to_value(certificate_health(&failing, at(1_790_000_000))).expect("a value");
    assert_eq!(failing["state"], "renewal_failing");
    assert!(failing["problem"].is_string());
}

/// A certificate that the server made carries its two fingerprints, each in its labelled form,
/// and its state; one that waits for its first certificate carries none. Break: the bytes in
/// another order, lowercase hexadecimal, or base64 with no padding.
#[test]
fn a_self_signed_entry_carries_its_fingerprints() {
    use std::time::{Duration, UNIX_EPOCH};
    let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
    let mut certificate = [0u8; 32];
    for (at, octet) in certificate.iter_mut().enumerate() {
        *octet = u8::try_from(at * 8).unwrap_or(0) | 0x0a;
    }
    let report = tadoru_core::CertificateReport {
        origin: tadoru_core::CertificateOrigin::SelfSigned,
        file: std::path::PathBuf::from("pki/self-signed/current"),
        validity: Some(tadoru_core::Validity {
            not_before: at(1_700_000_000),
            expires: at(1_800_000_000),
        }),
        problem: None,
        fingerprints: Some(tadoru_core::Fingerprints {
            certificate,
            public_key: [0xfb; 32],
        }),
    };
    let entry =
        serde_json::to_value(certificate_health(&report, at(1_790_000_000))).expect("a value");
    assert_eq!(entry["state"], "ok");
    assert_eq!(entry["file"], "pki/self-signed/current");
    assert_eq!(
        entry["fingerprints"]["certificate_sha256"],
        "0A:0A:1A:1A:2A:2A:3A:3A:4A:4A:5A:5A:6A:6A:7A:7A:8A:8A:9A:9A:AA:AA:BA:BA:CA:CA:DA:DA:EA:EA:FA:FA"
    );
    assert_eq!(
        entry["fingerprints"]["public_key_sha256"],
        "+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s="
    );
    let first = tadoru_core::CertificateReport {
        validity: None,
        fingerprints: None,
        problem: Some(String::from("the store is busy")),
        ..report
    };
    let first =
        serde_json::to_value(certificate_health(&first, at(1_790_000_000))).expect("a value");
    assert_eq!(first["state"], "renewal_failing");
    assert!(first.get("fingerprints").is_none());
    assert!(first.get("expires_at").is_none());
}

/// The `anchors` object says which keys are trusted and which wait, and a field that holds
/// nothing is absent. The stale time, no trusted key and a wrong clock each make it not ok. A
/// failed refresh, a damaged file and a clock in its grace window alone do not.
#[test]
fn the_anchors_object_follows_the_report() {
    use std::time::{Duration, UNIX_EPOCH};
    use tadoru_core::{AnchorProblem, AnchorReport, Clock, PendingAnchor};
    let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
    let report = AnchorReport {
        trusted: vec![20326],
        pending: vec![PendingAnchor {
            tag: 38696,
            trusted_from: at(1_792_000_000),
        }],
        deleted: false,
        last_success: Some(at(1_790_467_200)),
        stale_at: at(1_790_726_400),
        problem: Some(AnchorProblem::NoKeySet),
        damaged: true,
        states: tadoru_core::AnchorStates::default(),
    };
    let now = at(1_790_467_300);
    assert_eq!(
        serde_json::to_value(anchors_health(&report, now, Clock::Synchronized)).expect("a value"),
        serde_json::json!({
            "ok": true,
            "trusted": [20326],
            "pending": [{"tag": 38696, "trusted_from": 1_792_000_000_u64}],
            "last_success": 1_790_467_200_u64,
            "stale_at": 1_790_726_400_u64,
            "problem": "no root key set came back",
            "damaged": true,
        })
    );
    assert!(anchors_health(&report, at(1_790_726_400), Clock::Synchronized).ok);
    assert!(
        !anchors_health(&report, at(1_790_726_401), Clock::Synchronized).ok,
        "stale"
    );
    assert!(anchors_health(&report, now, Clock::Unconfirmed).ok);
    assert!(anchors_health(&report, now, Clock::Assumed).ok);
    assert!(
        !anchors_health(&report, now, Clock::Wrong).ok,
        "no refresh runs under a wrong clock"
    );

    let first = AnchorReport {
        pending: Vec::new(),
        last_success: None,
        problem: None,
        damaged: false,
        ..report.clone()
    };
    assert_eq!(
        serde_json::to_value(anchors_health(&first, now, Clock::Synchronized)).expect("a value"),
        serde_json::json!({"ok": true, "trusted": [20326], "stale_at": 1_790_726_400_u64}),
        "a start before its first refresh"
    );
    let deleted = AnchorReport {
        trusted: Vec::new(),
        deleted: true,
        problem: Some(AnchorProblem::Skipped),
        ..first.clone()
    };
    assert_eq!(
        serde_json::to_value(anchors_health(&deleted, now, Clock::Synchronized)).expect("a value"),
        serde_json::json!({
            "ok": false,
            "trusted": [],
            "deleted": true,
            "stale_at": 1_790_726_400_u64,
            "problem": "the resolver was too busy to ask for the root's key set",
        }),
    );
    let none = AnchorReport {
        trusted: Vec::new(),
        ..first
    };
    assert!(!anchors_health(&none, now, Clock::Synchronized).ok);
}

/// The `dnssec` object of the route is not ok where its `anchors` object is not, even where
/// every route answered the probe with the signatures.
#[tokio::test]
async fn stale_anchors_make_the_dnssec_object_not_ok() {
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};
    let (_dir, mut state, _, _) = crate::testing::served();
    let signatures = Arc::new(tadoru_core::Signatures::default());
    signatures.record(Default::default(), Some(tadoru_core::Report::default()));
    state.signatures = Some(signatures);
    let report = |stale_at| tadoru_core::AnchorReport {
        trusted: vec![20326, 38696],
        pending: Vec::new(),
        deleted: false,
        last_success: Some(UNIX_EPOCH),
        stale_at,
        problem: None,
        damaged: false,
        states: tadoru_core::AnchorStates::default(),
    };
    let published = Arc::new(arc_swap::ArcSwap::from_pointee(report(
        std::time::SystemTime::now() + Duration::from_secs(86_400),
    )));
    state.anchors = Some(Arc::clone(&published));
    let router = crate::testing::router(state, crate::Door::Socket);

    let (_, body) = call(&router, get("/api/health")).await;
    let health: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(health["dnssec"]["ok"], true, "{body}");
    assert_eq!(health["dnssec"]["anchors"]["ok"], true, "{body}");

    published.store(Arc::new(report(UNIX_EPOCH + Duration::from_secs(1))));
    let (_, body) = call(&router, get("/api/health")).await;
    let health: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(health["dnssec"]["ok"], false, "{body}");
    assert_eq!(health["dnssec"]["anchors"]["ok"], false, "{body}");
}

/// Each entry of the file is listed in its order, with its state, and the note only where the
/// file gives one. The lift, the clock and the end each decide a state.
#[test]
fn the_negative_trust_anchors_are_listed_with_their_state() {
    use std::time::{Duration, UNIX_EPOCH};
    use tadoru_core::{Clock, NegativeAnchor, NegativeAnchors};
    let now = UNIX_EPOCH + Duration::from_secs(1_789_000_000);
    let entry = |suffix: &str, until: u64, note: Option<&str>| {
        NegativeAnchor::new(
            dns_proto::Name::from_text(suffix).expect("a name"),
            UNIX_EPOCH + Duration::from_secs(until),
            note.map(String::from),
            true,
        )
    };
    let open = entry("broken.example", 1_789_086_400, Some("ticket 7"));
    let fixed = entry("fixed.example", 1_789_086_400, None);
    let ended = entry("old.example", 1_788_999_999, None);
    let file = NegativeAnchors::new(vec![open, fixed.clone(), ended]);
    let lifted = [fixed].into_iter().collect();

    let listed = negative_health(&file, now, Clock::Synchronized, &lifted);
    assert_eq!(
        serde_json::to_value(&listed).expect("a value"),
        serde_json::json!([
            {"suffix": "broken.example.", "until": 1_789_086_400_u64, "state": "active",
             "note": "ticket 7"},
            {"suffix": "fixed.example.", "until": 1_789_086_400_u64, "state": "lifted"},
            {"suffix": "old.example.", "until": 1_788_999_999_u64, "state": "expired"},
        ])
    );
    let untrusted = negative_health(&file, now, Clock::Unconfirmed, &lifted);
    let states: Vec<NegativeTrustAnchorState> = untrusted.iter().map(|entry| entry.state).collect();
    assert_eq!(
        states,
        [
            NegativeTrustAnchorState::Waiting,
            NegativeTrustAnchorState::Lifted,
            NegativeTrustAnchorState::Expired
        ],
        "the lift and the end still apply on an untrusted clock"
    );
    assert!(
        negative_health(
            &NegativeAnchors::default(),
            now,
            Clock::Synchronized,
            &lifted
        )
        .is_empty()
    );
}

/// The `clock` object follows the gate in each of its four states. `grace_left` is there only
/// under `unconfirmed`, and `witnessed` stays beside `wrong`, which is the conflict an operator
/// looks for.
#[test]
fn the_clock_object_follows_the_gate() {
    use std::time::{Duration, Instant, UNIX_EPOCH};
    let floor = UNIX_EPOCH + Duration::from_secs(1_788_998_400);
    let started = Instant::now();
    let later = floor + Duration::from_secs(3_600);
    let gate = tadoru_core::ClockGate::new(floor, started, Duration::from_secs(600));
    gate.count_graced();
    gate.count_graced();
    gate.count_refused();

    let unconfirmed = clock_health(&gate.report(later, started));
    assert_eq!(
        serde_json::to_value(&unconfirmed).expect("a value"),
        serde_json::json!({
            "state": "unconfirmed",
            "grace": true,
            "witnessed": false,
            "now": 1_789_002_000_u64,
            "floor": 1_788_998_400_u64,
            "grace_left": 600,
            "graced": 2,
            "refused": 1,
        })
    );

    let ended = started + Duration::from_secs(601);
    let assumed = clock_health(&gate.report(later, ended));
    assert_eq!(assumed.state, ClockHealthState::Assumed);
    assert!(!assumed.grace);
    assert_eq!(assumed.grace_left, None, "no window is left to count");

    gate.witness();
    let synchronized = clock_health(&gate.report(later, started));
    assert_eq!(synchronized.state, ClockHealthState::Synchronized);
    assert!(!synchronized.grace && synchronized.witnessed);
    assert_eq!(synchronized.grace_left, None);

    let before = floor - Duration::from_secs(60);
    let wrong = clock_health(&gate.report(before, started));
    assert_eq!(wrong.state, ClockHealthState::Wrong);
    assert!(wrong.grace, "the grace names answer under a wrong clock");
    assert!(wrong.witnessed, "the witness stays, so the conflict shows");
    assert_eq!(wrong.grace_left, None);
    assert!(wrong.now < wrong.floor);
}

/// A server with a gate carries `clock` on `/api/health`, and one without it says nothing.
#[tokio::test]
async fn the_health_route_carries_the_clock_of_its_gate() {
    let (_dir, router, _) = served();
    let (_, body) = call(&router, get("/api/health")).await;
    let health: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert!(health.get("clock").is_none(), "{health}");

    let (_dir, mut state, _manager, _token) = crate::testing::served();
    state.clock = Some(std::sync::Arc::new(tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        std::time::Instant::now(),
        std::time::Duration::ZERO,
    )));
    let router = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&router, get("/api/health")).await;
    assert_eq!(status, StatusCode::OK);
    let health: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(health["clock"]["state"], "assumed", "{health}");
    assert!(health["clock"].get("grace_left").is_none(), "{health}");
}

/// The health counts the tokens that end within 14 days, with no name, and says nothing where none does.
/// Break: a longer span, or the id of a token in the answer.
#[tokio::test]
async fn the_health_route_counts_the_tokens_that_end_soon() {
    let (_dir, state, _manager, _token) = crate::testing::served();
    let account = state.auth.account_named("tester").unwrap().unwrap();
    let router = crate::testing::router(state.clone(), crate::Door::Socket);
    let health = async || {
        let (status, body) = call(&router, get("/api/health")).await;
        assert_eq!(status, StatusCode::OK);
        body
    };
    let put = |id: &str, days: i64| {
        let token = state::Token {
            id: id.to_string(),
            verifier: String::from("the-hash-of-the-secret"),
            kind: state::TokenKind::Api,
            label: Some(format!("label of {id}")),
            account: Some(account.id.clone()),
            created_at: UnixSeconds::new(100),
            expires_at: Some(UnixSeconds::new(now_seconds() + days * 86_400)),
            spent_at: None,
        };
        let by = tadoru_core::Acting::server();
        state
            .auth
            .put_token(&token, &by, UnixSeconds::new(100))
            .unwrap();
    };

    put("ends-later", 15);
    let body = health().await;
    assert!(!body.contains("tokens_ending_soon"), "{body}");

    put("ends-soon", 13);
    put("ends-sooner", 1);
    let body = health().await;
    let report: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(report["tokens_ending_soon"], 2, "{body}");
    assert!(
        !body.contains("ends-soon") && !body.contains("label of"),
        "{body}"
    );
}

/// A source that is serving nothing makes the health line say which one, and why.
///
/// A dashboard showing green while a list blocks nothing is a dashboard hiding a failure of
/// blocking. The function is tested rather than the route, because the route's answer is this
/// value and the state a test router carries has no blocking behind it.
#[test]
fn a_source_serving_nothing_is_named_in_the_health_line() {
    use blocklist::gate::Refusal;
    use blocklist::record::{Attempt, Records};

    let file = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"serving\"\nurl = \"https://lists.example.com/a\"\n\
             [[source]]\nid = \"refused\"\nurl = \"https://lists.example.com/b\"\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .expect("a checked file");
    let sources = file.sources();

    // One source with a rule, under the key its own settings name.
    let mut compiler = blocklist::Compiler::new(sources[0].reading());
    compiler
        .read_body(b"ads.example.com\n")
        .expect("a body of one name");
    let (rules, counts) = compiler.finish();
    let held = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
        blocklist::Sources::empty().with(std::sync::Arc::new(blocklist::Compiled {
            id: sources[0].id().clone(),
            rules,
            scope: sources[0].scope(),
            counts,
            inputs: sources[0].inputs(),
        })),
    ));

    // And the other refused, with the numbers the gate refused it with. The record carries the
    // fingerprint of the settings its pass was under, the same as a real one.
    let mut records = Records::new();
    let mut refused = Attempt::refused(
        sources[1].id().clone(),
        1000,
        Refusal::TooFew {
            rules: 3,
            floor: 100,
            action: blocklist::Action::Block,
        },
        None,
    );
    refused.inputs = Some(sources[1].inputs());
    records.insert(sources[1].id().clone(), refused);
    let blocking = Blocking {
        held,
        records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
        refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        refresher: None,
    };

    let health = blocking_health(&blocking, sources, Sees::Full);
    assert!(!health.ok, "one source is serving nothing");
    assert_eq!(health.sources, 2);
    assert_eq!(health.serving, 1);
    assert_eq!(health.empty.len(), 1);
    assert_eq!(health.empty[0].id, "refused");
    assert_eq!(health.empty[0].state, Some(AttemptState::Refused));
    let problem = health.empty[0].problem.as_deref().expect("the numbers");
    assert!(problem.contains("100"), "{problem}");

    // Every source serving is ok, and nothing to report.
    let one = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"serving\"\nurl = \"https://lists.example.com/a\"\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .expect("a checked file");
    let health = blocking_health(&blocking, one.sources(), Sees::Full);
    assert!(health.ok);
    assert_eq!(health.serving, 1);
    assert!(health.empty.is_empty());

    // A source nothing has ever read has no state to report, and is still not serving. That is
    // the answer for the seconds between a start and its first pass.
    let never = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"new\"\nurl = \"https://lists.example.com/c\"\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .expect("a checked file");
    let health = blocking_health(&blocking, never.sources(), Sees::Full);
    assert!(!health.ok);
    assert_eq!(health.empty[0].state, None);
    assert_eq!(health.empty[0].problem, None);

    // A record about the settings before a change is not this source's record. The operator
    // changed `subtree`, so the set that was serving no longer answers and the pass this server
    // remembers was about the list as it used to be compiled. Reporting that pass as this
    // source's would read as "the last pass worked" beside "serving nothing". Found by review.
    let changed = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"refused\"\nurl = \"https://lists.example.com/b\"\n\
             subtree = false\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .expect("a checked file");
    let health = blocking_health(&blocking, changed.sources(), Sees::Full);
    assert!(!health.ok);
    assert_eq!(health.empty[0].id, "refused");
    assert_eq!(
        health.empty[0].state, None,
        "the record belongs to the settings before the change"
    );

    // And with the fingerprint of the settings it names now, the record is its own again.
    let mut records = blocking.records.load().as_ref().clone();
    if let Some(attempt) = records.get_mut(changed.sources()[0].id()) {
        attempt.inputs = Some(changed.sources()[0].inputs());
    }
    let blocking = Blocking {
        held: std::sync::Arc::clone(&blocking.held),
        records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
        refreshing: std::sync::Arc::clone(&blocking.refreshing),
        refresher: None,
    };
    let health = blocking_health(&blocking, changed.sources(), Sees::Full);
    assert_eq!(health.empty[0].state, Some(AttemptState::Refused));
}

/// An empty list names the kind of its last failed attempt in the health, for every role, while
/// the text of the problem keeps its role rule. A list with no failed attempt has no kind.
/// Break: drop `unreached` from `EmptySource` or from `blocking_health`.
#[test]
fn an_empty_list_names_the_kind_it_was_not_reached_for() {
    use blocklist::gate::Refusal;
    use blocklist::record::{Attempt, Records, Unreached};

    let file = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"house\"\nurl = \"https://lists.example.com/a\"\n\
             [[source]]\nid = \"gate\"\nurl = \"https://lists.example.com/b\"\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .expect("a checked file");
    let sources = file.sources();
    let mut records = Records::new();
    let mut inside = Attempt::unreachable(
        sources[0].id().clone(),
        1000,
        String::from("10.0.0.1:443 is inside this network"),
    );
    inside.unreached = Some(Unreached::Inside);
    inside.inputs = Some(sources[0].inputs());
    records.insert(sources[0].id().clone(), inside);
    let mut refused = Attempt::refused(
        sources[1].id().clone(),
        1000,
        Refusal::TooFew {
            rules: 3,
            floor: 100,
            action: blocklist::Action::Block,
        },
        None,
    );
    refused.inputs = Some(sources[1].inputs());
    records.insert(sources[1].id().clone(), refused);
    let blocking = Blocking {
        held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty())),
        records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
        refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        refresher: None,
    };

    let full = blocking_health(&blocking, sources, Sees::Full);
    assert_eq!(full.empty[0].unreached, Some(UnreachedKind::Inside));
    assert_eq!(
        full.empty[0].problem.as_deref(),
        Some("10.0.0.1:443 is inside this network")
    );
    assert_eq!(
        full.empty[1].unreached, None,
        "a gate's refusal has no kind"
    );

    let coarse = blocking_health(&blocking, sources, Sees::Coarse);
    assert_eq!(coarse.empty[0].unreached, Some(UnreachedKind::Inside));
    let problem = coarse.empty[0].problem.as_deref().expect("the words");
    assert!(!problem.contains("10.0.0.1"), "{problem}");

    let json = serde_json::to_value(&coarse).expect("serializes");
    assert_eq!(json["empty"][0]["unreached"], "inside");
    assert!(json["empty"][1].get("unreached").is_none());
}

/// A working allow source is `ok` in the health, and its row counts its allow rules and says
/// `allow`. The source comes from the key of the file, and its body of plain names compiles to
/// allow rules alone. Break: count block rules in `report_of` or in `blocking_health`, or write
/// `block` on the row.
#[test]
fn a_working_allow_source_serves_in_the_health() {
    let file = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"fixes\"\nurl = \"https://lists.example.com/a\"\n\
             action = \"allow\"\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .expect("a checked file");
    let source = &file.sources()[0];
    let mut compiler = blocklist::Compiler::new(source.reading());
    compiler
        .read_body(b"ok.example.org\nfine.example.org\n")
        .expect("a body of names");
    let (rules, counts) = compiler.finish();
    assert_eq!(rules.block_rules(), 0, "an allow source blocks nothing");
    let held = blocklist::Sources::empty().with(std::sync::Arc::new(blocklist::Compiled {
        id: source.id().clone(),
        rules,
        scope: source.scope(),
        counts,
        inputs: source.inputs(),
    }));
    let records = blocklist::record::Records::new();

    let row = report_of(source, &held, &records, None, Sees::Full);
    assert_eq!(row.action, SourceAction::Allow);
    assert_eq!(row.state, SourceReportState::Ok);
    assert_eq!(row.serving.as_ref().map(|serving| serving.rules), Some(2));
    assert_eq!(serde_json::to_value(&row).unwrap()["action"], "allow");

    let blocking = Blocking {
        held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(held)),
        records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
        refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        refresher: None,
    };
    let health = blocking_health(&blocking, file.sources(), Sees::Full);
    assert!(health.ok, "{health:?}");
    assert_eq!(health.serving, 1);
    assert!(health.empty.is_empty());
}

/// A block source counts its block rules alone, in the row and in the health, as before a
/// source had an action. Its `@@` lines are rules of its set and not rules of its action, and
/// a block source of `@@` lines alone blocks nothing, so it serves nothing in the health. The
/// row says `block`. Break: count every rule of the set in `report_of` or in
/// `blocking_health`, or write `allow` on the row.
#[test]
fn a_block_source_counts_its_block_rules_alone() {
    let file = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"mixed\"\nurl = \"https://lists.example.com/a\"\n\
             exceptions = \"global\"\n\
             [[source]]\nid = \"exceptions\"\nurl = \"https://lists.example.com/b\"\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .expect("a checked file");
    let sources = file.sources();
    let set = |source: &settings::blocking::Source, body: &[u8], all: usize| {
        let mut compiler = blocklist::Compiler::new(source.reading());
        compiler.read_body(body).expect("a body of names");
        let (rules, counts) = compiler.finish();
        assert_eq!(rules.len(), all, "the set holds its allow rules too");
        std::sync::Arc::new(blocklist::Compiled {
            id: source.id().clone(),
            rules,
            scope: source.scope(),
            counts,
            inputs: source.inputs(),
        })
    };
    let held = blocklist::Sources::empty()
        .with(set(
            &sources[0],
            b"ads.example.com\ntrack.example.com\n@@||ok.ads.example.com^\n",
            3,
        ))
        .with(set(
            &sources[1],
            b"@@||a.example.org^\n@@||b.example.org^\n",
            2,
        ));
    let records = blocklist::record::Records::new();

    let mixed = report_of(&sources[0], &held, &records, None, Sees::Full);
    assert_eq!(mixed.action, SourceAction::Block);
    assert_eq!(mixed.state, SourceReportState::Ok);
    assert_eq!(mixed.serving.as_ref().map(|serving| serving.rules), Some(2));
    let exceptions = report_of(&sources[1], &held, &records, None, Sees::Full);
    assert_eq!(exceptions.action, SourceAction::Block);
    assert_eq!(
        exceptions.serving.as_ref().map(|serving| serving.rules),
        Some(0)
    );

    let blocking = Blocking {
        held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(held)),
        records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
        refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        refresher: None,
    };
    let health = blocking_health(&blocking, sources, Sees::Full);
    assert!(!health.ok);
    assert_eq!(health.serving, 1);
    assert_eq!(health.empty.len(), 1);
    assert_eq!(health.empty[0].id, "exceptions");
}

/// A read answers from the snapshot, which is what the server is running.
#[tokio::test]
async fn a_read_answers_what_is_running() {
    let (_dir, router, _) = served();
    let (status, body) = call(&router, get("/api/health")).await;
    assert_eq!(status, StatusCode::OK);

    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["live"], true);
    assert_eq!(health["revision"], 1);
    assert!(health.get("blocking_disabled").is_none(), "{health}");
}

/// The health answer carries no entity tag on any door, with a credential and without one: its
/// body moves with no new revision.
#[tokio::test]
async fn health_carries_no_tag_on_any_door() {
    for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
        let (_dir, state, _manager, token) = crate::testing::served();
        let router = crate::testing::router(state, door);
        for credential in [None, Some(format!("Bearer {token}"))] {
            let mut request = Request::builder().uri("/api/health");
            if let Some(credential) = &credential {
                request = request.header("authorization", credential);
            }
            let response = router
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{door:?} {credential:?}");
            assert_eq!(response.headers().get("etag"), None, "{door:?}");
        }
    }
}

/// A refusal reaches `/health`, so a monitoring system sees that something
/// tried to change the configuration and the server would not have it.
#[tokio::test]
async fn health_reports_the_last_refusal() {
    let (_dir, router, _) = served();
    let (_, before) = call(&router, get("/api/health")).await;
    assert!(!before.contains("last_failure"), "{before}");

    call(&router, patch(r#"{"max_retries":900}"#)).await;

    let (_, after) = call(&router, get("/api/health")).await;
    let health: serde_json::Value = serde_json::from_str(&after).unwrap();
    assert!(
        health["last_failure"]["problem"]
            .as_str()
            .unwrap_or_default()
            .contains("0 to 10"),
        "{after}"
    );
    assert_eq!(health["revision"], 1, "a refusal moved the revision");
}

/// The health answer gives each entry of `listen` as `node.toml` writes it back, with the
/// port that an entry left out, and with its device after `@` on Linux, where a device reads.
/// Elsewhere the entry with a device is refused with 422 under its setting, and the answer
/// keeps the list before it.
#[tokio::test]
async fn health_gives_each_listen_entry_as_written() {
    let (_dir, router, _) = served();
    let node = |body: &str| {
        signed()
            .method("PATCH")
            .uri("/api/node")
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    let listen = |health: &str| {
        let health: serde_json::Value = serde_json::from_str(health).unwrap();
        health["listen"].clone()
    };
    let (status, body) = call(
        &router,
        node(r#"{"listen": ["192.0.2.1", "[2001:db8::1]:53", "[fe80::1%7]:5353"]}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let wanted = serde_json::json!(["192.0.2.1:5300", "[2001:db8::1]:53", "[fe80::1%7]:5353"]);
    let (_, health) = call(&router, get("/api/health")).await;
    assert_eq!(listen(&health), wanted, "{health}");
    let (_, written) = call(&router, get("/api/node")).await;
    assert_eq!(listen(&written), wanted, "{written}");

    let (status, body) = call(&router, node(r#"{"listen": ["192.0.2.1:53@eth0"]}"#)).await;
    if cfg!(target_os = "linux") {
        assert_eq!(status, StatusCode::OK, "{body}");
        let wanted = serde_json::json!(["192.0.2.1:53@eth0"]);
        let (_, health) = call(&router, get("/api/health")).await;
        assert_eq!(listen(&health), wanted, "{health}");
        let (_, written) = call(&router, get("/api/node")).await;
        assert_eq!(listen(&written), wanted, "{written}");
    } else {
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["setting"], "listen", "{body}");
        assert_eq!(
            problem["detail"],
            "\"192.0.2.1:53@eth0\" names the device \"eth0\", and a listener binds to a \
                 device on Linux alone. Remove the device to listen on 192.0.2.1:53",
            "{body}"
        );
        let (_, health) = call(&router, get("/api/health")).await;
        assert_eq!(listen(&health), wanted, "{health}");
    }
}

/// A zone whose journal does not read is stopped by the replay of the start, and the health
/// answer names it with its state and its reason.
#[tokio::test]
async fn health_names_a_zone_that_the_start_stopped() {
    let (dir, state, manager, _) = crate::testing::served();
    let live = std::sync::Arc::clone(&state.live);
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: PathBuf::from(format!("zones/lab-test/{name}")),
        content: content.into(),
    };
    let add = Command {
        id: tadoru_core::CommandId::new("add-zone").unwrap(),
        origin: config::ChangeOrigin::Api {
            user: "admin".into(),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Batch(vec![
            file("zone.toml", "name = \"lab.test\"\nkind = \"primary\"\n"),
            file(
                "records.zone",
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                     ns IN A 192.0.2.1\n",
            ),
        ]),
    };
    manager.submit(add, UnixSeconds::new(200)).unwrap();
    let journal = dir.path().join("state/zones/lab-test/updates.jnl");
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::fs::write(&journal, [0xaa; 200]).unwrap();
    let snapshot = manager.snapshot_of(live.revision()).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), CommandError>(())
        })
        .unwrap();

    let router = crate::testing::router(state, crate::Door::Socket);
    let (_, body) = call(&router, get("/api/health")).await;
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health["zones"][0]["zone"], "lab-test", "{body}");
    assert_eq!(health["zones"][0]["state"], "stopped", "{body}");
    assert!(
        health["zones"][0]["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{body}"
    );
}

/// The `zones` list names each zone with its state and its reason, in order, and the answer
/// leaves it out where it is empty.
#[tokio::test]
async fn health_names_each_zone_that_takes_no_update() {
    let id = |id: &str| zone::ZoneId::new(id).unwrap();
    let listed = zone_health(
        vec![
            (
                id("example-test"),
                config::ZoneState::Stopped,
                std::sync::Arc::from("damaged"),
            ),
            (
                id("other-test"),
                config::ZoneState::AtFiles,
                std::sync::Arc::from("unmarked"),
            ),
            (
                id("third-test"),
                config::ZoneState::Unsettled,
                std::sync::Arc::from("did not finish"),
            ),
        ],
        &std::collections::HashSet::new(),
    );
    let json = serde_json::to_value(&listed).unwrap();
    assert_eq!(
        json,
        serde_json::json!([
            {"zone": "example-test", "state": "stopped", "reason": "damaged"},
            {"zone": "other-test", "state": "at_files", "reason": "unmarked"},
            {"zone": "third-test", "state": "unsettled", "reason": "did not finish"},
        ])
    );
    let (_dir, router, _) = served();
    let (_, body) = call(&router, get("/api/health")).await;
    assert!(!body.contains("\"zones\""), "{body}");
    // The two stops of a secondary take their words for a secondary of the set alone: a primary
    // stopped with the same word keeps it. Break: the stop named whatever the kind.
    let secondary: std::collections::HashSet<zone::ZoneId> = [id("copy-test")].into();
    let stops = vec![
        (
            id("copy-test"),
            config::ZoneState::Stopped,
            std::sync::Arc::from(zone::Zone::UNLOADED),
        ),
        (
            id("plain-test"),
            config::ZoneState::Stopped,
            std::sync::Arc::from(zone::Zone::UNLOADED),
        ),
        (
            id("copy-test"),
            config::ZoneState::Stopped,
            std::sync::Arc::from(config::STOP_EXPIRED),
        ),
        (
            id("copy-test"),
            config::ZoneState::Stopped,
            std::sync::Arc::from(config::STOP_WITNESS_BEHIND),
        ),
    ];
    assert_eq!(
        serde_json::to_value(zone_health(stops, &secondary)).unwrap(),
        serde_json::json!([
            {"zone": "copy-test", "state": "unloaded", "reason": crate::zone_secondary::UNLOADED_WORDS},
            {"zone": "plain-test", "state": "stopped", "reason": zone::Zone::UNLOADED},
            {"zone": "copy-test", "state": "expired", "reason": crate::zone_secondary::EXPIRED_WORDS},
            {"zone": "copy-test", "state": "stopped", "reason": config::STOP_WITNESS_BEHIND},
        ])
    );
}

/// A zone that the serial witness stops carries the cause in `witness_stop`, as a code, for each
/// word of a stop and for a stop after another one, in the health as in `GET /api/zones`. A zone
/// in another state, a stop of no witness, and a secondary with no copy carry none. Break: the
/// code on one route alone, a code for each stop, or a code for a state other than `stopped`.
#[test]
fn a_stop_of_the_witness_names_its_cause_in_the_health() {
    let id = |name: &str| zone::ZoneId::new(name).unwrap();
    let secondary: std::collections::HashSet<zone::ZoneId> = [id("copy-test")].into();
    for (_, reason, code) in crate::zones::WITNESS_STOP_CASES {
        let stops = vec![(
            id("copy-test"),
            config::ZoneState::Stopped,
            std::sync::Arc::from(reason),
        )];
        let listed = serde_json::to_value(zone_health(stops, &secondary)).unwrap();
        assert_eq!(listed[0]["witness_stop"], code, "{reason}: {listed}");
        assert_eq!(listed[0]["reason"], reason, "{listed}");
    }
    let none = |status, reason: &str| {
        let stops = vec![(id("copy-test"), status, std::sync::Arc::from(reason))];
        serde_json::to_value(zone_health(stops, &secondary)).unwrap()
    };
    for listed in [
        none(config::ZoneState::Stopped, zone::Zone::UNLOADED),
        none(config::ZoneState::Stopped, config::STOP_EXPIRED),
        none(config::ZoneState::Stopped, "the journal does not read"),
        none(config::ZoneState::AtFiles, "witness-fenced: why"),
    ] {
        assert!(listed[0].get("witness_stop").is_none(), "{listed}");
    }
}

/// On a TCP door, `/api/health` with no credential is `Liveness` alone, a credential that
/// proves nobody is 401 and clears a dead cookie, and a credential of a viewer gets the whole
/// report. The socket gives the whole report to every caller.
#[tokio::test]
async fn health_on_a_tcp_door_reads_the_credential() {
    let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
    let health = |headers: &[(&str, String)]| {
        let mut request = Request::builder().uri("/api/health");
        for (name, value) in headers {
            request = request.header(*name, value.as_str());
        }
        request.body(Body::empty()).unwrap()
    };
    let tcp = crate::testing::router(state.clone(), crate::Door::Api);
    let (status, body) = call(&tcp, health(&[])).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"live":true}"#)
    );

    let (status, body) = call(
        &tcp,
        health(&[("authorization", format!("Bearer {viewer}"))]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"revision\""), "{body}");

    let (status, _) = call(
        &tcp,
        health(&[("authorization", String::from("Bearer gone.not-a-secret"))]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let dead = tcp
        .clone()
        .oneshot(health(&[(
            "cookie",
            String::from("__Host-tadoru_session=gone.not-a-secret"),
        )]))
        .await
        .unwrap();
    assert_eq!(dead.status(), StatusCode::UNAUTHORIZED);
    let cleared = dead
        .headers()
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert_eq!(
        cleared,
        "__Host-tadoru_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
    );

    let socket = crate::testing::router(state, crate::Door::Socket);
    let (status, body) = call(&socket, health(&[])).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"revision\""), "{body}");
}

/// The health report names the state of the query log, in each of its three states: `opening`
/// before its place, `ready` once it runs, `off` after an open that failed and with no log
/// at all. Break: `Failed` mapped to `ready`, or `Opening` to `off`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_health_report_says_the_state_of_the_query_log() {
    async fn said(state: &ApiState) -> String {
        let router = crate::testing::router(state.clone(), crate::Door::Socket);
        let (status, body) = call(&router, get("/api/health")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let report: serde_json::Value = serde_json::from_str(&body).unwrap();
        report["query_log"].as_str().expect("query_log").to_owned()
    }
    let (_dir, mut state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
    // The log of the test server is open.
    assert_eq!(said(&state).await, "ready");

    let root = tempfile::tempdir().unwrap();
    let mut telemetry = with_unplaced_log(&mut state);
    assert_eq!(said(&state).await, "opening");
    place_log(&mut telemetry, root.path());
    assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
    assert_eq!(said(&state).await, "ready");
    drop(telemetry);

    // A state root whose `telemetry` is a file, where the tree of the log belongs.
    let broken = tempfile::tempdir().unwrap();
    std::fs::write(broken.path().join("telemetry"), b"not a tree, not at all").unwrap();
    let mut failed = with_unplaced_log(&mut state);
    place_log(&mut failed, broken.path());
    assert_eq!(settled(&failed.store).await, query_log::Lifecycle::Failed);
    assert_eq!(said(&state).await, "off");

    state.queries = None;
    assert_eq!(said(&state).await, "off");
    drop((failed, writer));
}

/// The health answer lists each frozen zone, and notes a zone frozen for more than a day,
/// because a freeze that was forgotten refuses the updates of a DHCP server with no other sign.
/// A zone frozen now carries no note. The route needs no credential, so the entry names no time
/// and no serial. A zone that the list names in another state and that is frozen too keeps
/// that one entry, with the note.
#[tokio::test]
async fn health_lists_the_frozen_zones() {
    let (_dir, state, manager) = crate::zones::tests::four_zones_state(tadoru_core::Role::Operator);
    let live = std::sync::Arc::clone(&state.live);
    let router = crate::testing::router(state, crate::Door::Socket);
    let freeze = Request::builder()
        .method("POST")
        .uri("/api/zones/static-zone/freeze")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&router, freeze).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The zone turned off, which the list names `off`, frozen in the snapshot too.
    let mut snapshot = (*live.snapshot()).clone();
    let frozen = manager
        .zones()
        .zone_view()
        .unwrap()
        .snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "frozen-zone")
        .and_then(|zone| zone.frozen())
        .unwrap();
    snapshot.zones = std::sync::Arc::new(
        snapshot
            .zones
            .with_frozen(&[(zone::ZoneId::new("off-zone").unwrap(), frozen)]),
    );
    live.publish(snapshot);
    let (_, body) = call(&router, get("/api/health")).await;
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    let zones = health["zones"].as_array().unwrap();
    let entry = |id: &str| {
        let named: Vec<_> = zones.iter().filter(|zone| zone["zone"] == id).collect();
        assert_eq!(named.len(), 1, "{id} once in {body}");
        named[0].clone()
    };
    let old = entry("frozen-zone");
    assert_eq!(old["state"], "frozen", "{old}");
    assert!(
        old["note"]
            .as_str()
            .is_some_and(|note| note.contains("more than a day")),
        "{old}"
    );
    assert!(old.get("since").is_none(), "{old}");
    assert!(!old["reason"].as_str().unwrap().contains("serial"), "{old}");
    let new = entry("static-zone");
    assert_eq!(new["state"], "frozen", "{new}");
    assert!(new.get("note").is_none(), "{new}");
    let off = entry("off-zone");
    assert_eq!(off["state"], "off", "{off}");
    assert!(off.get("note").is_some(), "{off}");
    assert!(
        zones.iter().all(|zone| zone["zone"] != "dynamic-zone"),
        "{body}"
    );
}

/// The states of a zone row's `serving` leave out `frozen`, which the row says in its `state`,
/// and the states of a health entry hold it. Review found `frozen` listed for `serving`.
#[test]
fn serving_never_says_frozen_and_the_health_entry_does() {
    use utoipa::OpenApi as _;
    let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let values = |name: &str| {
        document["components"]["schemas"][name]["enum"]
            .as_array()
            .unwrap_or_else(|| panic!("{name} is an enum"))
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        values("ZoneState"),
        [
            "off",
            "stopped",
            "at_files",
            "unsettled",
            "unloaded",
            "expired"
        ]
    );
    assert_eq!(
        values("ZoneHealthState"),
        [
            "off",
            "stopped",
            "at_files",
            "unsettled",
            "unloaded",
            "expired",
            "frozen",
            "zonemd_off",
            "signatures_end_soon",
            "signatures_ended",
            "zone_signatures_ended",
            "signatures_from_the_future",
            "renewal_failing",
            "not_renewed",
            "expire_too_long",
            "no_room_for_rollover",
            "rollover_waits",
            "key_change_waits"
        ]
    );
}
#[path = "tests/ends.rs"]
mod ends;
#[path = "tests/exposure.rs"]
mod exposure;
#[path = "tests/frozen.rs"]
mod frozen;
#[path = "tests/unchecked.rs"]
mod unchecked;
