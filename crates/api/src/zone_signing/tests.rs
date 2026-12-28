use axum::http::{Method, Request, StatusCode};
#[cfg(debug_assertions)]
use serde_json::Value;
use tadoru_core::Role;
use tadoru_core::rights::Level;

use dns_proto::Serial;

use super::*;
use crate::guard::zone_tests::{limited_with, on, send};
use crate::zones::tests::{call, four_zones_state};

const STATIC: &str = "/api/zones/static-zone/signing";

fn served() -> (tempfile::TempDir, ApiState) {
    let (dir, state, _manager) = four_zones_state(Role::Operator);
    (dir, state)
}

#[cfg(debug_assertions)]
fn parsed(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

/// No credential gives no answer, a wrong one neither, and the kernel's word on the socket is enough.
/// Break: the handler takes a caller with no credential.
#[tokio::test]
async fn a_request_with_no_credential_is_refused() {
    let (_dir, state) = served();
    let router = crate::testing::router(state, crate::Door::Api);
    let bare = || {
        Request::builder()
            .uri(STATIC)
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let (status, _, body) = call(&router, bare()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(!body.contains("static.test"), "{body}");
    let (status, _, _) = send(&router, "no-token", (&Method::GET, STATIC), &[], "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// The signing of a zone at `apex` in `state`, with nothing else to tell.
pub(super) fn bare(apex: &str, state: ShownState) -> SigningShown {
    SigningShown {
        apex: dns_proto::Name::from_text(apex).unwrap(),
        state,
        keys: Vec::new(),
        key_fault: None,
        ds: Vec::new(),
        hold: None,
        serials: None,
        retired: Err(config::command::KeyFileFault::Linked),
        warnings: Vec::new(),
        key_file: None,
        parent_kind: None,
        declared: None,
        stop_wait: None,
        rollover: None,
    }
}

/// A zone that got a name that the account cannot view while the read waited answers as one that is not
/// there. Break: the name of the answer is not asked.
#[tokio::test]
async fn a_zone_that_moved_away_during_the_read_is_not_there() {
    let (_dir, state) = served();
    let (token, _) = limited_with(&state, &on("static.test", Level::View));
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    let client = crate::guard::Client(None, None, false);
    let caller = auth::reader(&state, &headers, client, Needs::Own, now_seconds)
        .await
        .unwrap();
    let id = zone::ZoneId::new("static-zone").unwrap();
    let read = async |apex: &'static str| {
        let read = move |_: &config::ConfigManager, _: &zone::ZoneId, _, _| {
            Ok(bare(apex, ShownState::NotSigned))
        };
        shown_to(&state, &caller, &id, read).await
    };
    assert!(read("static.test").await.is_ok());
    let refused = read("moved.test").await.unwrap_err();
    assert_eq!(refused.status(), StatusCode::NOT_FOUND);
}

/// A zone that the account cannot view answers as one that is not there, but for the id. Break: the
/// right on any zone is enough.
#[tokio::test]
async fn a_hidden_zone_is_not_there() {
    let (_dir, state) = served();
    let (token, _) = limited_with(&state, &on("static.test", Level::View));
    let router = crate::testing::router(state, crate::Door::Api);
    let ask = async |id: &str| {
        let path = format!("/api/zones/{id}/signing");
        let (status, _, body) = send(&router, &token, (&Method::GET, &path), &[], "").await;
        (status, body.replace(id, "ID"))
    };
    let hidden = ask("dynamic-zone").await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND, "{hidden:?}");
    assert_eq!(hidden, ask("no-such-zone").await);
    assert_ne!(ask("static-zone").await.0, StatusCode::NOT_FOUND);
}

/// While a change holds the lock, a read answers `signing-busy`, and the reads that wait take every
/// place. The places come back once the lock is free. Breaks: the read has no time of its own; the
/// place goes back with the request.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn a_read_behind_a_change_says_busy() {
    let (_dir, state) = served();
    let (token, _) = limited_with(&state, &on("static.test", Level::View));
    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let (holds, held) = tokio::sync::oneshot::channel();
    let (free, frees) = std::sync::mpsc::channel::<()>();
    let config = Arc::clone(&state.config);
    let writer = std::thread::spawn(move || {
        let lock = config::hold_applier_for_tests(&config).unwrap();
        holds.send(()).unwrap();
        frees.recv().unwrap();
        drop(lock);
    });
    held.await.unwrap();
    let mut reads = tokio::task::JoinSet::new();
    for _ in 0..=crate::SIGNING_READS_AT_ONCE {
        let (router, token) = (router.clone(), token.clone());
        reads.spawn(async move { send(&router, &token, (&Method::GET, STATIC), &[], "").await });
    }
    // The reads have 2 seconds. Where one waits for the writer, this ends and lets the writer go.
    let mut answers = Vec::new();
    let all = async {
        while let Some(read) = reads.join_next().await {
            answers.push(read.unwrap());
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(30), all).await;
    let left = state.signing_reads.available_permits();
    free.send(()).unwrap();
    writer.join().unwrap();
    assert!(ended.is_ok(), "a read waits for the writer with no end");
    assert_eq!((answers.len(), left), (crate::SIGNING_READS_AT_ONCE + 1, 0));
    for (status, headers, body) in answers {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(parsed(&body)["type"], "/problems/signing-busy", "{body}");
        assert_eq!(headers["retry-after"], "1");
    }
    let all = u32::try_from(crate::SIGNING_READS_AT_ONCE).unwrap();
    let back = state.signing_reads.acquire_many(all);
    let back = tokio::time::timeout(Duration::from_secs(5), back).await;
    drop(back.unwrap().unwrap());
}

/// A zone that a change deletes while the read waits is not there, though an older generation holds it, and
/// a zone that is turned off keeps its answer. Break: the read finds the name in an older generation.
#[tokio::test]
async fn a_zone_deleted_during_the_read_is_not_there() {
    let (_dir, state) = served();
    let (token, _) = limited_with(&state, &on("static.test", Level::View));
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    let client = crate::guard::Client(None, None, false);
    let caller = auth::reader(&state, &headers, client, Needs::Own, now_seconds)
        .await
        .unwrap();
    let id = zone::ZoneId::new("static-zone").unwrap();
    let read = |config: &config::ConfigManager, id: &zone::ZoneId, gate, _| {
        let files = ["zone.toml", "records.zone"].map(|file| config::Payload::DeleteFile {
            path: format!("zones/{id}/{file}").into(),
        });
        let delete = config::Command {
            id: config::CommandId::new("delete").unwrap(),
            origin: tadoru_core::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::Batch(files.into()),
        };
        config.submit(delete, UnixSeconds::new(400)).unwrap();
        config.zones().signing().shown(id, gate, None)
    };
    let refused = shown_to(&state, &caller, &id, read).await.unwrap_err();
    assert_eq!(refused.status(), StatusCode::NOT_FOUND);
}

/// A read waits for a place inside its own time, so a place that comes back in that time gives the answer,
/// and the route then answers 200. Break: a read with no free place is refused at once.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_read_waits_for_a_place() {
    let (_dir, mut state) = served();
    let manager = config::ConfigManager::open(state.config.roots())
        .unwrap()
        .with_live(Arc::clone(&state.live));
    let no_file = || Err(config::command::KeyFileFault::Linked);
    let manager = config::with_key_files(manager, no_file);
    // The first holder of the lock publishes the view.
    drop(config::hold_applier_for_tests(&manager));
    state.config = Arc::new(manager);
    let (token, _) = limited_with(&state, &on("static.test", Level::View));
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    let client = crate::guard::Client(None, None, false);
    let caller = auth::reader(&state, &headers, client, Needs::Own, now_seconds)
        .await
        .unwrap();
    let id = zone::ZoneId::new("static-zone").unwrap();
    let all = u32::try_from(crate::SIGNING_READS_AT_ONCE).unwrap();
    let held = Arc::clone(&state.signing_reads);
    let held = held.acquire_many_owned(all).await.unwrap();
    let read = |config: &config::ConfigManager, id: &zone::ZoneId, gate, until| {
        config.zones().signing().shown(id, gate, Some(until))
    };
    let mut asked = std::pin::pin!(shown_to(&state, &caller, &id, read));
    // One look brings the request to its first wait, which is the one for a place.
    tokio::select! {
        biased;
        early = &mut asked => panic!("{early:?}"),
        () = std::future::ready(()) => {}
    }
    drop(held);
    assert_eq!(asked.await.unwrap().state, ShownState::NotSigned);

    let router = crate::testing::router(state.clone(), crate::Door::Api);
    let (status, _, body) = send(&router, &token, (&Method::GET, STATIC), &[], "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(parsed(&body)["state"], "not_signed", "{body}");
}

/// Each code of a stop, of a fault and of a warning has its own word, and a field that does not apply
/// has no key. Break: two values share a word.
#[test]
fn each_code_has_its_word() {
    use config::command::KeyFileFault;
    let shown = |state| bare("a.test", state);
    let id = zone::ZoneId::new("a-test").unwrap();
    let json = |shown: &SigningShown| serde_json::to_value(ZoneSigning::of(&id, shown)).unwrap();
    assert_eq!(
        json(&shown(ShownState::NotSigned)),
        serde_json::json!({"zone": "a-test", "name": "a.test.", "state": "not_signed", "keys": [],
                           "ds": [], "warnings": []})
    );
    for (reason, word) in [
        ("signing-held: secrets/dnssec/b/keys.toml", "signing_held"),
        ("signed-before: why", "signed_before"),
        ("signing-lost: secrets/dnssec/b/keys.toml", "signing_lost"),
        ("signing-owed: why", "signing_owed"),
        ("signing-files: why", "signing_files"),
        ("waits-for-signature", "waits_for_signature"),
        ("the disk is full", "other"),
    ] {
        let answer = json(&shown(ShownState::Stopped(reason.to_owned())));
        assert_eq!(
            (&answer["stop"], &answer["state"]),
            (&word.into(), &"stopped".into())
        );
        assert!(!answer.to_string().contains("secrets"), "{answer}");
    }
    let mut full = shown(ShownState::Held);
    full.serials = Some((Serial::new(9), Serial::new(7)));
    full.key_fault = Some(KeyFileFault::Linked);
    full.warnings = vec![
        SignWarning::FactsUnknown,
        SignWarning::NoProofOfTime,
        SignWarning::RetiredKeys,
        SignWarning::OtherKeyFile,
        SignWarning::OtherPolicy,
        SignWarning::ExpireTooLong {
            expire: 9,
            at_most: 8,
        },
    ];
    let answer = json(&full);
    assert_eq!(
        (&answer["serial"], &answer["source_serial"]),
        (&9.into(), &7.into())
    );
    assert_eq!(answer["key_fault"], "refused");
    assert_eq!(
        answer["warnings"],
        serde_json::json!([{"code": "facts_unknown"}, {"code": "no_proof_of_time"},
                           {"code": "retired_keys"}, {"code": "other_key_file"}, {"code": "other_policy"},
                           {"code": "expire_too_long", "expire": 9, "at_most": 8}])
    );
    // A key file in place says that a backup needs a passphrase, also with no other warning.
    let mut keyed = shown(ShownState::NotSigned);
    keyed.key_file = Some([7; 32]);
    assert_eq!(
        json(&keyed)["warnings"],
        serde_json::json!([{"code": "backup_needs_passphrase"}])
    );
}

/// Each state of a DS record has its words, and a wait that is begun has its two times.
/// Breaks: two reasons share a word. A record that can go has a reason. The two times change places.
#[test]
fn each_state_of_a_ds_record_has_its_words() {
    use dns_proto::{Algorithm, DigestType, Ds};
    let id = zone::ZoneId::new("a-test").unwrap();
    let json = |state| {
        let ds = Ds::new(7, Algorithm::new(13), DigestType::SHA256, vec![1; 32]);
        let mut shown = bare("a.test", ShownState::Signed);
        shown.ds = vec![(ds, state)];
        let answer = serde_json::to_value(ZoneSigning::of(&id, &shown)).unwrap();
        let ds = &answer["ds"][0];
        (ds["state"].clone(), ds.get("wait").cloned())
    };
    assert_eq!(json(DsState::AddNow), ("add_now".into(), None));
    for (wait, word) in [
        (DsWait::FactsUnknown, "facts_unknown"),
        (DsWait::NotServed, "not_served"),
        (DsWait::OtherKeyFile, "other_key_file"),
        (DsWait::KeyChange, "key_change"),
        (DsWait::ParentRouted, "parent_routed"),
        (DsWait::Servers(None), "servers"),
        (DsWait::ServerList, "server_list"),
        (DsWait::OtherKey, "other_key"),
    ] {
        let expected = serde_json::json!({"reason": word});
        assert_eq!(json(DsState::Wait(wait)), ("wait".into(), Some(expected)));
    }
    let times = config::DsTimes {
        proved: 60,
        needed: 604_800,
    };
    for (wait, word) in [
        (DsWait::Caches(times), "caches"),
        (DsWait::Servers(Some(times)), "servers"),
    ] {
        let expected =
            serde_json::json!({"reason": word, "proved_seconds": 60, "needed_seconds": 604_800});
        assert_eq!(json(DsState::Wait(wait)), ("wait".into(), Some(expected)));
    }
}

/// What the signing route shows of a zone at `apex` that serves the signed version `serial`.
pub(crate) fn signed_at(apex: &str, serial: u32) -> SigningShown {
    let mut shown = bare(apex, ShownState::Signed);
    shown.serials = Some((Serial::new(serial), Serial::new(1)));
    shown
}

/// The end of the signatures and the next renewal come from what the task knew of the served version
/// alone. A zone that serves nothing has neither. Breaks: the serial is not compared; the fault of a
/// renewal has the word of another one.
#[test]
fn the_renewal_is_the_one_of_the_served_version() {
    use tadoru_core::ZoneSigningReport;
    let id = zone::ZoneId::new("a-test").unwrap();
    let answer = |serials: Option<u32>, known: Option<u32>, fault| {
        let mut shown = bare("a.test", ShownState::Signed);
        shown.serials = serials.map(|serial| (Serial::new(serial), Serial::new(1)));
        let entry = ZoneSigningReport {
            apex: String::from("a.test."),
            serial: known,
            first_end: Some(UnixSeconds::new(500)),
            due_at: Some(UnixSeconds::new(400)),
            last_try: fault,
            ..ZoneSigningReport::default()
        };
        let report = SigningReport {
            zones: [(String::from("a-test"), entry)].into(),
            ..SigningReport::default()
        };
        serde_json::to_value(ZoneSigning::of(&id, &shown).with_renewal(&report)).unwrap()
    };
    let fits = answer(Some(9), Some(9), None);
    assert_eq!(fits["signatures_end"], 500);
    assert_eq!(fits["renewal"], serde_json::json!({"due_at": 400}));
    for (serials, known) in [
        (Some(9), Some(8)),
        (Some(9), None),
        (None, None),
        (None, Some(9)),
    ] {
        let other = answer(serials, known, Some(RenewalFault::Disk));
        assert_eq!(other.get("signatures_end"), None, "{other}");
        assert_eq!(other.get("renewal"), None, "{other}");
    }
    for fault in [
        RenewalFault::Clock,
        RenewalFault::NoKey,
        RenewalFault::KeyUnreadable,
        RenewalFault::KeyChanged,
        RenewalFault::NoRoom,
        RenewalFault::Disk,
        RenewalFault::NotSettled,
        RenewalFault::Busy,
        RenewalFault::FileLost,
        RenewalFault::Other,
    ] {
        let word = fault.as_str().replace('-', "_");
        assert_eq!(
            answer(Some(9), Some(9), Some(fault))["renewal"]["fault"],
            word
        );
    }
}

/// A build that signs no zone says so by no `can_sign`, and no zone of it reads as signed.
/// Breaks: the field is there whatever the build can do. A row reads as signed.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_build_that_signs_no_zone_offers_it_on_no_zone() {
    let (_dir, state, _manager) = crate::zones::tests::four_zones_state(Role::Admin);
    let router = crate::testing::router(state, crate::Door::Api);
    let token = crate::testing::TOKEN;
    let path = "/api/zones/static-zone";
    let (status, _, body) = send(&router, token, (&Method::GET, path), &[], "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = parsed(&body);
    assert_eq!(row["signed"], false, "{row}");
    assert!(row.get("can_sign").is_none(), "{row}");
}
