//! `PATCH /api/zones/{id}` of a stub zone. The route takes a stub,
//! and the applier judges the files that land: a key of a stub changes it, and a setting of a
//! primary that the file would then hold is refused. A stub that holds any trace
//! of a journal of a primary zone takes no change. Each test reads the change back
//! from the file, the revision that runs and the rows of the audit, never from a read of the API.

use axum::http::StatusCode;
use dns_proto::Serial;
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use super::tests::{files_of, patch, send};
use crate::zones::tests::{call, four_zones_as};

/// A learned stub, `zone.toml` alone.
const LEARNED: &str = "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
/// A static stub, with [`SERVERS`] in its `records.zone`.
const STATIC: &str = "name = \"lab.example\"\nkind = \"stub\"\n";
const SERVERS: &str =
    "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n";

fn create(path: &str, content: &str) -> config::Payload {
    config::Payload::CreateFile {
        path: std::path::PathBuf::from(path),
        content: content.to_owned(),
    }
}

/// Add the learned stub `corp-stub` and the static stub `lab-stub`, as a person who writes the
/// files.
fn with_stubs(manager: &config::ConfigManager) {
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("stubs").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(vec![
                    create("zones/corp-stub/zone.toml", LEARNED),
                    create("zones/lab-stub/zone.toml", STATIC),
                    create("zones/lab-stub/records.zone", SERVERS),
                ]),
            },
            UnixSeconds::new(200),
        )
        .unwrap();
}

/// The revision that runs, and the count of the rows of the audit.
fn seen(manager: &config::ConfigManager) -> (u64, usize) {
    (
        (manager.generations().current().unwrap().unwrap()).value(),
        manager.audit(UnixSeconds::new(0), 10_000).unwrap().len(),
    )
}

/// The stub `id` that runs.
fn stub(manager: &config::ConfigManager, id: &str) -> zone::StubZone {
    manager
        .live()
        .unwrap()
        .snapshot()
        .stubs
        .iter()
        .find(|stub| stub.id().as_str() == id)
        .cloned()
        .unwrap()
}

fn revision_of(answer: &str) -> u64 {
    let applied: serde_json::Value = serde_json::from_str(answer).unwrap();
    applied["revision"].as_u64().unwrap()
}

/// On each kind of stub, a list of rules and `[]` are refused as a key of a primary zone, in the
/// fixed words of a body that names a setting of transfers over TLS, and nothing is written or run: `[]` writes `[transfer]`, which a stub does not
/// hold. `null` of `transfer.allow` and of `default_ttl`, keys that the file does
/// not hold, changes nothing: with no key it spends no revision and records no row, and with a key
/// it spends one, with the same bytes, and a repeat of the key answers the same.
/// Breaks: the route's 404 for a stub kept; the pass of a stub in the check of a hand edit dropped,
/// which refuses the keyed `null`. Control: an id that no zone holds is the plain 404.
#[tokio::test]
async fn a_stub_meets_the_check_of_the_revision_for_the_rules_of_transfers() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_stubs(&manager);
    for (id, meta, records) in [
        ("corp-stub", LEARNED, None),
        ("lab-stub", STATIC, Some(SERVERS)),
    ] {
        let files = || files_of(&manager, id);
        let kept = (Some(meta.to_owned()), records.map(str::to_owned));
        for value in [r#"[{"from": ["198.51.100.0/28"]}]"#, "[]"] {
            let (revision, rows) = seen(&manager);
            let body = format!(r#"{{"transfer.allow": {value}}}"#);
            let (status, _, answer) = call(&router, patch(id, &body, &[])).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{id} {value}: {answer}"
            );
            // The body names `transfer`, so the words are fixed and the type stays.
            let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
            assert_eq!(problem["detail"], crate::pin_shape::RAW_WORDS, "{answer}");
            assert_eq!(
                problem["type"], "/problems/invalid-configuration",
                "{answer}"
            );
            assert_eq!(problem["setting"], "transfer", "{answer}");
            // The refusal is a row of the audit, and no revision runs for it.
            assert_eq!(seen(&manager), (revision, rows + 1), "{id} {value}");
            assert_eq!(files(), kept, "{id} {value}");
        }
        for key in ["transfer.allow", "default_ttl"] {
            let body = format!(r#"{{"{key}": null}}"#);
            let before = seen(&manager);
            let (status, _, answer) = call(&router, patch(id, &body, &[])).await;
            assert_eq!(status, StatusCode::OK, "{id} {key}: {answer}");
            assert_eq!(revision_of(&answer), before.0, "{id} {key}");
            assert_eq!(seen(&manager), before, "{id} {key}: no revision and no row");
            assert_eq!(files(), kept, "{id} {key}");

            // A refusal before took a revision number of its own, so the keyed change lands past
            // the running revision rather than at the next number.
            let keyed = [("idempotency-key", key)];
            let (status, _, first) = call(&router, patch(id, &body, &keyed)).await;
            assert_eq!(status, StatusCode::OK, "{id} {key}: {first}");
            let landed = revision_of(&first);
            assert!(landed > before.0, "{id} {key}");
            assert_eq!(seen(&manager), (landed, before.1 + 1), "{id} {key}");
            assert_eq!(files(), kept, "{id} {key}: the same bytes");
            let (status, _, again) = call(&router, patch(id, &body, &keyed)).await;
            assert_eq!(status, StatusCode::OK, "{again}");
            assert_eq!(revision_of(&again), landed, "{id} {key}");
            assert_eq!(seen(&manager), (landed, before.1 + 1), "{id} {key}");
        }
    }
    let (status, _, answer) = call(
        &router,
        patch("no-such-zone", r#"{"transfer.allow": []}"#, &[]),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    // The body names `transfer`, a setting of transfers over TLS, so the refusal has fixed words.
    let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(problem["detail"], crate::pin_shape::RAW_WORDS);
    let (status, _, answer) = call(
        &router,
        patch("no-such-zone", r#"{"default_ttl": 60}"#, &[]),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(problem["detail"], "no zone no-such-zone");
}

/// A stub takes the keys of a stub, each in one revision with the rest of its files byte for
/// byte, and refuses a key of a primary, a value that a stub cannot hold, and a body with one of
/// them whole. Break: `stub_zone` dropped from the route, which answers 404. Controls: the same
/// keys of a primary on a primary (`a_change_of_zone_toml_lands_in_one_revision`), and a value
/// that a stub can hold beside each one that it cannot.
#[tokio::test]
async fn a_stub_takes_the_keys_of_a_stub_and_refuses_those_of_a_primary() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_stubs(&manager);
    // `enabled` on each kind: off, then on, then on again, which changes nothing.
    for (id, meta, records) in [
        ("corp-stub", LEARNED, None),
        ("lab-stub", STATIC, Some(SERVERS)),
    ] {
        let (revision, _) = seen(&manager);
        let (status, _, answer) = call(&router, patch(id, r#"{"enabled": false}"#, &[])).await;
        assert_eq!(status, StatusCode::OK, "{id}: {answer}");
        assert_eq!(revision_of(&answer), revision + 1);
        assert!(!stub(&manager, id).enabled(), "{id}");
        let (now, kept) = files_of(&manager, id);
        assert_eq!(
            now.as_deref(),
            Some(format!("{meta}enabled = false\n").as_str())
        );
        assert_eq!(kept.as_deref(), records, "{id}: records.zone as it was");
        let (status, _, answer) = call(&router, patch(id, r#"{"enabled": true}"#, &[])).await;
        assert_eq!(status, StatusCode::OK, "{id}: {answer}");
        assert_eq!(revision_of(&answer), revision + 2);
        assert!(stub(&manager, id).enabled(), "{id}");
        let before = seen(&manager);
        let (status, _, answer) = call(&router, patch(id, r#"{"enabled": true}"#, &[])).await;
        assert_eq!(status, StatusCode::OK, "{id}: {answer}");
        assert_eq!(seen(&manager), before, "{id}: no change");
    }

    // The keys of a stub that each kind takes.
    for (id, body) in [
        ("corp-stub", r#"{"primaries": ["192.0.2.10"]}"#),
        ("corp-stub", r#"{"rebind_protection": false}"#),
        ("lab-stub", r#"{"dnssec": "insecure"}"#),
    ] {
        let (revision, _) = seen(&manager);
        let (_, records) = files_of(&manager, id);
        let (status, _, answer) = call(&router, patch(id, body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{id} {body}: {answer}");
        assert_eq!(revision_of(&answer), revision + 1, "{body}");
        assert_eq!(files_of(&manager, id).1, records, "{body}");
    }
    let zone::StubSource::Learned { primaries } = stub(&manager, "corp-stub").source().clone()
    else {
        panic!("a learned stub");
    };
    assert_eq!(primaries, ["192.0.2.10:53".parse().unwrap()]);

    // What a stub refuses, each with nothing written and no revision.
    for (id, body, says) in [
        (
            "lab-stub",
            r#"{"primaries": ["192.0.2.10"]}"#,
            "beside primaries",
        ),
        (
            "corp-stub",
            r#"{"primaries": null}"#,
            "a stub with no primaries keeps",
        ),
        (
            "corp-stub",
            r#"{"default_ttl": 600}"#,
            "is a key of a primary zone",
        ),
        (
            "corp-stub",
            r#"{"notify": ["192.0.2.53"]}"#,
            "is a key of a primary zone",
        ),
        ("corp-stub", r#"{"dnssec": "sometimes"}"#, "dnssec"),
        (
            "corp-stub",
            r#"{"rebind_protection": "no"}"#,
            "where it takes true or false",
        ),
        (
            "corp-stub",
            r#"{"enabled": false, "default_ttl": 600}"#,
            "is a key of a primary zone",
        ),
    ] {
        let (revision, _) = seen(&manager);
        let files = files_of(&manager, id);
        let (status, _, answer) = call(&router, patch(id, body, &[])).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{id} {body}: {answer}"
        );
        assert!(answer.contains(says), "{body}: {answer}");
        assert_eq!(seen(&manager).0, revision, "{body}");
        assert_eq!(files_of(&manager, id), files, "{body}");
    }
    assert!(
        stub(&manager, "corp-stub").enabled(),
        "the mixed body changed nothing"
    );
}

/// The guards of the route hold for a stub as for a primary: `name` and `kind` are the 422
/// `zone-key`, an empty body is a 400, a stale `If-Match` is a 409, and a viewer is a 403, each with
/// nothing written. Breaks: `keep_name_and_kind` skipped (the `kind` writes and the check of the
/// revision refuses it with another type); the base of `If-Match` dropped (the stale tag lands);
/// the writer's role opened to a viewer (in the guard and the handler, as review found).
#[tokio::test]
async fn the_guards_of_the_route_hold_for_a_stub() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_stubs(&manager);
    let files = files_of(&manager, "corp-stub");
    let (revision, _) = seen(&manager);
    for body in [
        r#"{"name": "other.example"}"#,
        r#"{"kind": "primary"}"#,
        r#"{"kind": null}"#,
    ] {
        let (status, _, answer) = call(&router, patch("corp-stub", body, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert!(answer.contains("/problems/zone-key"), "{answer}");
    }
    let (status, _, answer) = call(&router, patch("corp-stub", "{}", &[])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    let stale = crate::entity_tag::tag_of_for_tests(&manager, revision - 1);
    let (status, _, answer) = call(
        &router,
        patch(
            "corp-stub",
            r#"{"enabled": false}"#,
            &[("if-match", &stale)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(seen(&manager).0, revision);
    assert_eq!(files_of(&manager, "corp-stub"), files);

    let (_dir, router, manager) = four_zones_as(Role::Viewer);
    with_stubs(&manager);
    let (revision, _) = seen(&manager);
    let (status, _, answer) = call(&router, patch("corp-stub", r#"{"enabled": false}"#, &[])).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(seen(&manager).0, revision);
}

/// A change whose route read a stub, where another writer made the zone a primary before the
/// submit, tries again and lands on the primary as the applier judges its files: the rules of
/// transfers, which a stub refuses, are written. The other writer
/// deletes the stub and makes the primary, in two commands, because a hand edit of a stub's files
/// stays refused.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_change_read_on_a_stub_that_became_a_primary_lands_on_the_primary() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_stubs(&manager);
    let before = manager.zones().zone_view().unwrap();
    let by_hand = |name: &str, payload: config::Payload| {
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new(name).unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload,
                },
                UnixSeconds::new(300),
            )
            .unwrap();
    };
    by_hand(
        "stub-gone",
        config::Payload::DeleteFile {
            path: std::path::PathBuf::from("zones/corp-stub/zone.toml"),
        },
    );
    by_hand(
        "primary-made",
        config::Payload::Batch(vec![
            create("zones/corp-stub/zone.toml", "name = \"corp.example\"\n"),
            create(
                "zones/corp-stub/records.zone",
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.9\n",
            ),
        ]),
    );
    let (revision, _) = seen(&manager);
    super::tests::stale_view(&manager, &before);
    super::tests::VIEW_READS.with(|reads| reads.set(0));
    let body = r#"{"transfer.allow": [{"from": ["198.51.100.0/28"]}]}"#;
    let (status, _, answer) = call(&router, patch("corp-stub", body, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(super::tests::VIEW_READS.with(std::cell::Cell::get), 2);
    assert_eq!(revision_of(&answer), revision + 1);
    let snapshot = manager.live().unwrap().snapshot();
    let zone = snapshot
        .zones
        .covering(&dns_proto::Name::from_text("corp.example").unwrap())
        .unwrap();
    let rules: Vec<String> = zone
        .overrides()
        .transfer()
        .unwrap()
        .rules()
        .iter()
        .flat_map(|rule| rule.networks().iter().map(ToString::to_string))
        .collect();
    assert_eq!(rules, ["198.51.100.0/28"]);
    assert!(
        files_of(&manager, "corp-stub")
            .0
            .unwrap()
            .contains("[[transfer.allow]]")
    );
}

/// A `PATCH` of a stub over a journal of a primary zone, here one that ends in a freeze, as a
/// rollback, a restore or files moved by hand leave one under its id, is a 422 with the words of a
/// stub that holds a journal, and writes nothing. A change equal to the file is refused the same
/// way, with a key and without one. Its `DELETE` then lands. Breaks: the journal file left out of
/// the traces; the answer of no change before the traces. Control: the stub with no journal takes
/// the same body.
#[tokio::test]
async fn a_patch_of_a_stub_that_holds_a_journal_is_refused() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    with_stubs(&manager);
    let header = zone::journal::Header {
        zone: zone::ZoneId::new("corp-stub").unwrap(),
        id: zone::journal::JournalId::new([7; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    zone::journal::Transaction::freeze(1, Serial::new(1), 0, [0; 16])
        .write(&mut bytes)
        .unwrap();
    let held = manager.roots().state.path.join("zones/corp-stub");
    std::fs::create_dir_all(&held).unwrap();
    std::fs::write(held.join(zone_store::journal::FILE), bytes).unwrap();
    let files = files_of(&manager, "corp-stub");
    let (revision, _) = seen(&manager);
    let (status, _, answer) = call(&router, patch("corp-stub", r#"{"enabled": false}"#, &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(
        answer.contains(
            "this stub holds the journal of a primary zone; delete the stub first, then make \
             the zone again"
        ),
        "{answer}"
    );
    assert_eq!(seen(&manager).0, revision);
    assert_eq!(files_of(&manager, "corp-stub"), files);
    assert!(stub(&manager, "corp-stub").enabled());
    // A change that equals the file, an equal key and a `null` of a key the file does not hold,
    // meets the same refusal, with a key and without one.
    for (step, body) in [
        r#"{"primaries": ["192.0.2.9"]}"#,
        r#"{"transfer.allow": null}"#,
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("equal-{step}");
        for headers in [vec![], vec![("idempotency-key", key.as_str())]] {
            let (status, _, answer) = call(&router, patch("corp-stub", body, &headers)).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{body} {headers:?}: {answer}"
            );
            // A body that names `transfer` gets the fixed words, with the type of the refusal.
            match body.contains("transfer") {
                true => assert!(answer.contains(crate::pin_shape::RAW_WORDS), "{answer}"),
                false => assert!(answer.contains("this stub holds the journal"), "{answer}"),
            }
        }
    }
    assert_eq!(seen(&manager).0, revision);
    assert_eq!(files_of(&manager, "corp-stub"), files);
    let (status, _, answer) = call(&router, patch("lab-stub", r#"{"enabled": false}"#, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, _, answer) = call(
        &router,
        super::tests::send("DELETE", "/api/zones/corp-stub", &[], ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(
        held.join(zone_store::journal::FILE).exists(),
        "the journal stays"
    );
}

/// A rollback of an operator over a frozen zone is `409 /problems/zone-frozen` also where the
/// record of the running revision does not parse, and not the error of that record. Break: the
/// judge of the grants, which reads the record first, answers with its error.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_rollback_over_a_frozen_zone_and_a_broken_record_names_the_freeze() {
    let (dir, router, manager) = four_zones_as(Role::Operator);
    let (zones, _) = seen(&manager);
    let running = manager.generations().current().unwrap().unwrap();
    let ledger = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    let row = ledger.by_revision(running).unwrap().unwrap();
    ledger.stage_again_for_tests(&row.id, b"no record");
    let row = ledger.by_revision(running).unwrap().unwrap();
    assert!(!config::holds_record(&row), "the record does not parse");
    let path = format!("/api/revisions/{}/rollback", zones - 1);
    let (status, _, answer) = call(&router, send("POST", &path, &[], "")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert!(answer.contains("/problems/zone-frozen"), "{answer}");
    assert_eq!(manager.generations().current().unwrap(), Some(running));
}

/// A rollback that changes a stub over a journal of a primary zone, here back to the revision
/// before its `PATCH`, is `422 /problems/invalid-configuration` with the words of the rule that a
/// stub with a trace of a journal of a primary takes no change but its deletion, and the file and
/// setting of a refused configuration, and runs nothing new; the same request with a key sent again
/// is `409 /problems/already-refused`. Controls: a rollback over the frozen primary keeps `409
/// /problems/zone-frozen`; with no journal, the same rollback lands. A viewer gets 403. Break: the
/// rule of a stub left out of the rollback, which answers 200.
#[tokio::test]
async fn a_rollback_over_a_stub_that_holds_a_journal_is_refused() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let (zones, _) = seen(&manager);
    with_stubs(&manager);
    let (status, _, answer) = call(&router, patch("corp-stub", r#"{"enabled": false}"#, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let before = revision_of(&answer) - 1;
    let held = manager.roots().state.path.join("zones/corp-stub");
    std::fs::create_dir_all(&held).unwrap();
    std::fs::write(held.join(zone_store::journal::FILE), b"not a journal").unwrap();
    let files = files_of(&manager, "corp-stub");
    let (revision, _) = seen(&manager);
    let rollback = |headers: &[(&str, &str)]| {
        send(
            "POST",
            &format!("/api/revisions/{before}/rollback"),
            headers,
            "",
        )
    };
    let (status, _, answer) = call(&router, rollback(&[("idempotency-key", "back-1")])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(
        problem["type"], "/problems/invalid-configuration",
        "{answer}"
    );
    let detail = problem["detail"].as_str().unwrap();
    assert!(
        detail.contains(
            "this stub holds the journal of a primary zone, and this rollback changes it"
        ),
        "{answer}"
    );
    assert!(
        problem["file"].as_str().unwrap().contains("corp-stub"),
        "{answer}"
    );
    assert!(problem["setting"].is_string(), "{answer}");
    assert_eq!(seen(&manager).0, revision);
    assert_eq!(files_of(&manager, "corp-stub"), files);
    assert!(!stub(&manager, "corp-stub").enabled());
    let (status, _, answer) = call(&router, rollback(&[("idempotency-key", "back-1")])).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert!(answer.contains("/problems/already-refused"), "{answer}");

    // The frozen primary of the fixture: a rollback to before it keeps the 409 of a freeze.
    let to = zones - 1;
    let (status, _, answer) = call(
        &router,
        send("POST", &format!("/api/revisions/{to}/rollback"), &[], ""),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert!(answer.contains("/problems/zone-frozen"), "{answer}");

    std::fs::remove_file(held.join(zone_store::journal::FILE)).unwrap();
    let (status, _, answer) = call(&router, rollback(&[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(stub(&manager, "corp-stub").enabled());

    let (_dir, router, _manager) = four_zones_as(Role::Viewer);
    let (status, _, _) = call(&router, rollback(&[])).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
