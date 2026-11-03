//! `PATCH /api/server` with `zones.transfer.allow` and `PATCH /api/zones/{id}` with
//! `transfer.allow`: the rules of zone transfers as `[[...]]` blocks (ADR-092, ADR-310,
//! `12-zone-replication/02-axfr.md`). Each test reads the change back from the file and from the
//! revision that runs, never from a read of the API.
//!
//! Each test names the break of the code that fails it and its control (review ZRP-P-006).

use axum::http::StatusCode;
use tadoru_core::Role;

use super::tests::{files_of, patch, send, written};
use crate::zones::tests::{call, four_zones_as};

/// One rule of `from`, as the body sends it.
const ONE: &str = r#"[{"from": ["198.51.100.0/28"]}]"#;

/// A `PATCH /api/server` of `body`.
fn server(body: &str) -> axum::http::Request<axum::body::Body> {
    send(
        "PATCH",
        "/api/server",
        &[("content-type", "application/json")],
        body,
    )
}

/// The revision that runs.
fn revision(manager: &config::ConfigManager) -> u64 {
    manager.generations().current().unwrap().unwrap()
}

/// The rules of zone `id` in the revision that runs: `None` where it takes those of `[zones]`, and
/// the networks of each rule where it names its own, an empty list for a closed zone.
fn zone_rules(manager: &config::ConfigManager, apex: &str) -> Option<Vec<Vec<String>>> {
    let snapshot = manager.live().unwrap().snapshot();
    let zone = snapshot
        .zones
        .covering(&dns_proto::Name::from_text(apex).unwrap())
        .unwrap();
    zone.overrides().transfer().map(|rules| {
        rules
            .rules()
            .iter()
            .map(|rule| rule.networks().iter().map(ToString::to_string).collect())
            .collect()
    })
}

/// What a check must leave as it was, as `seen` of `dry_run.rs` reads it: the answer of
/// `GET /api/revisions`, the count of the rows of the audit, and the revision that runs.
async fn seen(router: &axum::Router, manager: &config::ConfigManager) -> (String, usize, u64) {
    let (status, _, revisions) = call(router, send("GET", "/api/revisions", &[], "")).await;
    assert_eq!(status, StatusCode::OK, "{revisions}");
    (
        revisions,
        manager.audit(0, 10_000).unwrap().len(),
        revision(manager),
    )
}

/// The rules of `[zones]` in the revision that runs.
fn default_rules(manager: &config::ConfigManager) -> Vec<Vec<String>> {
    let snapshot = manager.live().unwrap().snapshot();
    snapshot
        .server
        .zone_defaults()
        .transfer()
        .rules()
        .iter()
        .map(|rule| rule.networks().iter().map(ToString::to_string).collect())
        .collect()
}

/// `zones.transfer.allow` takes a list, `[]` and `null`, each in the file after every key of
/// `[zones]`, with the comment above the first block kept, and in the revision. `[]` and `null`
/// leave the same text (ADR-092 point 5, ADR-310 point 5). Break: the refusal of the list back in
/// `settings_payload`. Control: `zones.query_from` beside it in one body.
#[tokio::test]
async fn a_patch_of_the_server_writes_the_rules_of_transfers() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let start = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\n\
                 # the secondary in the rack\n[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
    written(&manager, "rules", "server.toml", start);
    let file = manager.roots().config.path.join("server.toml");
    let before = revision(&manager);
    let body = r#"{"zones.transfer.allow": [{"from": ["198.51.100.0/28"]}, {"from": ["2001:db8::53"]}],
                   "zones.query_from": ["0.0.0.0/0"]}"#;
    let (status, _, answer) = call(&router, server(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(revision(&manager), before + 1, "one revision for the batch");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(
        text.contains("query_from = [\"0.0.0.0/0\"]\n"),
        "the key beside: {text}"
    );
    assert!(
        text.contains(
            "# the secondary in the rack\n[[zones.transfer.allow]]\nfrom = [\"198.51.100.0/28\"]\n"
        ),
        "{text}"
    );
    assert!(text.ends_with("from = [\"2001:db8::53\"]\n"), "{text}");
    assert_eq!(
        default_rules(&manager),
        [vec!["198.51.100.0/28"], vec!["2001:db8::53"]]
    );
    let mut emptied = Vec::new();
    for body in [
        r#"{"zones.transfer.allow": []}"#,
        r#"{"zones.transfer.allow": null}"#,
    ] {
        written(
            &manager,
            &format!("again-{}", emptied.len()),
            "server.toml",
            start,
        );
        let (status, _, answer) = call(&router, server(body)).await;
        assert_eq!(status, StatusCode::OK, "{body}: {answer}");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("[[zones.transfer.allow]]"), "{body}: {text}");
        assert!(default_rules(&manager).is_empty(), "{body}");
        emptied.push(text);
    }
    assert_eq!(emptied[0], emptied[1], "[] and null leave one text");
}

/// A key path in quotes names the list as the applier reads it, for a list, `[]` and `null` on
/// both routes. Break: `tables_as_toml` finds the list by its text again (review ZRP-P-003).
/// Control: a list of objects at a key that holds no tables is still refused.
#[tokio::test]
async fn a_quoted_name_of_the_list_takes_its_rules() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    for (value, wanted) in [
        (ONE, vec![vec!["198.51.100.0/28"]]),
        ("[]", vec![]),
        ("null", vec![]),
    ] {
        let body = format!(r#"{{"\"zones\".'transfer'.allow": {value}}}"#);
        let (status, _, answer) = call(&router, server(&body)).await;
        assert_eq!(status, StatusCode::OK, "{body}: {answer}");
        assert_eq!(default_rules(&manager), wanted, "{body}");
    }
    for (value, wanted) in [
        (ONE, Some(vec![vec!["198.51.100.0/28".to_owned()]])),
        ("[]", Some(vec![])),
        ("null", None),
    ] {
        let body = format!(r#"{{"'transfer'.\"allow\"": {value}}}"#);
        let (status, _, answer) = call(&router, patch("static-zone", &body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{body}: {answer}");
        assert_eq!(zone_rules(&manager, "static.test"), wanted, "{body}");
    }
    let before = revision(&manager);
    for (route, body) in [
        ("server", format!(r#"{{"'zones'.query_from": {ONE}}}"#)),
        ("zone", format!(r#"{{"'update'.allow": {ONE}}}"#)),
    ] {
        let request = match route {
            "server" => server(&body),
            _ => patch("static-zone", &body, &[]),
        };
        let (status, _, answer) = call(&router, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert!(answer.contains("takes no tables"), "{answer}");
    }
    assert_eq!(revision(&manager), before);
}

/// The table that holds the list, by its own name in any spelling and with any value, is a 400
/// that names the list, and nothing is written (Q1 of the plan). Break: take out
/// `held_table_refusal`, so `null` reaches the applier as the unset of a table, a 422. Control: a
/// sibling key of the same table, `zones.notify`, and `enabled` of the zone are written.
#[tokio::test]
async fn the_table_of_the_rules_by_its_own_name_is_refused() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let before = revision(&manager);
    for body in [
        r#"{"zones.transfer": null}"#,
        r#"{"\"zones\".'transfer'": null}"#,
        r#"{"zones.transfer": {"allow": []}}"#,
        r#"{"zones.transfer": []}"#,
    ] {
        let (status, _, answer) = call(&router, server(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert!(
            answer.contains("Send zones.transfer.allow as a list of objects"),
            "{answer}"
        );
    }
    let zone = files_of(&manager, "static-zone").0;
    for body in [
        r#"{"transfer": null}"#,
        r#"{"'transfer'": null}"#,
        r#"{"transfer": {"allow": []}}"#,
    ] {
        let (status, _, answer) = call(&router, patch("static-zone", body, &[])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert!(
            answer.contains("Send transfer.allow as a list of objects"),
            "{answer}"
        );
    }
    assert_eq!(files_of(&manager, "static-zone").0, zone);
    assert_eq!(revision(&manager), before);
    let (status, _, answer) = call(&router, server(r#"{"zones.notify": null}"#)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, _, answer) =
        call(&router, patch("static-zone", r#"{"enabled": false}"#, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&manager),
        before + 1,
        "the zone.notify unset was no change"
    );
}

/// From each state of `[transfer]` in `zone.toml`, a list writes the blocks, `[]` leaves a table
/// with no rule, which closes the zone, and `null` takes the table out, so the zone takes the
/// rules of `[zones]`, each read back from the file and from the revision (ADR-310). Break:
/// `Emptied::BlocksGo` for `transfer.allow` fails each `[]`. Control: `[zones]` names a rule, which
/// never becomes the zone's own.
#[tokio::test]
async fn a_patch_of_a_zone_writes_its_rules_from_each_state() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    written(
        &manager,
        "defaults",
        "server.toml",
        "[zones]\n\n[[zones.transfer.allow]]\nfrom = [\"203.0.113.0/24\"]\n",
    );
    let head = "name = \"static.test\"\nkind = \"primary\"\n";
    let states = [
        ("no table", String::new()),
        ("table alone", String::from("\n[transfer]\n")),
        ("allow = []", String::from("\n[transfer]\nallow = []\n")),
        (
            "blocks",
            String::from("\n# the old one\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n"),
        ),
    ];
    let mut at = 0;
    for (state, tail) in &states {
        for (value, wanted) in [
            (ONE, Some(vec![vec!["198.51.100.0/28".to_owned()]])),
            ("[]", Some(vec![])),
            ("null", None),
        ] {
            at += 1;
            written(
                &manager,
                &format!("state-{at}"),
                "zones/static-zone/zone.toml",
                &format!("{head}{tail}"),
            );
            let body = format!(r#"{{"transfer.allow": {value}}}"#);
            let (status, _, answer) = call(&router, patch("static-zone", &body, &[])).await;
            assert_eq!(status, StatusCode::OK, "{state} {value}: {answer}");
            let file = files_of(&manager, "static-zone").0.unwrap();
            assert_eq!(
                zone_rules(&manager, "static.test"),
                wanted,
                "{state} {value}: {file}"
            );
            assert!(file.starts_with(head), "{state} {value}: {file}");
            match value {
                "null" => assert!(!file.contains("transfer"), "{state}: {file}"),
                "[]" => assert!(
                    file.contains("[transfer]") && !file.contains("[[transfer.allow]]"),
                    "{state}: {file}"
                ),
                _ => assert!(
                    file.contains("[[transfer.allow]]\nfrom = [\"198.51.100.0/28\"]\n"),
                    "{state}: {file}"
                ),
            }
            if *state == "blocks" && value == ONE {
                assert!(file.contains("# the old one\n[[transfer.allow]]"), "{file}");
            }
        }
    }
    assert_eq!(default_rules(&manager), [vec!["203.0.113.0/24"]]);
}

/// `POST /api/server/check` takes `zones.transfer.allow` as its save takes it, and records nothing
/// (review R-ZRP-002). Each body goes to the check, then to the save, from the same file: a list,
/// the list of the file in another spelling, `[]`, `null`, 17 rules and the held table. The check
/// answers `unchanged` where the save spends no revision, and the refusal of the save where the
/// save refuses. The check leaves the file, the revision, `GET /api/revisions` and the rows of the
/// audit as they were (review R-ZRP2-002). Breaks: the gate back, a check that never answers
/// `unchanged`, and a check that records a refused row and leaves the revision alone.
#[tokio::test]
async fn the_check_of_the_rules_says_what_the_save_does() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let start = "[zones]\n\n[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
    let file = manager.roots().config.path.join("server.toml");
    let check = |body: &str| {
        send(
            "POST",
            "/api/server/check",
            &[("content-type", "application/json")],
            body,
        )
    };
    let seventeen: Vec<String> = (0..17)
        .map(|at| format!(r#"{{"from": ["198.51.100.{at}"]}}"#))
        .collect();
    let seventeen = format!(r#"{{"zones.transfer.allow": [{}]}}"#, seventeen.join(", "));
    let cases = [
        (
            r#"{"zones.transfer.allow": [{"from": ["198.51.100.0/28"]}]}"#,
            StatusCode::OK,
            Some(false),
        ),
        (
            r#"{"zones.transfer.allow": [{"from": ["192.0.2.53/32"]}]}"#,
            StatusCode::OK,
            Some(true),
        ),
        (
            r#"{"zones.transfer.allow": []}"#,
            StatusCode::OK,
            Some(false),
        ),
        (
            r#"{"zones.transfer.allow": null}"#,
            StatusCode::OK,
            Some(false),
        ),
        (&seventeen, StatusCode::UNPROCESSABLE_ENTITY, None),
        (r#"{"zones.transfer": null}"#, StatusCode::BAD_REQUEST, None),
    ];
    for (at, (body, status, unchanged)) in cases.into_iter().enumerate() {
        if std::fs::read_to_string(&file).unwrap() != start {
            written(&manager, &format!("check-{at}"), "server.toml", start);
        }
        let before = revision(&manager);
        let ledger = seen(&router, &manager).await;
        let (checked, _, answer) = call(&router, check(body)).await;
        assert_eq!(checked, status, "{body}: {answer}");
        let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
        if let Some(unchanged) = unchanged {
            assert_eq!(answer["unchanged"], unchanged, "{body}: {answer}");
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), start, "{body}");
        assert_eq!(
            seen(&router, &manager).await,
            ledger,
            "the check records nothing: {body}"
        );

        let (saved, _, reply) = call(&router, server(body)).await;
        assert_eq!(
            saved, checked,
            "the save answers as the check: {body}: {reply}"
        );
        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
        let spent = revision(&manager) != before;
        assert_eq!(spent, unchanged == Some(false), "{body}");
        if unchanged.is_none() {
            assert_eq!(reply["detail"], answer["detail"], "{body}");
            assert_eq!(reply["type"], answer["type"], "{body}");
        }
    }
}

/// `PATCH /api/server` with the rules on the file as it ships, then a key of `[zones]`: the
/// commented `# [zones]` comes to life where it stood, the text above it stays as it shipped, and
/// the revision holds both (review A-ZRP-001). The header of the table landed above the banner.
/// Break: `holds_only_tables` that never holds, in `config`.
#[tokio::test]
async fn the_rules_then_a_key_of_zones_keep_the_shipped_file_in_order() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let shipped = config::ConfigFile::Server.default_text();
    let file = manager.roots().config.path.join("server.toml");
    if std::fs::read_to_string(&file).unwrap() != shipped {
        written(&manager, "shipped", "server.toml", shipped);
    }
    for body in [
        r#"{"zones.transfer.allow": [{"from": ["192.0.2.53"]}]}"#,
        r#"{"zones.default_ttl": 600}"#,
    ] {
        let (status, _, answer) = call(&router, server(body)).await;
        assert_eq!(status, StatusCode::OK, "{body}: {answer}");
    }
    let text = std::fs::read_to_string(&file).unwrap();
    let shipped_lines: Vec<&str> = shipped.lines().collect();
    let lines: Vec<&str> = text.lines().collect();
    let header = shipped_lines
        .iter()
        .position(|line| *line == "# [zones]")
        .expect("the file documents the table");
    assert_eq!(lines[..header], shipped_lines[..header], "{text}");
    assert_eq!(lines[header], "[zones]", "{text}");
    assert!(lines[header..].contains(&"default_ttl = 600"), "{text}");
    assert_eq!(default_rules(&manager), [vec!["192.0.2.53"]]);
    let snapshot = manager.live().unwrap().snapshot();
    assert_eq!(snapshot.server.zone_defaults().default_ttl(), 600);
}
