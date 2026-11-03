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

/// The check bounds the rules: 17 rules, a rule with an empty `from`, a rule with no `from`, a rule
/// with an unknown key, and a rule of 65 networks are each 422 on both routes, with nothing
/// written. Each rule case names its own setting under the list and its own detail, so a refusal
/// of one kind cannot stand in for another (review R-ZRP-003). Control: 16 rules, and 64
/// networks, are written. Breaks: `TransferRules::MAX_RULES` of 17, a rule with no `from` let
/// through, and no check of the keys of a block, which the check of the file then refuses with
/// other words.
#[tokio::test]
async fn the_check_bounds_the_rules_of_a_patch() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let rules = |count: usize| {
        let rules: Vec<String> = (0..count)
            .map(|at| format!(r#"{{"from": ["198.51.100.{at}"]}}"#))
            .collect();
        format!("[{}]", rules.join(", "))
    };
    let networks = |count: usize| {
        let networks: Vec<String> = (0..count)
            .map(|at| format!(r#""10.0.{at}.0/24""#))
            .collect();
        format!(r#"[{{"from": [{}]}}]"#, networks.join(", "))
    };
    let no_network = "names no network. A rule names the networks that can transfer the zone, \
                      one at least";
    let unknown = "is not a key of a [[{list}]] block, which takes from";
    // The list, the status, and for a rule case the setting under the list and the detail. In a
    // detail, `{list}` is the name of the list of the route.
    let cases = [
        (rules(17), StatusCode::UNPROCESSABLE_ENTITY, None),
        (
            r#"[{"from": []}]"#.to_owned(),
            StatusCode::UNPROCESSABLE_ENTITY,
            Some(("[0].from", no_network)),
        ),
        (
            r#"[{}]"#.to_owned(),
            StatusCode::UNPROCESSABLE_ENTITY,
            Some(("[0].from", no_network)),
        ),
        (
            r#"[{"from": ["192.0.2.53"], "note": "x"}]"#.to_owned(),
            StatusCode::UNPROCESSABLE_ENTITY,
            Some(("[0].note", unknown)),
        ),
        (networks(65), StatusCode::UNPROCESSABLE_ENTITY, None),
        (rules(16), StatusCode::OK, None),
        (networks(64), StatusCode::OK, None),
    ];
    for (list, wanted, named) in cases {
        for (route, name) in [
            ("server", "zones.transfer.allow"),
            ("zone", "transfer.allow"),
        ] {
            let before = revision(&manager);
            let body = format!(r#"{{"{name}": {list}}}"#);
            let request = match route {
                "server" => server(&body),
                _ => patch("static-zone", &body, &[]),
            };
            let (status, _, answer) = call(&router, request).await;
            assert_eq!(status, wanted, "{route} {list}: {answer}");
            let moved = revision(&manager) != before;
            assert_eq!(moved, wanted == StatusCode::OK, "{route} {list}");
            if let Some((under, detail)) = named {
                let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
                assert_eq!(problem["setting"], format!("{name}{under}"), "{answer}");
                assert_eq!(
                    problem["detail"],
                    detail.replace("{list}", name),
                    "{answer}"
                );
            }
        }
    }
}

/// A stub zone takes no rules, and this route does not serve a stub: a list, `[]` and `null` are
/// each the 404 that names the stub, and nothing is written. Review ZRP-P-001 asked that a list and
/// `[]` meet the check of the revision, a 422, and that `null` change nothing. That waits: the check
/// of an edit of a zone reads the running zone with its records, and a stub has none, so every
/// change of a stub through this route would be refused with the words of a damaged revision (an
/// open task line). Control: an id that no zone holds is the plain 404.
#[tokio::test]
async fn a_stub_zone_is_not_served_for_its_rules() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let stub = "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("stub").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                revision: None,
                payload: config::Payload::CreateFile {
                    path: std::path::PathBuf::from("zones/corp-stub/zone.toml"),
                    content: stub.to_owned(),
                },
            },
            200,
        )
        .unwrap();
    let before = revision(&manager);
    for value in [ONE, "[]", "null"] {
        let body = format!(r#"{{"transfer.allow": {value}}}"#);
        let (status, _, answer) = call(&router, patch("corp-stub", &body, &[])).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{value}: {answer}");
        assert!(answer.contains("is a stub zone"), "{answer}");
    }
    assert_eq!(files_of(&manager, "corp-stub").0.as_deref(), Some(stub));
    assert_eq!(revision(&manager), before);
    let (status, _, answer) = call(
        &router,
        patch("no-such-zone", r#"{"transfer.allow": []}"#, &[]),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    assert!(!answer.contains("is a stub zone"), "{answer}");
}

/// The rules of the file sent again, in another spelling, spend no revision without a key, on the
/// server and on a zone. With a key they spend one, recorded, and a repeat of the key answers the
/// same. A stale `If-Match` is 409 though the list is equal. A frozen zone refuses a list that
/// changes its rules with 409, and takes a `null` that changes nothing with no revision (review
/// ZRP-P-005). Breaks: a compare of the rules of `[zones]`, and one of the rules of a zone, that
/// never holds them equal; a check of the frozen zone before the compare. Control: a list that
/// differs spends one revision, on each route.
#[tokio::test]
async fn an_equal_list_and_the_headers_of_a_change() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    // The server first: the rules of `server.toml` in another spelling spend no revision and
    // keep the bytes, and a list that differs spends one (review A-ZRP-004).
    let rules = "[zones]\n\n[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
    written(&manager, "server-rules", "server.toml", rules);
    let file = manager.roots().config.path.join("server.toml");
    let before = revision(&manager);
    let equal = r#"{"zones.transfer.allow": [{"from": ["192.0.2.53/32"]}]}"#;
    let (status, _, answer) = call(&router, server(equal)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&manager),
        before,
        "keyless equal spends none on the server"
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), rules);
    let (status, _, answer) = call(
        &router,
        server(&format!(r#"{{"zones.transfer.allow": {ONE}}}"#)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&manager),
        before + 1,
        "a list that differs spends one"
    );
    assert_eq!(default_rules(&manager), [vec!["198.51.100.0/28"]]);

    let text = "name = \"static.test\"\nkind = \"primary\"\n\n[[transfer.allow]]\n\
                from = [\"192.0.2.53\"]\n";
    written(&manager, "rules", "zones/static-zone/zone.toml", text);
    let equal = r#"{"transfer.allow": [{"from": ["192.0.2.53/32"]}]}"#;
    let before = revision(&manager);
    let (status, _, answer) = call(&router, patch("static-zone", equal, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(revision(&manager), before, "keyless equal spends none");
    assert_eq!(files_of(&manager, "static-zone").0.as_deref(), Some(text));

    let keyed = [("idempotency-key", "equal-rules")];
    let (status, _, first) = call(&router, patch("static-zone", equal, &keyed)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(revision(&manager), before + 1, "keyed equal spends one");
    let (status, _, again) = call(&router, patch("static-zone", equal, &keyed)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(first, again, "a repeat answers the first");
    assert_eq!(revision(&manager), before + 1);
    assert_eq!(files_of(&manager, "static-zone").0.as_deref(), Some(text));

    let stale = crate::entity_tag::tag_of_for_tests(&manager, before);
    let (status, _, answer) = call(
        &router,
        patch("static-zone", equal, &[("if-match", &stale)]),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(files_of(&manager, "static-zone").0.as_deref(), Some(text));
    assert_eq!(
        zone_rules(&manager, "static.test"),
        Some(vec![vec!["192.0.2.53".to_owned()]])
    );

    // The refusal of a stale tag is recorded under a number of its own, so the change after it
    // runs as the revision that its answer names, past that number.
    let base = revision(&manager);
    let changed = format!(r#"{{"transfer.allow": {ONE}}}"#);
    let (status, _, answer) = call(&router, patch("static-zone", &changed, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let applied: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert!(applied["revision"].as_u64() > Some(base), "{answer}");
    assert_eq!(Some(revision(&manager)), applied["revision"].as_u64());
    assert_eq!(
        zone_rules(&manager, "static.test"),
        Some(vec![vec!["198.51.100.0/28".to_owned()]]),
        "a list that differs is written"
    );

    let frozen = revision(&manager);
    let (status, _, answer) = call(&router, patch("frozen-zone", &changed, &[])).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert!(answer.contains("/problems/zone-frozen"), "{answer}");
    let (status, _, answer) = call(
        &router,
        patch("frozen-zone", r#"{"transfer.allow": null}"#, &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(revision(&manager), frozen);
    assert_eq!(zone_rules(&manager, "frozen.test"), None);
}

/// A zone with an ANAME takes rules, and the revision that holds them warns that no transfer
/// carries the zone, as the check of a hand edit does. A viewer is refused with 403 and nothing is
/// written. Control: the operator's change of the same zone.
#[tokio::test]
async fn an_aname_zone_takes_rules_with_its_warning_and_a_viewer_does_not() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    written(
        &manager,
        "aname",
        "zones/static-zone/records.zone",
        "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n@ IN ANAME ns.dynamic.test.\n",
    );
    let warned = |manager: &config::ConfigManager| {
        let snapshot = manager.live().unwrap().snapshot();
        config::transfer::warnings(snapshot.server.zone_defaults(), &snapshot.zones)
            .into_iter()
            .any(|(_, warning)| {
                matches!(warning, config::transfer::TransferWarning::Aname { id }
                    if id.as_str() == "static-zone")
            })
    };
    assert!(!warned(&manager), "no rule, no warning");
    let (_viewer_dir, viewer, viewer_manager) = four_zones_as(Role::Viewer);
    let body = format!(r#"{{"transfer.allow": {ONE}}}"#);
    let before = revision(&viewer_manager);
    let (status, _, answer) = call(&viewer, patch("static-zone", &body, &[])).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(revision(&viewer_manager), before);
    let (status, _, answer) = call(&router, patch("static-zone", &body, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        zone_rules(&manager, "static.test"),
        Some(vec![vec!["198.51.100.0/28".to_owned()]])
    );
    assert!(warned(&manager), "the rule warns of the ANAME");
}

/// The rules that `GET /api/zones/{id}` answers, sent back as `transfer.allow`, change nothing in
/// each of the three states of `[transfer]`: no revision, and `zone.toml` stays byte for byte
/// (review ZRP-P-002). `allow` goes back as the list, and a `transfer` of `null` as `null`.
/// Breaks: a read of `null` for a table with no rule, whose `null` then takes the table out, and
/// a read that drops the last rule. Control: a list that differs spends one revision.
#[tokio::test]
async fn the_rules_of_a_read_sent_back_change_nothing() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let head = "name = \"static.test\"\nkind = \"primary\"\n";
    let states = [
        "",
        "\n[transfer]\n",
        "\n# the rack\n[[transfer.allow]]\nfrom = [\"192.0.2.53\", \"198.51.100.0/28\"]\n\n\
         [[transfer.allow]]\nfrom = [\"2001:db8::53\"]\n",
    ];
    for (at, tail) in states.iter().enumerate() {
        let text = format!("{head}{tail}");
        written(
            &manager,
            &format!("read-{at}"),
            "zones/static-zone/zone.toml",
            &text,
        );
        let (status, _, read) =
            call(&router, crate::zones::tests::get("/api/zones/static-zone")).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        let row: serde_json::Value = serde_json::from_str(&read).unwrap();
        let transfer = &row["replication"]["transfer"];
        let sent = match transfer {
            serde_json::Value::Null => serde_json::Value::Null,
            table => table["allow"].clone(),
        };
        let body = serde_json::json!({ "transfer.allow": sent }).to_string();
        let before = revision(&manager);
        let (status, _, answer) = call(&router, patch("static-zone", &body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{body}: {answer}");
        assert_eq!(revision(&manager), before, "{tail}: {body}");
        assert_eq!(files_of(&manager, "static-zone").0, Some(text), "{body}");
    }
    let before = revision(&manager);
    let changed = format!(r#"{{"transfer.allow": {ONE}}}"#);
    let (status, _, answer) = call(&router, patch("static-zone", &changed, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(revision(&manager), before + 1, "the control spends one");
}
