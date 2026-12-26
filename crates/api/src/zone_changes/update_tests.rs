//! `PATCH /api/zones/{id}` with the keys of `[update]`: `update.allow` as `[[update.allow]]`
//! blocks, and the two intervals of `[update.aging]`. Each test reads the change back from the
//! file and from the revision that runs, and the round trips from `GET /api/zones/{id}` too.
//!
//! Each test names the break of the code that fails it and its control.

use axum::http::StatusCode;
use serde_json::{Value, json};
use tadoru_core::Role;
use tadoru_core::UnixSeconds;

use super::tests::{files_of, patch, written};
use crate::zones::tests::{call, four_zones_as, get};

/// The head of the `zone.toml` of `static-zone`, which each test writes before its own keys.
const HEAD: &str = "name = \"static.test\"\nkind = \"primary\"\n";

/// One rule, as a file writes it.
const RULE: &str =
    "[[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"static.test\"]\ntypes = [\"*\"]\n";

/// The revision that runs.
fn revision(manager: &config::ConfigManager) -> u64 {
    (manager.generations().current().unwrap().unwrap()).value()
}

/// Give `static-zone` the `zone.toml` of `HEAD` and `tail`, in one revision.
fn file_of_static(manager: &config::ConfigManager, id: &str, tail: &str) {
    written(
        manager,
        id,
        "zones/static-zone/zone.toml",
        &format!("{HEAD}{tail}"),
    );
}

/// The `zone.toml` of `static-zone` under the configuration root.
fn file(manager: &config::ConfigManager) -> String {
    files_of(manager, "static-zone").0.unwrap()
}

/// The networks of each rule of the update policy of `static.test` in the revision that runs, and
/// whether it ages, or `None` where it takes no update.
fn policy(manager: &config::ConfigManager) -> Option<(Vec<Vec<String>>, bool)> {
    let snapshot = manager.live().unwrap().snapshot();
    let zone = snapshot
        .zones
        .covering(&dns_proto::Name::from_text("static.test").unwrap())
        .unwrap();
    zone.policy().map(|policy| {
        let rules = policy
            .rules()
            .iter()
            .map(|rule| rule.networks().iter().map(ToString::to_string).collect())
            .collect();
        (rules, policy.aging().is_some())
    })
}

/// The `update` of the read of `static-zone`.
async fn update_of(router: &axum::Router) -> Value {
    let (status, _, body) = call(router, get("/api/zones/static-zone")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row: Value = serde_json::from_str(&body).unwrap();
    row["update"].clone()
}

/// A `PATCH` of `static-zone` with `body`, and its status and answer.
async fn send(router: &axum::Router, body: &Value) -> (StatusCode, String) {
    let (status, _, answer) = call(router, patch("static-zone", &body.to_string(), &[])).await;
    (status, answer)
}

/// `update.allow` as a list of objects writes one `[[update.allow]]` block per entry, in the
/// order of the list and with the keys in the order of the manual, after the keys of the zone. The
/// revision runs the policy, and the read gives the rules back as they were sent. A second list
/// replaces the blocks, and the comment above them stays. Break: `update.allow` out of the arrays
/// of `zone.toml`, so the list is a 400. Control: `enabled` beside it in the same body.
#[tokio::test]
async fn a_list_writes_the_blocks_and_the_read_gives_them_back() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    file_of_static(&manager, "start", "\n# who may update\n");
    let before = revision(&manager);
    let rules = json!([
        {"names": ["*.dhcp.static.test"], "types": ["A", "AAAA"], "from": ["192.0.2.0/24"], "udp": true},
        {"key": ["ddns.example"], "names": ["static.test"], "types": ["*"]},
    ]);
    let (status, answer) = send(&router, &json!({"update.allow": rules, "enabled": true})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(revision(&manager), before + 1, "one revision for the body");
    let text = file(&manager);
    assert!(text.starts_with(HEAD), "{text}");
    assert!(text.contains("enabled = true\n"), "{text}");
    let first = text
        .find(
            "[[update.allow]]\nfrom = [\"192.0.2.0/24\"]\nnames = [\"*.dhcp.static.test\"]\n\
             types = [\"A\", \"AAAA\"]\nudp = true\n",
        )
        .expect(&text);
    let second = text
        .find("[[update.allow]]\nkey = [\"ddns.example\"]\nnames = [\"static.test\"]\ntypes = [\"*\"]\n")
        .expect(&text);
    assert!(first < second, "{text}");
    assert!(text.find("# who may update").unwrap() < first, "{text}");
    assert_eq!(
        policy(&manager),
        Some((vec![vec!["192.0.2.0/24".to_owned()], vec![]], false))
    );
    assert_eq!(update_of(&router).await["allow"], rules);
    let one = json!([{"from": ["198.51.100.7"], "names": ["static.test"], "types": ["TXT"]}]);
    let (status, answer) = send(&router, &json!({"update.allow": one})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = file(&manager);
    assert!(
        text.contains("[[update.allow]]\nfrom = [\"198.51.100.7\"]\n"),
        "{text}"
    );
    assert!(text.contains("# who may update"), "{text}");
    assert_eq!(text.matches("[[update.allow]]").count(), 1, "{text}");
    assert_eq!(update_of(&router).await["allow"], one);
}

/// `[]` and `null` take the blocks out. With nothing else under `[update]`, the zone takes no
/// update, and the two leave one text. Where `[update.aging]` stays, the file would hold
/// `[update]` with no rule, which the check refuses with 422 and `setting` `update.allow`, and the
/// file keeps its rules and its aging. The same body with `update.aging` as `null` closes the zone
/// in one revision, and an `[update]` header with nothing else under it goes with the rules. Each
/// ends with no policy. Breaks: `Emptied::KeepsTable` for `update.allow`, which writes an
/// `[update]` header for `[]`, `Emptied::BlocksGo`, which leaves the bare header, and
/// `update.aging` refused as a table. Control: the aging that a rule keeps beside it reads before
/// each refusal.
#[tokio::test]
async fn an_empty_list_takes_the_blocks_out_and_aging_keeps_a_rule() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let mut emptied = Vec::new();
    for (at, value) in [json!([]), Value::Null].into_iter().enumerate() {
        file_of_static(&manager, &format!("rules-{at}"), &format!("\n{RULE}"));
        assert!(policy(&manager).is_some());
        let (status, answer) = send(&router, &json!({"update.allow": value})).await;
        assert_eq!(status, StatusCode::OK, "{value}: {answer}");
        let text = file(&manager);
        assert!(!text.contains("update"), "{value}: {text}");
        assert_eq!(policy(&manager), None, "{value}");
        assert_eq!(
            update_of(&router).await,
            json!({"allow": null, "aging": null})
        );
        emptied.push(text);
    }
    assert_eq!(emptied[0], emptied[1], "[] and null leave one text");

    let aging = format!("\n{RULE}\n[update.aging]\nrefresh_interval = \"36h\"\n");
    for (at, value) in [json!([]), Value::Null].into_iter().enumerate() {
        file_of_static(&manager, &format!("aging-{at}"), &aging);
        assert_eq!(policy(&manager).map(|(_, ages)| ages), Some(true));
        let before = (revision(&manager), file(&manager));
        let (status, answer) = send(&router, &json!({"update.allow": value})).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{value}: {answer}"
        );
        let problem: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(problem["setting"], "update.allow", "{answer}");
        assert!(answer.contains("holds no rule"), "{answer}");
        assert_eq!((revision(&manager), file(&manager)), before, "{value}");
        // The same list with `update.aging` taken out in the same body closes the zone in one
        // revision.
        let (status, answer) = send(
            &router,
            &json!({"update.allow": value, "update.aging": null}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}: {answer}");
        // The refusal above spent the next number on a row that failed, and the body is the one
        // after it, which runs now.
        let refused = manager
            .audit(UnixSeconds::new(0), 2)
            .unwrap()
            .into_iter()
            .find(|row| row.revision == Some(tadoru_core::Revision::new(before.0 + 1)))
            .expect("the row of the refusal");
        assert!(
            format!("{:?}", refused.state).contains("Failed"),
            "{refused:?}"
        );
        assert!(
            refused
                .problem
                .as_deref()
                .is_some_and(|why| why.contains("holds no rule")),
            "{refused:?}"
        );
        let applied: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(applied["revision"], before.0 + 2, "{answer}");
        assert_eq!(revision(&manager), before.0 + 2, "{answer}");
        assert!(!file(&manager).contains("update"), "{}", file(&manager));
        assert_eq!(policy(&manager), None, "{value}");
    }

    // An `[update]` header that a person wrote, with nothing else under it, goes with the rules.
    for (at, value) in [json!([]), Value::Null].into_iter().enumerate() {
        file_of_static(
            &manager,
            &format!("header-{at}"),
            &format!("\n[update]\n\n{RULE}"),
        );
        let before = revision(&manager);
        let (status, answer) = send(&router, &json!({"update.allow": value})).await;
        assert_eq!(status, StatusCode::OK, "{value}: {answer}");
        let applied: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(applied["revision"], before + 1, "{value}: {answer}");
        assert!(!file(&manager).contains("update"), "{}", file(&manager));
        assert_eq!(policy(&manager), None, "{value}");
    }
}

/// `null` for one interval of `[update.aging]` takes that key out and keeps the other and the
/// table, so the read gives `null` for it, and the policy still ages. A time sets an interval, and
/// a time out of range is refused with its key. `null` for `update` is a 400 that names its list,
/// and `null` for a key under `update` that the file has no place for is a 422. `null` for
/// `update.aging` takes the table out and keeps the rule. Break: the old `names_a_table`, which
/// counts the interval as a table and refuses the `null`. Control: the other interval, read as
/// the file writes it.
#[tokio::test]
async fn null_takes_one_interval_out_and_keeps_the_table() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    file_of_static(
        &manager,
        "aging",
        &format!(
            "\n{RULE}\n[update.aging]\nno_refresh_interval = \"2d\"\nrefresh_interval = \"3d\"\n"
        ),
    );
    let (status, answer) = send(&router, &json!({"update.aging.refresh_interval": null})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = file(&manager);
    assert!(
        text.ends_with("[update.aging]\nno_refresh_interval = \"2d\"\n"),
        "{text}"
    );
    assert_eq!(
        update_of(&router).await["aging"],
        json!({"no_refresh_interval": "2d", "refresh_interval": null})
    );
    assert_eq!(policy(&manager).map(|(_, ages)| ages), Some(true));
    let (status, answer) = send(&router, &json!({"update.aging.refresh_interval": "36h"})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        update_of(&router).await["aging"],
        json!({"no_refresh_interval": "2d", "refresh_interval": "36h"})
    );
    let before = (revision(&manager), file(&manager));
    let (status, answer) = send(&router, &json!({"update.aging.no_refresh_interval": "30m"})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let problem: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(problem["setting"], "update.aging.no_refresh_interval");
    let (status, answer) = send(&router, &json!({"update": null})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(answer.contains("Send update.allow"), "{answer}");
    let (status, answer) = send(&router, &json!({"update.lifetime": null})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert!(answer.contains("is a table"), "{answer}");
    assert_eq!((revision(&manager), file(&manager)), before);
    // `null` for `update.aging` takes the table out whole and keeps the rule.
    let (status, answer) = send(&router, &json!({"update.aging": null})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(!file(&manager).contains("aging"), "{}", file(&manager));
    assert_eq!(update_of(&router).await["aging"], Value::Null);
    assert_eq!(policy(&manager).map(|(_, ages)| ages), Some(false));
}

/// The `update` of a read sent back, by its three keys, makes no revision and leaves the file as
/// it is, though the file writes the keys of a rule in another order than a block that a `PATCH`
/// writes, a network in capitals, a key with its last dot, a type in lower case and an interval in
/// single quotes, and one rule leaves `udp` out. Break: `same_update_rules` that sees a change in
/// every list, or a `Set` of an interval that writes its text again. Control: the types, `udp` or
/// the key of one rule changed in the same read each make a revision.
#[tokio::test]
async fn the_update_of_a_read_sent_back_makes_no_revision() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    file_of_static(
        &manager,
        "rules",
        "\n[[update.allow]]\ntypes = [\"a\"]\nnames = [\"static.test\"]\n\
         from = [\"2001:DB8::/32\", \"192.0.2.1\"]\n\n[[update.allow]]\nkey = [\"DDNS.example.\"]\n\
         names = [\"*.static.test\"]\ntypes = [\"*\"]\nudp = true\n\n\
         [update.aging]\nrefresh_interval = '36h'\n",
    );
    let read = update_of(&router).await;
    let back = |read: &Value| {
        json!({
            "update.allow": read["allow"],
            "update.aging.no_refresh_interval": read["aging"]["no_refresh_interval"],
            "update.aging.refresh_interval": read["aging"]["refresh_interval"],
        })
    };
    let before = (revision(&manager), file(&manager));
    let (status, answer) = send(&router, &back(&read)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!((revision(&manager), file(&manager)), before, "{answer}");
    // Each part of a rule counts alone: the types, `udp` and the key each make one revision.
    let mut at = before.0;
    for (rule, part, value) in [
        (0, "types", json!(["AAAA"])),
        (0, "udp", json!(true)),
        (1, "key", json!(["other.example"])),
    ] {
        let mut changed = update_of(&router).await;
        changed["allow"][rule][part] = value;
        let (status, answer) = send(&router, &back(&changed)).await;
        assert_eq!(status, StatusCode::OK, "{part}: {answer}");
        at += 1;
        assert_eq!(revision(&manager), at, "{part}: {answer}");
    }
}

/// A rule that the check refuses names its place: a `from` that does not read in the first rule
/// is `update.allow[0].from`, a name outside the zone in the second is `update.allow[1].names`,
/// and a type that no record has is `update.allow[1].types`. A key that a block does not take is
/// refused by the place of its entry. Nothing is written. Break: a refusal that names `from`
/// alone. Control: the list with the second rule mended passes.
#[tokio::test]
async fn a_rule_that_is_refused_names_its_place() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let good = json!({"from": ["192.0.2.1"], "names": ["static.test"], "types": ["A"]});
    let before = (revision(&manager), file(&manager));
    for (rules, setting) in [
        (
            json!([{"from": ["not an address"], "names": ["static.test"], "types": ["A"]}]),
            "update.allow[0].from",
        ),
        (
            json!([good, {"from": ["192.0.2.2"], "names": ["x.example.net"], "types": ["A"]}]),
            "update.allow[1].names",
        ),
        (
            json!([good, {"from": ["192.0.2.2"], "names": ["static.test"], "types": ["AXFR"]}]),
            "update.allow[1].types",
        ),
        (
            json!([good, {"from": ["192.0.2.2"], "names": ["static.test"], "types": ["A"], "ttl": 60}]),
            "update.allow[1]",
        ),
    ] {
        let (status, answer) = send(&router, &json!({"update.allow": rules})).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{setting}: {answer}"
        );
        let problem: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(problem["setting"], setting, "{answer}");
        assert_eq!((revision(&manager), file(&manager)), before, "{setting}");
    }
    let mended = json!([good, {"from": ["192.0.2.2"], "names": ["static.test"], "types": ["MX"]}]);
    let (status, answer) = send(&router, &json!({"update.allow": mended})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// The table `update` by its own name, with any value, is a 400 that names its list, and nothing
/// is written. A stub takes no rule of updates. Break: `update` out of the tables that hold a
/// list, so `null` reaches the applier as the unset of a table, a 422. Control: `update.allow`
/// itself, which the same file takes.
#[tokio::test]
async fn the_table_of_the_rules_and_a_stub_are_refused() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let before = (revision(&manager), file(&manager));
    for body in [
        json!({"update": null}),
        json!({"'update'": {"allow": []}}),
        json!({"update": []}),
    ] {
        let (status, answer) = send(&router, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert!(
            answer.contains("Send update.allow as a list of objects"),
            "{answer}"
        );
    }
    assert_eq!((revision(&manager), file(&manager)), before);
    let files = vec![
        config::Payload::CreateFile {
            path: "zones/corp-stub/zone.toml".into(),
            content: "name = \"corp.example\"\nkind = \"stub\"\n".into(),
        },
        config::Payload::CreateFile {
            path: "zones/corp-stub/records.zone".into(),
            content:
                "corp.example. 300 IN NS ns.corp.example.\nns.corp.example. 300 IN A 192.0.2.53\n"
                    .into(),
        },
    ];
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("stub").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(600),
        )
        .unwrap();
    let rule = |name: &str| json!({"update.allow": [{"from": ["192.0.2.1"], "names": [name], "types": ["A"]}]});
    let body = rule("corp.example").to_string();
    let (status, _, answer) = call(&router, patch("corp-stub", &body, &[])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let problem: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(problem["setting"], "update", "{answer}");
    let (status, answer) = send(&router, &rule("static.test")).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// A rule that names one member twice is a 400, though the last copy alone would read: the read
/// of JSON keeps the last value, and a narrower `from` or a `key` would go unseen. So are two names
/// of `update.allow` in one body, in any spelling, and nothing is written. Breaks: the check of
/// repeated members out of `settings_payload`, and the check of one setting named twice out.
/// Control: the same rule named once passes.
#[tokio::test]
async fn a_member_or_a_setting_named_twice_is_refused() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    file_of_static(&manager, "rules", &format!("\n{RULE}"));
    let before = (revision(&manager), file(&manager));
    let twice = r#"{"update.allow": [{"from": ["192.0.2.0/24"], "from": ["192.0.2.1"], "names": ["static.test"], "types": ["A"]}]}"#;
    let (status, _, answer) = call(&router, patch("static-zone", twice, &[])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(answer.contains("names from twice"), "{answer}");
    let rule = r#"[{"from": ["192.0.2.1"], "names": ["static.test"], "types": ["A"]}]"#;
    for body in [
        format!(r#"{{"update.allow": {rule}, "'update'.allow": []}}"#),
        format!(r#"{{"update.allow": {rule}, "update.allow": []}}"#),
    ] {
        let (status, _, answer) = call(&router, patch("static-zone", &body, &[])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert!(
            answer.contains("twice") || answer.contains("the same setting"),
            "{answer}"
        );
    }
    assert_eq!((revision(&manager), file(&manager)), before);
    let body = format!(r#"{{"update.allow": {rule}}}"#);
    let (status, _, answer) = call(&router, patch("static-zone", &body, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// A file that writes the rules as an inline list, and the aging as an inline table, under
/// `[update]`: the read sent back makes no revision, an interval is set and taken out in place, and
/// `[]` with `update.aging` as `null` closes the zone. `default_ttl` beside them stays each time.
/// Breaks: the inline list refused as a layout, and the key of an inline table refused.
/// Control: the policy that runs after each step.
#[tokio::test]
async fn the_inline_layouts_of_update_take_each_change() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    file_of_static(
        &manager,
        "inline",
        "default_ttl = 900\n\n[update]\n\
         allow = [{ from = [\"192.0.2.1\"], names = [\"static.test\"], types = [\"*\"] }]\n\
         aging = { no_refresh_interval = \"2d\", refresh_interval = \"3d\" }\n",
    );
    let read = update_of(&router).await;
    let before = (revision(&manager), file(&manager));
    let body = json!({
        "update.allow": read["allow"],
        "update.aging.no_refresh_interval": read["aging"]["no_refresh_interval"],
        "update.aging.refresh_interval": read["aging"]["refresh_interval"],
    });
    let (status, answer) = send(&router, &body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!((revision(&manager), file(&manager)), before, "{answer}");
    let (status, answer) = send(&router, &json!({"update.aging.refresh_interval": "5d"})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        update_of(&router).await["aging"],
        json!({"no_refresh_interval": "2d", "refresh_interval": "5d"})
    );
    assert_eq!(update_of(&router).await["allow"], read["allow"]);
    let (status, answer) = send(&router, &json!({"update.aging.refresh_interval": null})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        update_of(&router).await["aging"],
        json!({"no_refresh_interval": "2d", "refresh_interval": null})
    );
    assert!(file(&manager).contains("default_ttl = 900\n"));
    assert_eq!(policy(&manager).map(|(_, ages)| ages), Some(true));
    let (status, answer) = send(&router, &json!({"update.allow": [], "update.aging": null})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = file(&manager);
    assert!(!text.contains("update"), "{text}");
    assert!(text.contains("default_ttl = 900\n"), "{text}");
    assert_eq!(policy(&manager), None);
}

/// The rule that a `PATCH` writes is the rule that the update path runs: `from` and `key`
/// together, `udp` off where it is sent as `false` beside a key, and the names and the types it
/// names. Break: a writer that drops a key of the entry. Control: the networks of a rule of
/// `from` alone.
#[tokio::test]
async fn the_rule_written_is_the_rule_that_runs() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let rules = json!([
        {"from": ["192.0.2.0/24"], "key": ["ddns.example"], "udp": false,
         "names": ["*.dhcp.static.test", "printer.static.test"], "types": ["A", "AAAA"]},
        {"from": ["198.51.100.7"], "names": ["static.test"], "types": ["*"]},
    ]);
    let (status, answer) = send(&router, &json!({"update.allow": rules})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let snapshot = manager.live().unwrap().snapshot();
    let zone = snapshot
        .zones
        .covering(&dns_proto::Name::from_text("static.test").unwrap())
        .unwrap();
    let policy = zone.policy().expect("a policy");
    let [first, second] = policy.rules() else {
        panic!("{policy:?}");
    };
    assert_eq!(
        first
            .networks()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["192.0.2.0/24"]
    );
    assert_eq!(
        first
            .keys()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["ddns.example."]
    );
    assert!(!first.udp(), "udp sent as false beside a key");
    assert_eq!(first.names().len(), 2);
    assert!(first.covers_name(&dns_proto::Name::from_text("pc.dhcp.static.test").unwrap()));
    assert!(!first.covers_name(&dns_proto::Name::from_text("static.test").unwrap()));
    assert_eq!(
        first.types(),
        &zone::UpdateTypes::Only(vec![dns_proto::RecordType::A, dns_proto::RecordType::AAAA])
    );
    assert_eq!(
        second
            .networks()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["198.51.100.7"]
    );
    assert!(
        !second.udp(),
        "udp is off unless set for a rule without key"
    );
    assert_eq!(second.types(), &zone::UpdateTypes::Every);
}

/// A primary whose `[update]` is one inline table, with `allow` and `aging` in it and a key beside
/// it: the read sent back makes no revision, and `[]` with `update.aging` as `null` closes the zone,
/// with the key beside it kept. `null` for the one dotted interval of a zone keeps its aging. Breaks:
/// `inline_in_text` that never writes, and a dotted table left to go with its last key. Control: the
/// policy after each step.
#[tokio::test]
async fn an_inline_update_table_closes_and_a_dotted_interval_keeps_aging() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    file_of_static(
        &manager,
        "inline",
        "default_ttl = 900\nupdate = { allow = [{ from = [\"192.0.2.1\"], names = [\"static.test\"], types = [\"*\"] }], aging = { refresh_interval = \"3d\" } }\n",
    );
    let read = update_of(&router).await;
    let before = (revision(&manager), file(&manager));
    let body = json!({
        "update.allow": read["allow"],
        "update.aging.no_refresh_interval": read["aging"]["no_refresh_interval"],
        "update.aging.refresh_interval": read["aging"]["refresh_interval"],
    });
    let (status, answer) = send(&router, &body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!((revision(&manager), file(&manager)), before, "{answer}");
    let (status, answer) = send(&router, &json!({"update.allow": [], "update.aging": null})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = file(&manager);
    assert!(!text.contains("update"), "{text}");
    assert!(text.contains("default_ttl = 900\n"), "{text}");
    assert_eq!(policy(&manager), None);

    file_of_static(
        &manager,
        "dotted",
        &format!("default_ttl = 900\n\n[update]\naging.refresh_interval = \"3d\"\n\n{RULE}"),
    );
    let (status, answer) = send(&router, &json!({"update.aging.refresh_interval": null})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        update_of(&router).await["aging"],
        json!({"no_refresh_interval": null, "refresh_interval": null})
    );
    assert_eq!(policy(&manager).map(|(_, ages)| ages), Some(true));
    assert!(file(&manager).contains("default_ttl = 900\n"));
}
