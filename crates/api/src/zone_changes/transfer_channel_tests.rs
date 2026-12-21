//! The conditions `encrypted` and `client_certificate` of the rules of zone transfers through the
//! routes: `PATCH` of `transfer.allow` and of `zones.transfer.allow`, and the reads of
//! `GET /api/zones/{id}` and `GET /api/server`, which must hold both so that a read sent back keeps
//! a rule that needs TLS or QUIC.

use axum::http::StatusCode;
use serde_json::json;
use tadoru_core::Role;

use super::tests::{files_of, patch, send, written};
use crate::zones::tests::{call, four_zones_as, get};

/// The pin of the octets `fill` 32 times, in its text.
fn pin(fill: u8) -> String {
    dns_proto::KeyPin::new([fill; 32]).to_string()
}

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
    (manager.generations().current().unwrap().unwrap()).value()
}

/// `path` read through `router`, as JSON.
async fn read(router: &axum::Router, path: &str) -> serde_json::Value {
    let (status, _, body) = call(router, get(path)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// The text of `server.toml` of `manager`.
fn server_text(manager: &config::ConfigManager) -> String {
    std::fs::read_to_string(manager.roots().config.path.join("server.toml")).unwrap()
}

/// The rules of each test: `encrypted` with `from`, pins alone, and a key with a pin and
/// `encrypted = false`, which a written block leaves out.
fn sent_rules() -> serde_json::Value {
    json!([
        {"from": ["198.51.100.0/28"], "encrypted": true},
        {"client_certificate": [pin(1), pin(2)]},
        {"key": ["xfr.example.com"], "client_certificate": [pin(3)], "encrypted": false},
    ])
}

/// The rules of a zone go into its file as blocks with both keys, `encrypted = false` left out. The
/// zone row holds `encrypted` always and `client_certificate` where a rule names pins. Sent back,
/// the read spends no revision and keeps the file, also a file that writes `encrypted = false` by
/// hand. A change of `encrypted` alone, then of a pin alone, each spend one, and no block that
/// they write holds `encrypted = false`. Breaks: the zone row drops `encrypted`; the zone row drops
/// the pins; no default of `encrypted`; a default that a written block keeps where the file wrote
/// it.
#[tokio::test]
async fn the_zone_read_holds_both_keys_and_reads_back() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let body = json!({"transfer.allow": sent_rules()}).to_string();
    let (status, _, answer) = call(&router, patch("static-zone", &body, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = files_of(&manager, "static-zone").0.unwrap();
    assert!(
        text.contains("[[transfer.allow]]\nfrom = [\"198.51.100.0/28\"]\nencrypted = true\n"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "[[transfer.allow]]\nkey = [\"xfr.example.com\"]\nclient_certificate = [\"{}\"]\n",
            pin(3)
        )),
        "{text}"
    );
    assert!(!text.contains("encrypted = false"), "{text}");
    let row = read(&router, "/api/zones/static-zone").await;
    let rules = row["replication"]["transfer"]["allow"].clone();
    assert_eq!(
        rules,
        json!([
            {"from": ["198.51.100.0/28"], "encrypted": true},
            {"encrypted": false, "client_certificate": [pin(1), pin(2)]},
            {"key": ["xfr.example.com"], "encrypted": false, "client_certificate": [pin(3)]},
        ]),
        "{row}"
    );
    let before = revision(&manager);
    let sent = json!({"transfer.allow": rules}).to_string();
    let (status, _, answer) = call(&router, patch("static-zone", &sent, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&manager),
        before,
        "the read sent back spends no revision"
    );
    assert_eq!(files_of(&manager, "static-zone").0.unwrap(), text);
    // A file that writes `encrypted = false` by hand keeps it through the read sent back.
    let hand = text.replace(
        "[[transfer.allow]]\nkey = [\"xfr.example.com\"]\n",
        "[[transfer.allow]]\nkey = [\"xfr.example.com\"]\nencrypted = false\n",
    );
    assert_ne!(hand, text);
    written(&manager, "hand", "zones/static-zone/zone.toml", &hand);
    let before = revision(&manager);
    let (status, _, answer) = call(&router, patch("static-zone", &sent, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&manager),
        before,
        "the read sent back spends no revision"
    );
    assert_eq!(files_of(&manager, "static-zone").0.unwrap(), hand);
    // Each key alone is a change, the pin after `encrypted`, and no written block holds
    // `encrypted = false`.
    let mut flipped = rules.clone();
    flipped[0]["encrypted"] = json!(false);
    let mut repinned = flipped.clone();
    repinned[1]["client_certificate"] = json!([pin(1)]);
    for changed in [flipped, repinned] {
        let before = revision(&manager);
        let sent = json!({"transfer.allow": changed}).to_string();
        let (status, _, answer) = call(&router, patch("static-zone", &sent, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_ne!(revision(&manager), before, "{changed}");
        let row = read(&router, "/api/zones/static-zone").await;
        assert_eq!(row["replication"]["transfer"]["allow"], changed, "{row}");
        let text = files_of(&manager, "static-zone").0.unwrap();
        assert!(!text.contains("encrypted = false"), "{text}");
    }
}

/// The rules of `[zones]` go into `server.toml` with both keys, `encrypted = false` left out.
/// `GET /api/server` answers `encrypted` always and `null` for no pin, as every member of its raw
/// schema. Sent back, the read spends no revision and keeps the file, also a file that writes
/// `encrypted = false` by hand. A change of `encrypted` alone, then of a pin alone, each spend one
/// and write no `encrypted = false`. Breaks: the read of `[zones]` drops `encrypted`; the read
/// drops the pins; no default of `encrypted`; a default that a written block keeps.
#[tokio::test]
async fn the_server_read_holds_both_keys_and_reads_back() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let body = json!({"zones.transfer.allow": sent_rules()}).to_string();
    let (status, _, answer) = call(&router, server(&body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let text = server_text(&manager);
    assert!(
        text.contains("[[zones.transfer.allow]]\nfrom = [\"198.51.100.0/28\"]\nencrypted = true\n"),
        "{text}"
    );
    assert!(!text.contains("encrypted = false"), "{text}");
    let row = read(&router, "/api/server").await;
    let rules = row["zones"]["transfer"]["allow"].clone();
    assert_eq!(
        rules,
        json!([
            {"from": ["198.51.100.0/28"], "key": null, "encrypted": true, "client_certificate": null},
            {"from": null, "key": null, "encrypted": false, "client_certificate": [pin(1), pin(2)]},
            {"from": null, "key": ["xfr.example.com"], "encrypted": false,
             "client_certificate": [pin(3)]},
        ]),
        "{row}"
    );
    let before = revision(&manager);
    let sent = json!({"zones.transfer.allow": rules}).to_string();
    let (status, _, answer) = call(&router, server(&sent)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&manager),
        before,
        "the read sent back spends no revision"
    );
    assert_eq!(server_text(&manager), text);
    let hand = text.replace(
        "[[zones.transfer.allow]]\nkey = [\"xfr.example.com\"]\n",
        "[[zones.transfer.allow]]\nkey = [\"xfr.example.com\"]\nencrypted = false\n",
    );
    assert_ne!(hand, text);
    written(&manager, "hand", "server.toml", &hand);
    let before = revision(&manager);
    let (status, _, answer) = call(&router, server(&sent)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        revision(&manager),
        before,
        "the read sent back spends no revision"
    );
    assert_eq!(server_text(&manager), hand);
    let mut flipped = rules.clone();
    flipped[0]["encrypted"] = json!(false);
    let mut repinned = flipped.clone();
    repinned[1]["client_certificate"] = json!([pin(2)]);
    for changed in [flipped, repinned] {
        let before = revision(&manager);
        let sent = json!({"zones.transfer.allow": changed}).to_string();
        let (status, _, answer) = call(&router, server(&sent)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_ne!(revision(&manager), before, "{changed}");
        let row = read(&router, "/api/server").await;
        assert_eq!(row["zones"]["transfer"]["allow"], changed, "{row}");
        let text = server_text(&manager);
        assert!(!text.contains("encrypted = false"), "{text}");
    }
}

/// A refusal of the two keys through either route is 422 at its place, in the words of the file,
/// and nothing is written. Control: the same list with a good pin is written.
#[tokio::test]
async fn a_refusal_of_the_two_keys_is_at_its_place_on_both_routes() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    for (route, name) in [
        ("server", "zones.transfer.allow"),
        ("zone", "transfer.allow"),
    ] {
        for (list, place, words) in [
            (
                json!([{"from": ["192.0.2.53"]}, {"encrypted": true}]),
                "[1]",
                String::from(
                    "names `encrypted` and no network, no key and no pin, so it would allow every \
                     client over TLS or QUIC. A rule names who can transfer the zone: the \
                     networks of `from`, the TSIG keys of `key`, the pins of \
                     `client_certificate`, or more than one",
                ),
            ),
            (
                json!([{"client_certificate": [pin(1), "not a pin"]}]),
                "[0].client_certificate[1]",
                String::from(
                    "\"not a pin\" is not a pin. A pin is the SHA-256 of the \
                     SubjectPublicKeyInfo of a certificate, in padded standard base64: 44 \
                     characters",
                ),
            ),
        ] {
            let before = revision(&manager);
            let body = json!({name: list}).to_string();
            let request = match route {
                "server" => server(&body),
                _ => patch("static-zone", &body, &[]),
            };
            let (status, _, answer) = call(&router, request).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{route}: {answer}"
            );
            assert_eq!(revision(&manager), before, "{route}");
            let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
            assert_eq!(problem["setting"], format!("{name}{place}"), "{answer}");
            assert_eq!(problem["detail"], words, "{answer}");
        }
        let body = json!({name: [{"client_certificate": [pin(1)]}]}).to_string();
        let request = match route {
            "server" => server(&body),
            _ => patch("static-zone", &body, &[]),
        };
        let (status, _, answer) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{route}: {answer}");
    }
}

/// The warnings of `answer` of the three codes of the channel, each as its file, code and words.
fn channel_warnings(answer: &serde_json::Value) -> Vec<serde_json::Value> {
    let codes = [
        "transfer_mixed_channels",
        "transfer_unproven_client",
        "transfer_no_encrypted_listener",
    ];
    answer["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("no warnings: {answer}"))
        .iter()
        .filter(|warning| codes.iter().any(|code| warning["code"] == *code))
        .cloned()
        .collect()
}

/// The three warnings of the channel of the zone `id`, whose rules are in `file`, on a node with
/// no listener of TLS or QUIC.
fn three(id: &str, file: &str) -> Vec<serde_json::Value> {
    vec![
        json!({
            "file": file,
            "code": "transfer_mixed_channels",
            "detail": format!(
                "zone {id} has a transfer rule that needs TLS or QUIC and a transfer rule that \
                 takes plain TCP, which permits transfers in clear text, subject to the other \
                 transfer checks"
            ),
        }),
        json!({
            "file": file,
            "code": "transfer_unproven_client",
            "detail": format!(
                "zone {id} has a transfer rule that needs TLS or QUIC and proves no client: RFC \
                 9103 asks for a client certificate, or an address and a key"
            ),
        }),
        json!({
            "file": "node.toml",
            "code": "transfer_no_encrypted_listener",
            "detail": format!(
                "zone {id} has a transfer rule that needs TLS or QUIC, and this node has no TLS \
                 or QUIC listener"
            ),
        }),
    ]
}

/// The rules of each test of the answers: a pin, a plain rule, and `encrypted` with `from` alone.
fn warned_rules() -> serde_json::Value {
    json!([
        {"client_certificate": [pin(1)]},
        {"from": ["198.51.100.0/24"]},
        {"from": ["203.0.113.0/24"], "encrypted": true},
    ])
}

/// The save of a zone with rules of both channels answers the three warnings of the channel, at
/// its `zone.toml` and at `node.toml`, and a check of `server.toml` whose `[zones]` names the same
/// rules answers all three for each of the two zones that take `[zones]`, at `server.toml`, and
/// so does its save. Control: the save of the plain rule alone answers none of them. Break: the
/// warnings of the channel left out of the list of a revision.
#[tokio::test]
async fn a_save_and_a_check_answer_the_warnings_of_the_channel() {
    let (_dir, router, _manager) = four_zones_as(Role::Admin);
    let body = json!({"transfer.allow": warned_rules()}).to_string();
    let (status, _, answer) = call(&router, patch("static-zone", &body, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(
        channel_warnings(&answer),
        three("static-zone", "zones/static-zone/zone.toml"),
        "{answer}"
    );
    let plain = json!({"transfer.allow": [{"from": ["198.51.100.0/24"]}]}).to_string();
    let (status, _, answer) = call(&router, patch("static-zone", &plain, &[])).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(
        channel_warnings(&answer),
        Vec::<serde_json::Value>::new(),
        "{answer}"
    );
    // The same rules in `[zones]`, through a check of the whole file.
    let mut text = String::from("[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n");
    text.push_str(&format!(
        "[[zones.transfer.allow]]\nclient_certificate = [\"{}\"]\n\
         [[zones.transfer.allow]]\nfrom = [\"198.51.100.0/24\"]\n\
         [[zones.transfer.allow]]\nfrom = [\"203.0.113.0/24\"]\nencrypted = true\n",
        pin(1)
    ));
    let (status, _, answer) = call(
        &router,
        send(
            "POST",
            "/api/server/check",
            &[("content-type", "text/plain; charset=utf-8")],
            &text,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    // `static-zone` names its own rules now, so the two zones that take `[zones]` warn, each with
    // all three, in the order of the set.
    let found = channel_warnings(&answer);
    let mut expected = three("dynamic-zone", "server.toml");
    expected.extend(three("frozen-zone", "server.toml"));
    assert_eq!(found, expected, "{answer}");
    // The save of the same text answers the same warnings of the channel.
    let (status, _, saved) = call(
        &router,
        send(
            "PUT",
            "/api/server",
            &[("content-type", "text/plain; charset=utf-8")],
            &text,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let saved: serde_json::Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(channel_warnings(&saved), found, "{saved}");
}
