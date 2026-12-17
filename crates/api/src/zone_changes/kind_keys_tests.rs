//! The refusals of `POST /api/zones` of the keys of a kind, of the bounds of its lists and of its
//! names, word for word. `POST /api/zones/{id}/convert` shares the check of the keys, so these
//! words must not move when the convert reads them.

use axum::http::StatusCode;
use tadoru_core::Role;

use super::tests::{files_of, post};
use crate::zones::tests::{call, four_zones_as};

/// The title of every `invalid-zone`.
const INVALID: &str = "That is not a zone this server can make";
/// The title of every `new-zone`.
const NEW_ZONE: &str = "The defaults write no zone for this";

/// A list of `count` addresses, `10.0.0.0` up.
fn addresses(count: usize) -> Vec<String> {
    (0..count).map(|n| format!("10.0.0.{n}")).collect()
}

/// Each refusal has its type, its title, its words and the key of the body in `setting`, and
/// writes nothing. Break: a refusal that names no key, or the key of another refusal.
#[tokio::test]
async fn each_refusal_of_a_new_zone_keeps_its_words() {
    let (_dir, router, manager) = four_zones_as(Role::Operator);
    let before = manager.generations().current().unwrap();
    let one = serde_json::json!([{"name": "dc1.corp.example", "addresses": ["10.0.0.53"]}]);
    let stub = |extra: serde_json::Value| {
        let mut body = serde_json::json!({"id": "corp", "name": "corp.example", "kind": "stub"});
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        body
    };
    let primary = |extra: serde_json::Value| {
        let mut body = serde_json::json!({"id": "corp", "name": "corp.example"});
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        body
    };
    let other_kind_of_stub = "it names primaries or servers, the keys of a stub, and the zone is \
                              a primary. Set \"kind\": \"stub\", or leave them out";
    let other_kind_of_primary = "it names name_server or addresses, the keys of a primary, and \
                                 the zone is a stub. Write the servers of the stub in servers, or \
                                 its primaries in primaries";
    let bad_id = zone::ZoneId::new("Bad_Id").unwrap_err();
    let wide = serde_json::json!([{"name": "ns0.corp.example", "addresses": addresses(9)}]);
    let many: Vec<serde_json::Value> = (0..9)
        .map(|n| serde_json::json!({"name": format!("ns{n}.corp.example")}))
        .collect();
    let cases = [
        (
            stub(serde_json::json!({})),
            "invalid-zone",
            "kind",
            String::from(
                "it names no primaries and no servers, and a stub needs one of them: the \
                 primaries to learn its servers from, or the servers to keep",
            ),
        ),
        (
            stub(serde_json::json!({"primaries": ["10.0.0.53"], "servers": one})),
            "invalid-zone",
            "primaries",
            String::from(
                "it names both primaries and servers, and a stub either learns its servers from \
                 its primaries or keeps them in records.zone",
            ),
        ),
        (
            stub(serde_json::json!({"primaries": ["10.0.0.53"], "name_server": "ns.corp.example"})),
            "invalid-zone",
            "name_server",
            other_kind_of_primary.to_owned(),
        ),
        (
            stub(serde_json::json!({"primaries": ["10.0.0.53"], "addresses": []})),
            "invalid-zone",
            "addresses",
            other_kind_of_primary.to_owned(),
        ),
        (
            stub(serde_json::json!({"primaries": ["10.0.0.53"], "serial": "date"})),
            "invalid-zone",
            "serial",
            String::from(
                "it names serial, a key of a primary, and a stub moves no serial. Leave it out",
            ),
        ),
        (
            primary(serde_json::json!({"primaries": ["10.0.0.53"]})),
            "invalid-zone",
            "primaries",
            other_kind_of_stub.to_owned(),
        ),
        (
            primary(serde_json::json!({"servers": []})),
            "invalid-zone",
            "servers",
            other_kind_of_stub.to_owned(),
        ),
        (
            stub(serde_json::json!({"primaries": []})),
            "invalid-zone",
            "primaries",
            String::from(
                "its primaries hold no address, and a stub that learns its servers needs one",
            ),
        ),
        (
            stub(serde_json::json!({"servers": []})),
            "invalid-zone",
            "servers",
            String::from("its servers hold no server, and a static stub needs one"),
        ),
        (
            stub(serde_json::json!({"primaries": addresses(9)})),
            "invalid-zone",
            "primaries",
            String::from("it names 9 primaries, and a stub holds 8"),
        ),
        (
            stub(serde_json::json!({"servers": many})),
            "invalid-zone",
            "servers",
            String::from("it names 9 servers, and a stub holds 8"),
        ),
        (
            stub(serde_json::json!({"servers": wide})),
            "invalid-zone",
            "servers",
            String::from(
                "the server \"ns0.corp.example\" has 9 addresses, and a server of a stub has 8",
            ),
        ),
        (
            primary(serde_json::json!({"addresses": addresses(17)})),
            "new-zone",
            "addresses",
            String::from("the request gives 17 addresses for the name server, and 16 is the most"),
        ),
        (
            primary(serde_json::json!({"name": "bücher.example"})),
            "invalid-zone",
            "name",
            String::from(
                "\"bücher.example\" holds a character outside ASCII. Write each label outside \
                 ASCII as its A-label, which starts with xn--",
            ),
        ),
        (
            primary(serde_json::json!({"name": "a..example"})),
            "invalid-zone",
            "name",
            String::from("\"a..example\" is not a domain name"),
        ),
        (
            primary(serde_json::json!({"name_server": "ns..example"})),
            "invalid-zone",
            "name_server",
            String::from("the name server \"ns..example\" is not a domain name"),
        ),
        (
            stub(serde_json::json!({"servers": [{"name": "dc1..corp"}]})),
            "invalid-zone",
            "servers[0].name",
            String::from("the server \"dc1..corp\" is not a domain name"),
        ),
        (
            primary(serde_json::json!({"id": "Bad_Id"})),
            "invalid-zone",
            "id",
            format!("\"Bad_Id\" is not the id of a zone: {bad_id}"),
        ),
    ];
    for (body, kind, setting, detail) in cases {
        let (status, _, answer) = call(&router, post(&body.to_string(), &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(problem["type"], format!("/problems/{kind}"), "{body}");
        let title = match kind {
            "new-zone" => NEW_ZONE,
            _ => INVALID,
        };
        assert_eq!(problem["title"], title, "{body}");
        assert_eq!(problem["detail"], detail.as_str(), "{body}");
        assert_eq!(problem["setting"], setting, "{body}: {answer}");
        assert_eq!(files_of(&manager, "corp"), (None, None), "{body}");
        assert_eq!(manager.generations().current().unwrap(), before, "{body}");
    }
}
