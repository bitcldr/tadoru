//! The tables of a secondary catalog zone over TLS through `GET` and `PATCH /api/zones/{id}`: the
//! read shows each encrypted list in its written form with its pins, and sent back it keeps the
//! file. A table sent whole that drops its pins or its encrypted list, or that sends a plain list
//! in place of an encrypted one, is refused. A member that takes its channel from a table, sent its
//! row back, stays on the table, and a later rotation of the pins of the table reaches it.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;

use crate::zone_secondary::tests::{Served, served_with};
use crate::zones::tests::{call, get};

/// A pin of the tests, in padded standard base64 of 32 octets.
fn pin(fill: u8) -> String {
    dns_proto::KeyPin::new([fill; 32]).to_string()
}

/// A catalog whose `[member]` writes `member`, and whose profile `fast` writes a pinned TLS list.
fn catalog(member: &str) -> String {
    format!(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n\
         [member]\nmin_refresh = 900\n{member}\
         [[group]]\nname = \"fast\"\nprimaries = [\"tls://ns1.partner.example (192.0.2.71)\"]\n\
         primary_pins = [\"{}\"]\n",
        pin(2)
    )
}

/// `[member]` over TLS that the chain checks.
const CHAIN: &str = "primaries = [\"tls://ns1.partner.example (192.0.2.70)\"]\n";

/// The member `shop` of the profile `fast`, which writes no primaries of its own.
const SHOP: &str = "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \
                    \"catalog\"\nmember_label = \"xcagvnti\"\nmember_groups = [\"fast\"]\n";

fn served(member: &str) -> Served {
    served_with(
        Role::Operator,
        &[("catalog", &catalog(member)), ("shop", SHOP)],
    )
}

fn request(method: &str, path: &str, body: &str, tag: Option<&str>) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .header("content-type", "application/json");
    if let Some(tag) = tag {
        request = request.header("if-match", tag);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

/// The status, the `ETag` and the body of a read of `id`.
async fn read(served: &Served, id: &str) -> (String, Value) {
    let (status, tag, body) = call(&served.router(), get(&format!("/api/zones/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (tag.expect("an ETag"), serde_json::from_str(&body).unwrap())
}

/// The status and the body of a `PATCH` of `id` with `body`, with the tag `tag` where it has one.
async fn patched(
    served: &Served,
    id: &str,
    body: &Value,
    tag: Option<&str>,
) -> (StatusCode, Value) {
    let request = request("PATCH", &format!("/api/zones/{id}"), &body.to_string(), tag);
    let (status, _, text) = call(&served.router(), request).await;
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

fn revision(served: &Served) -> u64 {
    served
        .manager
        .generations()
        .current()
        .unwrap()
        .unwrap()
        .value()
}

/// The `zone.toml` of `id` in the running revision.
fn file_of(served: &Served, id: &str) -> String {
    let generations = served.manager.generations();
    let files = generations
        .files(generations.current().unwrap().unwrap())
        .unwrap();
    let path = format!("zones/{id}/zone.toml");
    String::from_utf8(files[std::path::Path::new(&path)].0.clone()).unwrap()
}

/// The read of a catalog shows each encrypted list of a table in its written form, with
/// its pins. Sent back unchanged with the strong tag, it spends no revision and the tables stay
/// TLS. An edit of `query_from` of `[member]` alone, sent with the rest of the table as the read
/// gave it, keeps `[member]` over TLS. Break: the row of a table in the form of addresses, which
/// sends back a plain list at port 853.
#[tokio::test]
async fn a_tls_table_sent_back_stays_tls() {
    let served = served(CHAIN);
    let (tag, row) = read(&served, "catalog").await;
    let member = row["catalog"]["member"].clone();
    assert_eq!(
        member["primaries"],
        json!(["tls://ns1.partner.example (192.0.2.70)"]),
        "{row}"
    );
    assert_eq!(member.get("primary_pins"), None, "{row}");
    let group = row["catalog"]["group"].clone();
    assert_eq!(group[0]["primary_pins"], json!([pin(2)]), "{row}");
    let before = revision(&served);
    let (status, answer) = patched(
        &served,
        "catalog",
        &json!({"member": member, "group": group}),
        Some(&tag),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(revision(&served), before, "{answer}");
    let mut edited = member.clone();
    edited["query_from"] = json!(["10.9.0.0/16"]);
    let (status, answer) =
        patched(&served, "catalog", &json!({"member": edited}), Some(&tag)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let file = file_of(&served, "catalog");
    assert!(
        file.contains("tls://ns1.partner.example (192.0.2.70)"),
        "{file}"
    );
    assert!(file.contains("10.9.0.0/16"), "{file}");
}

/// A table sent whole that leaves out its `primary_pins` or its encrypted `primaries`
/// is refused at its place, and so is a plain list sent in place of an encrypted one, where the
/// body does not take out both keys with `null`. The control: on a table over TLS that the
/// chain checks and holds neither key, the plain list with both keys as `null` is taken with the
/// strong tag, and with no tag it is `428`, because the members of no profile go to plain DNS.
/// Breaks: `PROTECTED` without `primary_pins`; a plain list taken in place of an encrypted one.
#[tokio::test]
async fn a_table_that_drops_its_channel_is_refused() {
    let served = served(CHAIN);
    let (tag, row) = read(&served, "catalog").await;
    let group = row["catalog"]["group"].clone();
    let mut no_pins = group.clone();
    no_pins[0].as_object_mut().unwrap().remove("primary_pins");
    let mut no_list = group.clone();
    no_list[0].as_object_mut().unwrap().remove("primaries");
    no_list[0].as_object_mut().unwrap().remove("primary_pins");
    for (body, at) in [
        (json!({"group": no_pins}), "group[0].primary_pins"),
        (json!({"group": no_list}), "group[0].primaries"),
        (
            json!({"member": {"min_refresh": 900, "primaries": ["192.0.2.70"]}}),
            "member.primaries",
        ),
    ] {
        let before = revision(&served);
        let (status, answer) = patched(&served, "catalog", &body, Some(&tag)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(answer["setting"], at, "{body}: {answer}");
        assert_eq!(revision(&served), before);
    }
    // The control on a catalog whose one table over TLS is `[member]`, so the plain list breaks no
    // rule of one transport.
    let alone = format!(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n\
         [member]\nmin_refresh = 900\n{CHAIN}"
    );
    let served = served_with(Role::Operator, &[("catalog", &alone)]);
    let (tag, _) = read(&served, "catalog").await;
    // The plain list on this catalog, where no other rule refuses a plain `[member]`: the plain list with no
    // `null` of the two keys is refused at `member.primaries`.
    let bare = json!({"member": {"min_refresh": 900, "primaries": ["192.0.2.70"]}});
    let before = revision(&served);
    let (status, answer) = patched(&served, "catalog", &bare, Some(&tag)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["setting"], "member.primaries", "{answer}");
    assert_eq!(revision(&served), before);
    let to_plain = json!({"member": {
        "min_refresh": 900,
        "primaries": ["192.0.2.70"],
        "primary_pins": null,
        "primary_client_certificate": null,
    }});
    let (status, answer) = patched(&served, "catalog", &to_plain, None).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{answer}");
    assert_eq!(answer["type"], "/problems/channel-downgrade", "{answer}");
    let (status, answer) = patched(&served, "catalog", &to_plain, Some(&tag)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let file = file_of(&served, "catalog");
    assert!(file.contains("primaries = [\"192.0.2.70\"]"), "{file}");
}

/// A member that takes its channel from the profile `fast`, sent its row back,
/// spends no revision with no key: the three keys as the read shows them, then `primary_pins`
/// left out, as `null`, and `primary_client_certificate` as `false`. The same URLs with new pins
/// write a list of the member's own with those pins, never pins with no list. After a row sent
/// back, a rotation of the pins of the profile reaches the member. Breaks: the echo of
/// `primaries` alone; the drop key by key.
#[tokio::test]
async fn a_member_row_sent_back_keeps_the_channel_of_its_profile() {
    let served = served(CHAIN);
    let (_, row) = read(&served, "shop").await;
    let secondary = row["secondary"].clone();
    assert_eq!(
        secondary["primaries"],
        json!(["tls://ns1.partner.example (192.0.2.71)"]),
        "{row}"
    );
    assert_eq!(secondary["primary_pins"], json!([pin(2)]), "{row}");
    let primaries = secondary["primaries"].clone();
    let before = revision(&served);
    for body in [
        json!({"primaries": primaries, "primary_pins": secondary["primary_pins"],
               "primary_client_certificate": false}),
        json!({"primaries": primaries}),
        json!({"primaries": primaries, "primary_pins": null}),
    ] {
        let (status, answer) = patched(&served, "shop", &body, None).await;
        assert_eq!(status, StatusCode::OK, "{body}: {answer}");
        assert_eq!(revision(&served), before, "{body}");
        assert!(!file_of(&served, "shop").contains("primaries"));
    }
    let (_, catalog_row) = read(&served, "catalog").await;
    let mut group = catalog_row["catalog"]["group"].clone();
    group[0]["primary_pins"] = json!([pin(2), pin(3)]);
    let (status, answer) = patched(&served, "catalog", &json!({"group": group}), None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (_, row) = read(&served, "shop").await;
    assert_eq!(
        row["secondary"]["primary_pins"],
        json!([pin(2), pin(3)]),
        "{row}"
    );
    // The member stays on its profile after the rotation: its own file writes no primaries.
    assert!(!file_of(&served, "shop").contains("primaries"));
    let body = json!({"primaries": primaries, "primary_pins": [pin(4)]});
    let (status, answer) = patched(&served, "shop", &body, None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let file = file_of(&served, "shop");
    assert!(
        file.contains("primaries = [") && file.contains(&pin(4)),
        "{file}"
    );
}

/// A member that leaves the pinned list of its profile for a list of its own names pins of
/// its own, else the change is refused at the member's file and nothing is recorded. The body names
/// a setting of transfers over TLS, so the answer keeps its fixed words with no setting. Break: the refusal
/// left out, so the member takes a list that the chain checks with no tag.
#[tokio::test]
async fn a_member_that_leaves_pinned_primaries_names_its_pins() {
    let served = served(CHAIN);
    let before = revision(&served);
    for body in [
        json!({"primaries": ["tls://ns2.partner.example (192.0.2.72)"]}),
        json!({"primaries": ["tls://ns2.partner.example (192.0.2.72)"], "primary_pins": null}),
    ] {
        let (status, answer) = patched(&served, "shop", &body, None).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(
            answer["type"], "/problems/invalid-configuration",
            "{answer}"
        );
        let file = answer["file"].as_str().unwrap_or_default();
        assert!(file.ends_with("zones/shop/zone.toml"), "{answer}");
        assert_eq!(revision(&served), before);
    }
}

/// A member that takes TLS checked by the chain from `[member]`, sent its inherited URLs with an
/// empty `primary_pins`, is refused with `422` in the `PATCH` and in its check: an empty list names
/// no pin, so it is no echo of the pins in force, and the check of the file refuses it. The other
/// setting of the same body does not land. Break: an empty list taken as the pins in force, which
/// drops the three keys and lets `min_refresh` land.
#[tokio::test]
async fn an_empty_pin_list_is_no_echo() {
    let lone = SHOP
        .replace("member_groups = [\"fast\"]\n", "")
        .replace("shop", "lone");
    let served = served_with(
        Role::Operator,
        &[("catalog", &catalog(CHAIN)), ("lone", &lone)],
    );
    let (_, row) = read(&served, "lone").await;
    let primaries = row["secondary"]["primaries"].clone();
    assert_eq!(
        primaries,
        json!(["tls://ns1.partner.example (192.0.2.70)"]),
        "{row}"
    );
    let body = json!({"primaries": primaries, "primary_pins": [], "min_refresh": 600});
    let before = revision(&served);
    let (status, answer) = patched(&served, "lone", &body, None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let check = request("POST", "/api/zones/lone/check", &body.to_string(), None);
    let (status, _, text) = call(&served.router(), check).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert_eq!(revision(&served), before);
    assert!(!file_of(&served, "lone").contains("min_refresh"));
}

/// A member with pinned TLS primaries and a client certificate of its own goes back to its profile
/// by one `PATCH` that sends `null` for the three settings. The profile is checked by the chain, a
/// weaker check than the pins, so with no tag the answer is `428` and nothing is recorded. With the
/// tag of the read, the three keys leave the file, the other settings of the member stay, and the
/// read shows the list of the profile with no pin and no certificate. Break: a `null` that leaves
/// its key in the file.
#[tokio::test]
async fn a_member_with_its_own_tls_primaries_goes_back_to_its_profile() {
    let profile = "tls://ns3.partner.example (192.0.2.73)";
    let catalog = format!(
        "{}[[group]]\nname = \"web\"\nprimaries = [\"{profile}\"]\n",
        catalog(CHAIN)
    );
    let own = format!(
        "{}min_refresh = 600\nprimaries = [\"tls://ns2.partner.example (192.0.2.72)\"]\n\
         primary_pins = [\"{}\"]\nprimary_client_certificate = true\n",
        SHOP.replace("fast", "web"),
        pin(4)
    );
    let served = served_with(Role::Operator, &[("catalog", &catalog), ("shop", &own)]);
    let (tag, row) = read(&served, "shop").await;
    let secondary = &row["secondary"];
    assert_eq!(
        secondary["primaries"],
        json!(["tls://ns2.partner.example (192.0.2.72)"]),
        "{row}"
    );
    assert_eq!(secondary["primary_pins"], json!([pin(4)]), "{row}");
    assert_eq!(secondary["primary_client_certificate"], true, "{row}");

    let back = json!({
        "primaries": null,
        "primary_pins": null,
        "primary_client_certificate": null,
    });
    let before = revision(&served);
    let (status, answer) = patched(&served, "shop", &back, None).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{answer}");
    assert_eq!(answer["type"], "/problems/channel-downgrade", "{answer}");
    assert_eq!(revision(&served), before);
    assert_eq!(file_of(&served, "shop"), own);

    let (status, answer) = patched(&served, "shop", &back, Some(&tag)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(revision(&served), before + 1, "{answer}");
    let file = file_of(&served, "shop");
    for key in ["primaries", "primary_pins", "primary_client_certificate"] {
        assert!(!file.contains(key), "{key} is in {file}");
    }
    assert!(file.contains("member_groups = [\"web\"]"), "{file}");
    assert!(file.contains("min_refresh = 600"), "{file}");
    let (_, row) = read(&served, "shop").await;
    let secondary = &row["secondary"];
    assert_eq!(secondary["primaries"], json!([profile]), "{row}");
    assert_eq!(secondary["primary_pins"], Value::Null, "{row}");
    assert_eq!(secondary["primary_client_certificate"], false, "{row}");
}
