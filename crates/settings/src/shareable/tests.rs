//! The tests of the settings that go out: the row of each key, the value of each rule, and that no
//! text of a file comes out.

use serde_json::json;

use super::entry_rows::{BLOCKING, CLIENTS, ZONE};
use super::rows::{NODE, SERVER, SIGN_IN, row};
use super::*;
use crate::rules::Limit;

fn shown_node(text: &str) -> serde_json::Value {
    let table = node_settings(text, &mut StandIns::default()).expect("the text passes its check");
    serde_json::to_value(table).unwrap()
}

fn shown_server(text: &str) -> serde_json::Value {
    let table = server_settings(text, &mut StandIns::default()).expect("the text passes its check");
    serde_json::to_value(table).unwrap()
}

/// The keys that the reader of a raw type takes, by its own list and not by the schema, which can
/// leave a key out. The type is a struct, so a type that takes any key fails here.
fn keys_of<T: serde::de::DeserializeOwned>() -> &'static [&'static str] {
    struct Keys(Option<&'static [&'static str]>);
    impl<'de> serde::Deserializer<'de> for &mut Keys {
        type Error = serde::de::value::Error;

        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            _: V,
        ) -> Result<V::Value, Self::Error> {
            Err(serde::de::Error::custom("no struct"))
        }

        fn deserialize_struct<V: serde::de::Visitor<'de>>(
            self,
            _: &'static str,
            keys: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Self::Error> {
            self.0 = Some(keys);
            Err(serde::de::Error::custom("the keys are read"))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
            option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier
            ignored_any
        }
    }
    let mut keys = Keys(None);
    let _ = T::deserialize(&mut keys);
    keys.0
        .expect("a raw type is a struct with a list of its keys")
}

/// The schema of each key of a raw type, as text.
fn schemas_of<T: utoipa::PartialSchema>() -> serde_json::Map<String, serde_json::Value> {
    let schema = serde_json::to_value(T::schema()).unwrap();
    schema["properties"]
        .as_object()
        .expect("a raw type is an object")
        .clone()
}

fn table_rows(rows: &[Row], key: &str) -> &'static [Row] {
    let row = rows.iter().find(|row| row.key == key);
    match row.expect("the table has a row").rule {
        Rule::Table(rows) => rows,
        rule => panic!("{key} is a table, and its rule is {rule:?}"),
    }
}

/// What is wrong with the rows of the table `table`, whose raw type is `T`. Each key has one row
/// and each row has a key. A rule that shows more than its key can say needs the type for it: a
/// value as it is belongs to a number or a boolean, and rows of a table to a table with keys. A
/// rule that hides more is right for each type.
fn faults_of<T: serde::de::DeserializeOwned + utoipa::PartialSchema>(
    table: &str,
    rows: &[Row],
) -> Vec<String> {
    let keys = keys_of::<T>();
    let schemas = schemas_of::<T>();
    let mut faults = Vec::new();
    for key in keys {
        let found = rows.iter().filter(|row| row.key == *key).count();
        if found != 1 {
            faults.push(format!(
                "{table}: {key} has {found} rows in crates/settings/src/shareable/rows.rs. Decide \
                 how its value goes into a bug report, and use `Rule::Out` where you are not sure"
            ));
        }
    }
    for row in rows {
        if !keys.contains(&row.key) {
            faults.push(format!(
                "{table}: {} is no setting, so its row goes",
                row.key
            ));
        }
        let schema = schemas
            .get(row.key)
            .map_or_else(String::new, ToString::to_string);
        let fits = match row.rule {
            Rule::Value => {
                !schema.contains("\"string\"")
                    && (schema.contains("\"integer\"") || schema.contains("\"boolean\""))
            }
            Rule::Table(inner) => schema.contains("$ref") && !inner.is_empty(),
            _ => true,
        };
        if !fits {
            faults.push(format!(
                "{table}: {} has the rule {:?} and the schema {schema}",
                row.key, row.rule
            ));
        }
    }
    faults
}

/// The rows of one table as they are held to its raw type.
struct Checked {
    /// The file and the keys that lead to the table, such as `server.toml.zones.transfer`.
    path: &'static str,
    rows: &'static [Row],
    /// The name of the raw type, as the schema of a table that holds it refers to it.
    name: String,
    schemas: serde_json::Map<String, serde_json::Value>,
    faults: Vec<String>,
}

fn checked<T: serde::de::DeserializeOwned + utoipa::ToSchema>(
    path: &'static str,
    rows: &'static [Row],
) -> Checked {
    Checked {
        path,
        rows,
        name: T::name().into_owned(),
        schemas: schemas_of::<T>(),
        faults: faults_of::<T>(path, rows),
    }
}

/// What is wrong with the tables of `files`: the faults of each one, a table at a path that no
/// entry of `checked` holds, and an entry whose rows or whose raw type are not those of its path.
fn faults_in(files: &[(&str, &'static [Row])], checked: &[Checked]) -> Vec<String> {
    let keys = |rows: &[Row]| -> Vec<&str> { rows.iter().map(|row| row.key).collect() };
    let mut faults: Vec<String> = checked
        .iter()
        .flat_map(|table| table.faults.clone())
        .collect();
    let mut tables: Vec<(String, &'static [Row], Option<String>)> = files
        .iter()
        .map(|(path, rows)| ((*path).to_owned(), *rows, None))
        .collect();
    while let Some((path, rows, schema)) = tables.pop() {
        let Some(held) = checked.iter().find(|held| held.path == path) else {
            faults.push(format!(
                "no entry of this test holds {path} to its raw type"
            ));
            continue;
        };
        if keys(held.rows) != keys(rows) {
            faults.push(format!(
                "the entry of {path} holds the rows of another table"
            ));
        }
        let named = format!("/{}\"", held.name);
        if schema.is_some_and(|schema| !schema.contains(&named)) {
            faults.push(format!("{} is not the raw type of {path}", held.name));
        }
        for row in rows {
            if let Rule::Table(inner) = row.rule {
                let schema = held.schemas.get(row.key).map(ToString::to_string);
                let path = format!("{path}.{}", row.key);
                tables.push((path, inner, Some(schema.unwrap_or_default())));
            }
        }
    }
    faults
}

/// Every setting of the two files has a row, in each table in them, and each row has a setting.
/// Breaks: a row deleted, a row of a key that is gone, `Rule::Value` on a text, the rows of an inner
/// table emptied, a table with the rows of another one.
#[test]
fn every_setting_has_one_row() {
    let zones = table_rows(SERVER, "zones");
    let transfer = table_rows(zones, "transfer");
    let faults = faults_in(
        &[
            ("node.toml", NODE),
            ("server.toml", SERVER),
            ("sign-in.toml", SIGN_IN),
        ],
        &[
            checked::<raw::Node>("node.toml", NODE),
            checked::<raw::Server>("server.toml", SERVER),
            checked::<raw::Forward>("server.toml.forward", table_rows(SERVER, "forward")),
            checked::<raw::NegativeTrustAnchor>(
                "server.toml.negative_trust_anchor",
                table_rows(SERVER, "negative_trust_anchor"),
            ),
            checked::<raw::ZoneDefaults>("server.toml.zones", zones),
            checked::<raw::SignIn>("sign-in.toml", SIGN_IN),
            checked::<raw::Oidc>("sign-in.toml.oidc", table_rows(SIGN_IN, "oidc")),
            checked::<raw::Audit>("server.toml.audit", table_rows(SERVER, "audit")),
            checked::<raw::ZoneTransfer>("server.toml.zones.transfer", transfer),
            checked::<raw::TransferAllow>(
                "server.toml.zones.transfer.allow",
                table_rows(transfer, "allow"),
            ),
        ],
    );
    assert!(faults.is_empty(), "{faults:#?}");
}

/// As [`every_setting_has_one_row`], for the files of entries and each table in them. The entries of
/// a list under [`Rule::Count`] have no rows, because a count shows nothing of them.
#[test]
fn every_key_of_an_entry_has_one_row() {
    let member = table_rows(ZONE, "member");
    let group = table_rows(ZONE, "group");
    let update = table_rows(ZONE, "update");
    let rules = |rows: &[Row]| table_rows(table_rows(rows, "transfer"), "allow");
    let faults = faults_in(
        &[
            ("blocking.toml", BLOCKING),
            ("clients.toml", CLIENTS),
            ("zone.toml", ZONE),
        ],
        &[
            checked::<raw::Blocking>("blocking.toml", BLOCKING),
            checked::<raw::Source>("blocking.toml.source", table_rows(BLOCKING, "source")),
            checked::<raw::Clients>("clients.toml", CLIENTS),
            checked::<raw::Client>("clients.toml.client", table_rows(CLIENTS, "client")),
            checked::<raw::Group>("clients.toml.group", table_rows(CLIENTS, "group")),
            checked::<raw::Zone>("zone.toml", ZONE),
            checked::<raw::ZoneTransfer>("zone.toml.transfer", table_rows(ZONE, "transfer")),
            checked::<raw::TransferAllow>("zone.toml.transfer.allow", rules(ZONE)),
            checked::<raw::MemberSettings>("zone.toml.member", member),
            checked::<raw::ZoneTransfer>(
                "zone.toml.member.transfer",
                table_rows(member, "transfer"),
            ),
            checked::<raw::TransferAllow>("zone.toml.member.transfer.allow", rules(member)),
            checked::<raw::MemberSettings>("zone.toml.group", group),
            checked::<raw::ZoneTransfer>("zone.toml.group.transfer", table_rows(group, "transfer")),
            checked::<raw::TransferAllow>("zone.toml.group.transfer.allow", rules(group)),
            checked::<raw::ZoneSigning>("zone.toml.signing", table_rows(ZONE, "signing")),
            checked::<raw::ZoneUpdate>("zone.toml.update", update),
            checked::<raw::UpdateAllow>("zone.toml.update.allow", table_rows(update, "allow")),
            checked::<raw::UpdateAging>("zone.toml.update.aging", table_rows(update, "aging")),
            checked::<raw::UpdateForward>(
                "zone.toml.update.forward",
                table_rows(update, "forward"),
            ),
        ],
    );
    assert!(faults.is_empty(), "{faults:#?}");
}

/// A table is held to the raw type of its own key. A new table that takes the rows of another one
/// has a fault, whether the test has no entry for it, an entry of the other type, or one of its own
/// type. Break: the tables compared by their rows alone.
#[test]
fn a_table_with_the_rows_of_another_one_has_a_fault() {
    #[derive(serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
    struct PlantedFile {
        one: Option<PlantedOne>,
        two: Option<PlantedTwo>,
    }
    #[derive(serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
    struct PlantedOne {
        key: Option<u32>,
    }
    #[derive(serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
    struct PlantedTwo {
        secret: Option<String>,
    }
    const ONE: &[Row] = &[row("key", Rule::Value)];
    const TWO: &[Row] = &[row("secret", Rule::Out)];
    const REUSED: &[Row] = &[row("one", Rule::Table(ONE)), row("two", Rule::Table(ONE))];
    const RIGHT: &[Row] = &[row("one", Rule::Table(ONE)), row("two", Rule::Table(TWO))];
    let faults = |rows: &'static [Row], two: Option<Checked>| {
        let mut held = vec![
            checked::<PlantedFile>("file", rows),
            checked::<PlantedOne>("file.one", ONE),
        ];
        held.extend(two);
        faults_in(&[("file", rows)], &held)
    };
    let right = checked::<PlantedTwo>("file.two", TWO);
    assert_eq!(faults(RIGHT, Some(right)), Vec::<String>::new());
    let missing = faults(REUSED, None);
    assert!(
        matches!(missing.as_slice(), [fault] if fault.contains("holds file.two")),
        "{missing:?}"
    );
    let other = faults(REUSED, Some(checked::<PlantedOne>("file.two", ONE)));
    assert!(
        matches!(other.as_slice(), [fault] if fault.contains("not the raw type of file.two")),
        "{other:?}"
    );
    let own = faults(REUSED, Some(checked::<PlantedTwo>("file.two", ONE)));
    assert!(
        own.iter().any(|fault| fault.contains("secret has 0 rows")),
        "{own:?}"
    );
}

/// The check of the rows sees a key that the schema leaves out, and takes a rule that hides a value
/// for a key of each type. Break: the keys read from the schema, or `Rule::Value` asked for each
/// number.
#[test]
fn the_check_of_the_rows_reads_the_keys_and_not_the_schema() {
    #[derive(serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
    #[serde(deny_unknown_fields)]
    struct Planted {
        number: Option<u32>,
        #[schema(ignore)]
        hidden: Option<u32>,
        text: Option<String>,
        table: Option<Inner>,
    }
    #[derive(serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
    struct Inner {
        key: Option<u32>,
    }
    const INNER: &[Row] = &[row("key", Rule::Value)];
    let faults = |rules: [(&'static str, Rule); 4]| {
        faults_of::<Planted>("planted", &rules.map(|(key, rule)| row(key, rule)))
    };
    let hides = |rule| {
        [
            ("number", rule),
            ("hidden", rule),
            ("text", rule),
            ("table", rule),
        ]
    };
    for rule in [Rule::Out, Rule::Set, Rule::Count] {
        assert_eq!(faults(hides(rule)), Vec::<String>::new());
    }
    let mut shown = hides(Rule::Out);
    shown[0].1 = Rule::Value;
    shown[3].1 = Rule::Table(INNER);
    assert_eq!(faults(shown), Vec::<String>::new());
    for (at, rule) in [
        (1, Rule::Value),
        (2, Rule::Value),
        (3, Rule::Value),
        (0, Rule::Table(INNER)),
        (3, Rule::Table(&[])),
    ] {
        let mut wrong = hides(Rule::Out);
        wrong[at].1 = rule;
        assert_eq!(faults(wrong).len(), 1, "{at} {rule:?}");
    }
    let rows = [
        row("number", Rule::Out),
        row("text", Rule::Out),
        row("table", Rule::Out),
    ];
    let missing = faults_of::<Planted>("planted", &rows);
    assert!(
        matches!(missing.as_slice(), [fault] if fault.contains("hidden has 0 rows")),
        "{missing:?}"
    );
}

/// The words of a row are the closed words of its setting, so a new word of a setting does not go
/// out as `other`. Breaks: a word dropped from a row, `Rule::Set` in place of the words.
#[test]
fn the_words_of_a_row_are_those_of_its_setting() {
    let mut compared = 0;
    let zones = table_rows(SERVER, "zones");
    let settings = Node::RULES
        .iter()
        .map(|rule| (NODE, rule.setting, rule))
        .chain(
            Server::RULES
                .iter()
                .map(|rule| (SERVER, rule.setting, rule)),
        )
        .chain(crate::zone_defaults::RULES.iter().map(|rule| {
            let key = rule.setting.strip_prefix("zones.").expect("a key of zones");
            (zones, key, rule)
        }))
        .chain(crate::sign_in::OIDC_RULES.iter().map(|rule| {
            let key = rule.setting.strip_prefix("oidc.").expect("a key of oidc");
            (table_rows(SIGN_IN, "oidc"), key, rule)
        }))
        .chain(raw_rules(BLOCKING, crate::Blocking::RULES))
        .chain(raw_rules(
            table_rows(BLOCKING, "source"),
            raw::Source::RULES,
        ))
        .chain(raw_rules(table_rows(CLIENTS, "group"), raw::Group::RULES));
    for (rows, key, rule) in settings {
        let words = rule.limits.iter().find_map(|limit| match limit {
            Limit::Choices(words) | Limit::ItemChoices(words) => Some(*words),
            _ => None,
        });
        let Some(words) = words else { continue };
        let row = rows.iter().find(|row| row.key == key).expect("a row");
        let Rule::Word(shown) = row.rule else {
            panic!("{key} has closed words, and its rule is {:?}", row.rule);
        };
        assert_eq!(shown, words, "{key}");
        compared += 1;
    }
    assert!(compared >= 21, "{compared} settings with closed words");
}

fn raw_rules(
    rows: &'static [Row],
    rules: &'static [crate::rules::Rule],
) -> impl Iterator<Item = (&'static [Row], &'static str, &'static crate::rules::Rule)> {
    rules.iter().map(move |rule| (rows, rule.setting, rule))
}

/// The words of `zone.toml` are the words of its check, which has no rule for them. Break: a kind
/// of a zone dropped from its row.
#[test]
fn the_words_of_a_zone_are_those_of_its_check() {
    use crate::zones::{
        CATALOG, KIND, LOCAL_ROOT, SECONDARY, SECONDARY_CATALOG, STUB, ZonemdPolicy,
    };
    let kinds = [
        KIND,
        STUB,
        SECONDARY,
        CATALOG,
        LOCAL_ROOT,
        SECONDARY_CATALOG,
    ];
    let serial = crate::zone_defaults::RULES
        .iter()
        .find(|rule| rule.setting == "zones.serial")
        .and_then(|rule| match rule.limits {
            [Limit::Choices(words)] => Some(*words),
            _ => None,
        })
        .expect("the serial has closed words");
    let member = table_rows(ZONE, "member");
    let cases: [(&[Row], &str, &[&str]); 7] = [
        (ZONE, "kind", &kinds),
        (ZONE, "serial", serial),
        (ZONE, "zonemd", &ZonemdPolicy::WORDS),
        (ZONE, "dnssec", &tadoru_core::Dnssec::WORDS),
        (member, "dnssec", &tadoru_core::Dnssec::WORDS),
        (member, "serial", serial),
        (member, "zonemd", &ZonemdPolicy::WORDS),
    ];
    for (rows, key, words) in cases {
        let row = rows.iter().find(|row| row.key == key).expect("a row");
        assert!(
            matches!(row.rule, Rule::Word(shown) if shown == words),
            "{key}: {row:?}"
        );
    }
}

/// The default files go out with every value that says how the server runs, and the ranges that are
/// the same on every network.
#[test]
fn the_defaults_go_out_as_they_are() {
    let node = shown_node("");
    assert_eq!(node["listen"], json!(["127.0.0.1:5300"]));
    assert_eq!(node["metrics_listen"], json!("127.0.0.1:9153"));
    assert_eq!(node["http_path"], json!("/dns-query"));
    assert_eq!(node["api_client_header"], json!("X-Forwarded-For"));
    assert_eq!(node["acme_directory"], json!("letsencrypt"));
    assert_eq!(node["outbound_proxy"], json!("off"));
    assert_eq!(node["name"], json!("not set"));
    assert_eq!(node["tls_private_key_file"], json!("not set"));
    assert_eq!(node["udp_receive_buffer_kib"], json!(null));
    assert_eq!(node.get("unlisted"), None);
    assert_eq!(node.as_object().unwrap().len(), NODE.len());
    let ranges = node["allow_recursion"].as_array().unwrap();
    assert!(ranges.contains(&json!("192.168.0.0/16")), "{ranges:?}");
    assert!(!node.to_string().contains("other"), "{node}");

    let server = shown_server("");
    assert_eq!(server["resolution"], json!("forward"));
    assert_eq!(server["rate_prefix"], json!("24/56"));
    assert_eq!(server["ecs_send"], json!("off"));
    assert_eq!(server["zones"]["responsible"], json!("hostmaster"));
    assert_eq!(server["zones"]["name_server"], json!(null));
    assert_eq!(server["root_hints"], json!(null));
    assert_eq!(server.get("unlisted"), None);
    assert_eq!(server.as_object().unwrap().len(), SERVER.len());
    assert!(!server.to_string().contains("other"), "{server}");
}

/// A setting that takes the value of another one shows the value in use. Break: the three left out.
#[test]
fn a_setting_that_takes_another_one_shows_the_value_in_use() {
    let server = shown_server(
        "upstream_timeout_ms = 1500\nmax_retries = 4\nrate_queries_per_minute = 777\n",
    );
    assert_eq!(server["forwarder_timeout_ms"], json!(1500));
    assert_eq!(server["forwarder_retries"], json!(4));
    assert_eq!(server["rate_udp_queries_per_minute"], json!(777));
    let own = shown_server("max_retries = 4\nforwarder_retries = 1\n");
    assert_eq!(own["forwarder_retries"], json!(1));
}

/// A `node.toml` where each text that a person writes is one of its own: what goes out of it is
/// written here by hand, and none of those texts is in it. Breaks: a path or the user of the proxy
/// as it is, an address with no stand-in.
#[test]
fn a_node_file_goes_out_with_stand_ins() {
    let text = r#"
name = "marker-node"
listen = ["192.168.7.2:53", "[2001:db8:7::2]:53", "192.168.7.3:53"]
tls_listen = ["192.168.7.2:853"]
https_listen = ["192.168.7.2:443"]
tls_pkcs12_file = "/etc/marker/key.p12"
tls_server_name = "dns.marker.example"
acme_directory = "letsencrypt-staging"
acme_contact = ["mailto:marker@marker.example"]
http_path = "/marker-path"
http_client_header = "X-Marker"
allow_recursion = ["192.168.7.0/24", "!192.168.7.9", "10.0.0.0/8"]
metrics_listen = ""
exclude_ports = [4500, "8000-8100"]
outbound_proxy = "socks5://192.168.7.9:9050"
outbound_proxy_user = "marker-user"
outbound_proxy_bypass = ["marker.example", "192.168.7.0/24"]
clock_synchronized_file = "/run/marker"
"#;
    let node = shown_node(text);
    let expected = [
        ("name", json!("set")),
        (
            "listen",
            json!(["private4-1:53", "public6-1:53", "private4-2:53"]),
        ),
        ("tls_listen", json!(["private4-1:853"])),
        ("tls_pkcs12_file", json!("set")),
        ("tls_server_name", json!("host-1")),
        ("acme_directory", json!("letsencrypt-staging")),
        ("acme_contact", json!(1)),
        ("http_path", json!("other")),
        ("http_client_header", json!("other")),
        (
            "allow_recursion",
            json!(["private4-3/24", "!private4-4", "10.0.0.0/8"]),
        ),
        ("metrics_listen", json!("off")),
        ("exclude_ports", json!(2)),
        ("outbound_proxy", json!("socks5://private4-4:9050")),
        ("outbound_proxy_user", json!("set")),
        ("outbound_proxy_bypass", json!(["host-2", "private4-3/24"])),
        ("clock_synchronized_file", json!("other")),
    ];
    for (key, value) in expected {
        assert_eq!(node[key], value, "{key}");
    }
    assert_no_marker(&node);
}

/// The same for `server.toml` and each table in it. Breaks: the host, the path or the user of a URL
/// kept, a note kept, the name of a key kept.
#[test]
fn a_server_file_goes_out_with_stand_ins() {
    let text = r#"
forwarders = [
    "https://dns.marker.example/marker-account (198.51.100.7, 2001:db8:7::7)",
    "tls://dns.marker.example (198.51.100.7)",
    "h3://DNS.marker.example/marker(192.0.2.1) (198.51.100.7)",
]
ecs_send = "24/56"
ecs_exclude = ["marker.example"]
rebind_allow = ["nas.marker.example"]
rebind_inside = ["2001:db8:7::/56"]

[[forward]]
suffix = "marker.lan"
to = ["192.168.7.1", "tcp://192.168.7.1:5353"]
dnssec = "insecure"
note = "marker note"

[[negative_trust_anchor]]
suffix = "Marker.example"
until = 2026-10-01T18:00:00Z
note = "marker note"

[zones]
name_server = "ns1.marker.example"
responsible = "marker"
notify = ["192.168.7.53"]
notify_key = "notify.marker.example"

[[zones.transfer.allow]]
from = ["192.168.7.53"]
key = ["notify.marker.example.", "second.marker.example"]
client_certificate = ["mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="]
"#;
    let server = shown_server(text);
    let expected = [
        (
            "forwarders",
            json!([
                "https://host-1 (public4-1, public6-1)",
                "tls://host-1 (public4-1)",
                "h3://host-1 (public4-1)"
            ]),
        ),
        ("ecs_send", json!("24/56")),
        ("ecs_exclude", json!(["zone-1"])),
        ("rebind_allow", json!(["host-2"])),
        ("rebind_inside", json!(["public6-2/56"])),
        (
            "forward",
            json!([{
                "suffix": "zone-2",
                "to": ["private4-1:53", "tcp://private4-1:5353"],
                "dnssec": "insecure",
                "rebind_protection": true,
            }]),
        ),
        (
            "negative_trust_anchor",
            json!([{"suffix": "zone-1", "until": "set", "probe": true}]),
        ),
    ];
    for (key, value) in expected {
        assert_eq!(server[key], value, "{key}");
    }
    let zones = &server["zones"];
    assert_eq!(zones["name_server"], json!("host-3"));
    assert_eq!(zones["responsible"], json!("other"));
    assert_eq!(zones["notify"], json!(["private4-2:53"]));
    assert_eq!(zones["notify_key"], json!("key-1"));
    assert_eq!(
        zones["transfer"],
        json!({"allow": [{
            "from": ["private4-2"],
            "key": ["key-1", "key-2"],
            "encrypted": false,
            "client_certificate": 1,
        }]})
    );
    assert_no_marker(&server);
}

/// No text of the two files above is in `shown`, in any case.
fn assert_no_marker(shown: &serde_json::Value) {
    let shown = shown.to_string().to_ascii_lowercase();
    for marker in ["marker", "192.168.7", "2001:db8", "198.51.100", "mn2v8w1b"] {
        assert!(!shown.contains(marker), "{marker} is in {shown}");
    }
}

/// A URL shows its scheme, its host and its port alone. The checks of today refuse a user in most
/// settings, so this asks the place itself. Breaks: the user kept in place of the host, the first
/// `@` read in place of the last, the path kept.
#[test]
fn a_url_shows_no_user_and_no_path() {
    let cases = [
        (
            "https://marker:secret@dns.example:8443/marker?token=marker#marker",
            "https://host-1:8443",
        ),
        (
            "socks5://marker@home@192.0.2.1:1080",
            "socks5://public4-1:1080",
        ),
        ("http://marker (x@192.0.2.1:3128", "http://public4-1:3128"),
        ("https://dns.example?marker@other.example", "https://host-1"),
        ("marker://[2001:db8::1]", "other://public6-1"),
    ];
    for (text, shown) in cases {
        let place = super::place::SharedPlace::of(text, &mut StandIns::default());
        assert_eq!(place.expect("a URL").to_string(), shown, "{text}");
    }
}

/// Parentheses at the end of a URL are a part of it, and only a forwarder names addresses there. So
/// the path, the query and the fragment of another URL change nothing of what goes out, and use up
/// no stand-in. Break: the list of addresses read from each URL.
#[test]
fn the_end_of_a_url_changes_nothing() {
    for end in [
        "",
        "/feed",
        "/feed(192.168.7.1)",
        "/?token=(127.0.0.1)",
        "#(192.168.7.1)",
    ] {
        let mut stand_ins = StandIns::default();
        let text = format!("https://lists.example{end}");
        let shown = shared_text(Rule::Place, &text, &mut stand_ins).expect("a URL");
        let shown = serde_json::to_value(shown).unwrap();
        assert_eq!(shown, json!("https://host-1"), "{text}");
        let next = SharedAddress::of("192.168.7.9", &mut stand_ins).unwrap();
        assert_eq!(next.to_string(), "private4-1", "{text}");
    }
    let forwarder = "https://dns.example/q (192.168.7.1)";
    let shown = shared_text(Rule::Forwarder, forwarder, &mut StandIns::default());
    assert_eq!(
        serde_json::to_value(shown).unwrap(),
        json!("https://host-1 (private4-1)")
    );
}

/// The texts `texts`, each as the address that goes out, with one value of stand-ins.
fn addresses(texts: &[&str]) -> Vec<String> {
    let mut stand_ins = StandIns::default();
    let shown = texts
        .iter()
        .map(|text| {
            SharedAddress::of(text, &mut stand_ins)
                .expect(text)
                .to_string()
        })
        .collect();
    let debug = format!("{stand_ins:?}");
    assert!(!debug.contains("eth") && !debug.contains("%7"), "{debug}");
    shown
}

/// A range has a stand-in of its own, whatever comes first, so a range says nothing of an address
/// that starts it, and each has the label of its own class. A range of one address is that address.
/// Break: the stand-in kept by the first address alone.
#[test]
fn a_range_and_its_first_address_have_two_stand_ins() {
    assert_eq!(
        addresses(&["10.0.0.0:5300", "10.0.0.0/7", "10.0.0.0/24", "10.0.0.0/32"]),
        [
            "private4-1:5300",
            "public4-1/7",
            "private4-2/24",
            "private4-1"
        ]
    );
    assert_eq!(
        addresses(&["10.0.0.0/24", "10.0.0.0/7", "10.0.0.0/25", "10.0.0.0"]),
        [
            "private4-1/24",
            "public4-1/7",
            "private4-2/25",
            "private4-3"
        ]
    );
    assert_eq!(
        addresses(&["2001:db8::/32", "2001:db8::", "2001:db8::/128"]),
        ["public6-1/32", "public6-2", "public6-2"]
    );
}

/// A device keeps its name as it is, so two names that differ in case are two devices, and so are
/// two numbers of a link. Breaks: the name folded as a name of the DNS, the number left out.
#[test]
fn each_device_and_each_link_has_a_stand_in() {
    assert_eq!(
        addresses(&[
            "192.168.7.1:53@Eth0",
            "192.168.7.1:53@eth0",
            "192.168.7.1:53@eth0.",
            "192.168.7.1:53@Eth0",
        ]),
        [
            "private4-1:53@device-1",
            "private4-1:53@device-2",
            "private4-1:53@device-3",
            "private4-1:53@device-1",
        ]
    );
    assert_eq!(
        addresses(&[
            "[fe80::1%7]:53",
            "[fe80::1%8]:53",
            "fe80::1%7",
            "[fe80::1]:53"
        ]),
        [
            "linklocal6-1%device-1:53",
            "linklocal6-1%device-2:53",
            "linklocal6-1%device-1",
            "linklocal6-1:53",
        ]
    );
    let server = shown_server(
        "forwarders = [\"tcp://[::1%7]:5353\", \"tcp://[::1%8]:5353\", \
         \"tcp://[fe80::1%7]:5353\"]",
    );
    assert_eq!(
        server["forwarders"],
        json!([
            "tcp://[::1]%device-1:5353",
            "tcp://[::1]%device-2:5353",
            "tcp://linklocal6-1%device-1:5353",
        ])
    );
}

/// A listener names a device on Linux alone, so the whole file is read with one there alone.
#[cfg(target_os = "linux")]
#[test]
fn a_device_of_a_listener_has_a_stand_in() {
    let node = shown_node(
        "listen = [\"192.168.7.2:53@markerdev\", \"192.168.7.3:53@markerdev\", \
         \"[fe80::7%7]:53\"]",
    );
    assert_eq!(
        node["listen"],
        json!([
            "private4-1:53@device-1",
            "private4-2:53@device-1",
            "linklocal6-1%device-2:53"
        ])
    );
    assert_no_marker(&node);
}

/// An IPv4 address or range in the IPv6 form is the IPv4 one in each file, as the server sends to
/// it. Break: the text read as IPv6.
#[test]
fn an_ipv4_address_in_the_ipv6_form_is_ipv4() {
    let mut stand_ins = StandIns::default();
    let node = node_settings("listen = [\"192.168.7.2:53\"]", &mut stand_ins).unwrap();
    let server = server_settings(
        "forwarders = [\"tcp://[::ffff:192.168.7.2]:5353\", \"[::ffff:192.168.7.2]:54\"]",
        &mut stand_ins,
    )
    .unwrap();
    let node = serde_json::to_value(node).unwrap();
    let server = serde_json::to_value(server).unwrap();
    assert_eq!(node["listen"], json!(["private4-1:53"]));
    assert_eq!(
        server["forwarders"],
        json!(["tcp://private4-1:5353", "private4-1:54"])
    );
    // The number of a link goes with the IPv6 form, and uses up no stand-in of a device.
    let server = shown_server(
        "forwarders = [\"tcp://[::ffff:192.168.7.2%7]:5353\", \"tcp://192.168.7.2:5354\", \
         \"tcp://[fe80::1%8]:5353\"]",
    );
    assert_eq!(
        server["forwarders"],
        json!([
            "tcp://private4-1:5353",
            "tcp://private4-1:5354",
            "tcp://linklocal6-1%device-1:5353",
        ])
    );
    assert_eq!(
        addresses(&[
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]:53",
            "::ffff:10.0.0.0/104",
            "::ffff:192.168.7.0/120",
            "::fffe:0:0/95",
        ]),
        [
            "127.0.0.1",
            "127.0.0.1:53",
            "10.0.0.0/8",
            "private4-1/24",
            "public6-1/95",
        ]
    );
}

/// One value of stand-ins serves both files, so an address has one stand-in in the two.
#[test]
fn an_address_has_one_stand_in_in_both_files() {
    let mut stand_ins = StandIns::default();
    let node = node_settings("listen = [\"192.168.7.2:53\"]", &mut stand_ins).unwrap();
    let server = server_settings(
        "forwarders = [\"192.168.7.1\"]\nrebind_inside = [\"192.168.7.2\"]",
        &mut stand_ins,
    )
    .unwrap();
    let node = serde_json::to_value(node).unwrap();
    let server = serde_json::to_value(server).unwrap();
    assert_eq!(node["listen"], json!(["private4-1:53"]));
    assert_eq!(server["forwarders"], json!(["private4-2:53"]));
    assert_eq!(server["rebind_inside"], json!(["private4-1"]));
}

/// Each class of address has its label, from its first address to its last, and a range that
/// reaches outside a class is public. Break: the prefix length not read.
#[test]
fn the_label_of_an_address_says_what_it_is_for() {
    let cases = [
        ("10.255.255.255", "private4-1"),
        ("11.0.0.0", "public4-1"),
        ("172.16.0.1", "private4-1"),
        ("172.31.255.255", "private4-1"),
        ("172.32.0.0", "public4-1"),
        ("192.168.1.1", "private4-1"),
        ("100.64.0.1", "shared4-1"),
        ("169.254.1.1", "linklocal4-1"),
        ("127.0.0.53", "loopback4-1"),
        ("fe80::1", "linklocal6-1"),
        ("fd00::1", "private6-1"),
        ("2001:db8::1", "public6-1"),
        ("10.0.0.0/7", "public4-1/7"),
        ("10.0.0.0/9", "private4-1/9"),
        ("10.0.0.7/32", "private4-1"),
        ("127.0.0.1", "127.0.0.1"),
        ("[::1]:53", "[::1]:53"),
        ("0.0.0.0/0", "0.0.0.0/0"),
        ("!::/0", "!::/0"),
    ];
    for (text, expected) in cases {
        let shown = SharedAddress::of(text, &mut StandIns::default()).expect(text);
        assert_eq!(shown.to_string(), expected, "{text}");
    }
}

/// A setting with no row is counted, in the file and in each table of it, and neither its name nor
/// its value goes out. No file reaches this, because its check refuses a key that is no setting.
/// Break: the walk over the keys of the file.
#[test]
fn a_key_with_no_row_is_only_counted() {
    let table: toml::Table = toml::from_str(
        "hedge = true\nmarker-key = \"marker\"\n[zones]\nretry = 9\nmarker = 1\nmarker2 = 2\n",
    )
    .unwrap();
    let shown = shared_table(SERVER, &table, &mut StandIns::default());
    assert_eq!(shown.unlisted(), 1);
    let shown = serde_json::to_value(shown).unwrap();
    assert_eq!(shown["hedge"], json!(true));
    assert_eq!(shown["unlisted"], json!(1));
    assert_eq!(shown["zones"]["retry"], json!(9));
    assert_eq!(shown["zones"]["unlisted"], json!(2));
    assert_no_marker(&shown);
}

/// A file that its check refuses gives no value and no word of it. A key that is no setting refuses
/// the whole file, at the top and in a table.
#[test]
fn a_refused_file_gives_nothing() {
    for text in [
        "name = \"marker marker\"",
        "marker = 1",
        "listen = [",
        "listen = [\"marker\"]",
    ] {
        let refused = node_settings(text, &mut StandIns::default()).unwrap_err();
        assert!(!format!("{refused} {refused:?}").contains("marker"));
    }
    for text in ["hedge = true\nmarker = 1", "[zones]\nretry = 9\nmarker = 1"] {
        let refused = server_settings(text, &mut StandIns::default()).unwrap_err();
        assert!(!format!("{refused} {refused:?}").contains("marker"));
    }
}

/// The table of the stand-ins holds each value that it hides, so its debug text gives counts alone.
#[test]
fn the_debug_text_of_the_stand_ins_names_no_value() {
    let mut stand_ins = StandIns::default();
    stand_ins.name(Kind::Host, "marker.example");
    SharedAddress::of("192.168.7.1", &mut stand_ins).unwrap();
    assert_eq!(format!("{stand_ins:?}"), "StandIns { names: 1, ranges: 1 }");
}

/// The pieces that the texts of the next test are made of: parts of the forms that the rules read,
/// and texts that no output can hold.
const PIECES: [&str; 29] = [
    "marker",
    "Ж",
    "marker.example",
    "192.168.7.9",
    "2001:db8:7::9",
    "10.0.0.0",
    "127.0.0.1",
    "::1",
    "[",
    "]",
    "(",
    ")",
    "/",
    "/24",
    ":",
    ":53",
    "@",
    "!",
    ",",
    " ",
    ".",
    "://",
    "tls",
    "https",
    "off",
    "7",
    "%7",
    // A word of `log_format`, and one of `resolution`.
    "json",
    "recurse",
];

/// A generator with a fixed start, so each run has the same cases.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % bound as u64).unwrap()
    }

    fn text(&mut self) -> String {
        (0..=self.below(7))
            .map(|_| PIECES[self.below(PIECES.len())])
            .collect()
    }

    fn value(&mut self, rows: &[Row]) -> toml::Value {
        match self.below(8) {
            0 => toml::Value::Boolean(true),
            1 => toml::Value::Integer(5),
            2 | 3 => toml::Value::String(self.text()),
            4 => toml::Value::Table(self.table(rows)),
            _ => (0..self.below(4))
                .map(|_| match self.below(6) {
                    0 => toml::Value::Table(self.table(rows)),
                    _ => toml::Value::String(self.text()),
                })
                .collect::<Vec<_>>()
                .into(),
        }
    }

    /// A table with a value of any type at each key of `rows`, and a key of its own.
    fn table(&mut self, rows: &[Row]) -> toml::Table {
        let mut table: toml::Table = rows
            .iter()
            .map(|row| {
                let inner = match row.rule {
                    Rule::Table(inner) => inner,
                    _ => &[],
                };
                (row.key.to_owned(), self.value(inner))
            })
            .collect();
        table.insert(format!("marker{}", self.text()), self.value(&[]));
        table
    }
}

/// Whether `text` is a stand-in: a label and a number.
fn stand_in(text: &str) -> bool {
    const LABELS: [&str; 16] = [
        "host",
        "zone",
        "key",
        "device",
        "client",
        "group",
        "list",
        "member-group",
        "private4",
        "private6",
        "public4",
        "public6",
        "shared4",
        "linklocal4",
        "linklocal6",
        "loopback4",
    ];
    text.rsplit_once('-')
        .is_some_and(|(label, number)| LABELS.contains(&label) && number.parse::<u32>().is_ok())
}

/// Whether `text` is an address or a host as the module writes one.
fn address(text: &str) -> bool {
    const KNOWN: [&str; 7] = [
        "127.0.0.1",
        "::1",
        "[::1]",
        "10.0.0.0/8",
        "0.0.0.0",
        "::",
        "[::]",
    ];
    let text = text.strip_prefix('!').unwrap_or(text);
    let text = match text.split_once('@') {
        Some((_, device)) if !stand_in(device) => return false,
        Some((text, _)) => text,
        None => text,
    };
    let whole = |text: &str| match text.split_once('%') {
        Some((text, scope)) if stand_in(scope) => stand_in(text) || KNOWN.contains(&text),
        Some(_) => false,
        None => stand_in(text) || KNOWN.contains(&text),
    };
    whole(text)
        || text
            .rsplit_once([':', '/'])
            .is_some_and(|(text, number)| whole(text) && number.parse::<u16>().is_ok())
}

/// Whether `text` is a place as the module writes one, with a list of addresses where `listed`.
fn place(text: &str, listed: bool) -> bool {
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    let (host, addresses) = match rest.split_once(" (") {
        Some((host, addresses)) if listed => (host, addresses.strip_suffix(')')),
        Some(_) => return false,
        None => (rest, Some("127.0.0.1")),
    };
    ["tls", "https", "other"].contains(&scheme)
        && address(host)
        && addresses.is_some_and(|addresses| addresses.split(", ").all(address))
}

/// Whether the rule of a row can give `text`. The words of one row are no words of another.
fn fits(rule: Rule, text: &str) -> bool {
    let pair = |(four, six): (&str, &str)| four.parse::<u8>().is_ok() && six.parse::<u8>().is_ok();
    match rule {
        _ if text == "other" => !matches!(rule, Rule::Set | Rule::Out),
        Rule::Word(words) => words.contains(&text),
        Rule::Set => ["set", "not set"].contains(&text),
        Rule::Pair => text == "off" || text.split_once('/').is_some_and(pair),
        Rule::Address => text == "off" || address(text),
        Rule::AddressOrHost => address(text),
        Rule::Place => text == "off" || place(text, false),
        Rule::Forwarder => address(text) || place(text, true),
        Rule::Name(_) => stand_in(text),
        Rule::WordOrName(word, _) | Rule::WordOrNames(word, _) => text == word || stand_in(text),
        Rule::RecordType => text == "*" || RecordType::parse(text).is_some(),
        Rule::Value | Rule::Interval | Rule::Count | Rule::Table(_) | Rule::Out => false,
    }
}

/// Every text of `value`, a table by `rows`, is one that the rule of its row can give. It counts
/// those that are more than a word, so a test sees that the cases reach the rules.
fn assert_texts(rows: &[Row], value: &serde_json::Value, seen: &mut usize) {
    for (key, value) in value.as_object().expect("a table") {
        if key == "unlisted" {
            continue;
        }
        let row = rows.iter().find(|row| row.key == key).expect("a row");
        let entries = match value {
            serde_json::Value::Array(entries) => entries.as_slice(),
            value => std::slice::from_ref(value),
        };
        for entry in entries {
            match (entry, row.rule) {
                (serde_json::Value::Object(_), Rule::Table(inner)) => {
                    assert_texts(inner, entry, seen);
                }
                (serde_json::Value::String(text), rule) => {
                    assert!(fits(rule, text), "{key}: {text:?} went out");
                    *seen += usize::from(text.contains('-'));
                }
                (serde_json::Value::Number(_) | serde_json::Value::Bool(_), rule) => {
                    let number = matches!(rule, Rule::Value | Rule::Count | Rule::Interval);
                    assert!(number, "{key}: {entry}");
                }
                (entry, _) => assert!(entry.is_null(), "{key}: {entry}"),
            }
        }
    }
}

/// Whatever value stands at each setting, a text of the output is one that the rule of that setting
/// gives. The tables are made of pieces at random and meet no reader and no check, so this holds the
/// walk and the rules alone. Breaks: a text given as it is by any rule, the host or the end of a URL
/// kept, a port or a prefix length copied as text, a word of another row given.
#[test]
fn no_text_of_any_file_goes_out() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut stand_ins = 0;
    for _ in 0..3000 {
        for rows in [NODE, SERVER, BLOCKING, CLIENTS, ZONE] {
            let table = random.table(rows);
            let shown = shared_table(rows, &table, &mut StandIns::default());
            assert_eq!(shown.unlisted(), 1);
            let shown = serde_json::to_value(shown).unwrap();
            assert_texts(rows, &shown, &mut stand_ins);
            let shown = shown.to_string();
            assert!(!shown.contains("marker") && !shown.contains('Ж'), "{shown}");
        }
    }
    assert!(stand_ins > 10_000, "{stand_ins} stand-ins");
}
