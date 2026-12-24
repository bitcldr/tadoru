//! The tests of the settings that go out: the row of each key, the value of each rule, and that no
//! text of a file comes out.

use serde_json::json;

use super::rows::{NODE, SERVER};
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

/// The properties of the schema of a raw type, by key.
fn properties<T: utoipa::PartialSchema>() -> serde_json::Map<String, serde_json::Value> {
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

/// The rows of one table and the properties of its raw type are the same keys, each once. A row
/// that gives a value as it is belongs to a number or a boolean, and a row of a table to a table.
fn assert_rows<T: utoipa::PartialSchema>(table: &str, rows: &[Row]) {
    let properties = properties::<T>();
    for key in properties.keys() {
        let found = rows.iter().filter(|row| row.key == key).count();
        assert_eq!(
            found, 1,
            "{table}: {key} has {found} rows in crates/settings/src/shareable/rows.rs. Decide how \
             its value goes into a bug report, and use `Rule::Out` where you are not sure"
        );
    }
    for row in rows {
        let property = properties
            .get(row.key)
            .unwrap_or_else(|| panic!("{table}: {} is no setting, so its row goes", row.key))
            .to_string();
        let plain = !property.contains("\"string\"")
            && (property.contains("\"integer\"") || property.contains("\"boolean\""));
        assert_eq!(
            plain,
            matches!(row.rule, Rule::Value),
            "{table}: {} has the rule {:?} and the schema {property}",
            row.key,
            row.rule
        );
        let table_in_it = property.contains("$ref") && !property.contains("PortEntry");
        assert_eq!(
            table_in_it,
            matches!(row.rule, Rule::Table(_)),
            "{table}: {} has the rule {:?} and the schema {property}",
            row.key,
            row.rule
        );
    }
}

/// Every setting of the two files has a row, in each table in them, and each row has a setting.
/// Breaks: a row deleted, a row of a key that is gone, `Rule::Value` on a text.
#[test]
fn every_setting_has_one_row() {
    assert_rows::<raw::Node>("node.toml", NODE);
    assert_rows::<raw::Server>("server.toml", SERVER);
    let zones = table_rows(SERVER, "zones");
    let transfer = table_rows(zones, "transfer");
    assert_rows::<raw::Forward>("[[forward]]", table_rows(SERVER, "forward"));
    assert_rows::<raw::NegativeTrustAnchor>(
        "[[negative_trust_anchor]]",
        table_rows(SERVER, "negative_trust_anchor"),
    );
    assert_rows::<raw::ZoneDefaults>("[zones]", zones);
    assert_rows::<raw::ZoneTransfer>("[zones.transfer]", transfer);
    assert_rows::<raw::TransferAllow>("[[zones.transfer.allow]]", table_rows(transfer, "allow"));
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
        }));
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
    assert!(compared >= 12, "{compared} settings with closed words");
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
/// as it is, an address with no stand-in, the name of a device kept.
#[test]
fn a_node_file_goes_out_with_stand_ins() {
    let text = r#"
name = "marker-node"
listen = ["192.168.7.2:53@markerdev", "[2001:db8:7::2]:53", "192.168.7.3:53@markerdev"]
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
            json!([
                "private4-1:53@device-1",
                "public6-1:53",
                "private4-2:53@device-1"
            ]),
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

/// A key with no row is counted, in the file and in each table of it, and neither its name nor its
/// value goes out. Break: the walk over the keys of the file.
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

/// A file that its check refuses gives no value and no word of it.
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
    server_settings("marker = 1", &mut StandIns::default()).unwrap_err();
}

/// The table of the stand-ins holds each value that it hides, so its debug text gives counts alone.
#[test]
fn the_debug_text_of_the_stand_ins_names_no_value() {
    let mut stand_ins = StandIns::default();
    stand_ins.name(Kind::Host, "marker.example");
    SharedAddress::of("192.168.7.1", &mut stand_ins).unwrap();
    assert_eq!(
        format!("{stand_ins:?}"),
        "StandIns { names: 1, addresses: 1 }"
    );
}

/// The pieces that the texts of the next test are made of: parts of the forms that the rules read,
/// and texts that no output can hold.
const PIECES: [&str; 26] = [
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
    const LABELS: [&str; 12] = [
        "host",
        "zone",
        "key",
        "device",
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
    let text = text.strip_prefix('!').unwrap_or(text);
    let text = match text.split_once('@') {
        Some((_, device)) if !stand_in(device) => return false,
        Some((text, _)) => text,
        None => text,
    };
    const KNOWN: [&str; 6] = ["127.0.0.1", "::1", "[::1]", "10.0.0.0/8", "0.0.0.0", "::"];
    let whole = |text: &str| stand_in(text) || KNOWN.contains(&text);
    whole(text)
        || text
            .rsplit_once([':', '/'])
            .is_some_and(|(text, number)| whole(text) && number.parse::<u16>().is_ok())
}

/// Whether `text` is a text that the module can write: a word, a pair, an address or a place.
fn of_the_module(text: &str) -> bool {
    const WORDS: [&str; 5] = ["other", "off", "set", "not set", ""];
    let pair = |(four, six): (&str, &str)| four.parse::<u8>().is_ok() && six.parse::<u8>().is_ok();
    if WORDS.contains(&text) || address(text) || text.split_once('/').is_some_and(pair) {
        return true;
    }
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    let (host, listed) = match rest.split_once(" (") {
        Some((host, listed)) => (host, listed.strip_suffix(')')),
        None => (rest, Some("127.0.0.1")),
    };
    ["tls", "https", "other"].contains(&scheme)
        && address(host)
        && listed.is_some_and(|listed| listed.split(", ").all(address))
}

/// Every text of `value` is one that the module can write. It counts those that are more than a
/// word, so a test sees that the cases reach the rules.
fn assert_texts(value: &serde_json::Value, seen: &mut usize) {
    match value {
        serde_json::Value::String(text) => {
            assert!(of_the_module(text), "{text:?} went out");
            *seen += usize::from(text.contains('-'));
        }
        serde_json::Value::Array(entries) => {
            entries.iter().for_each(|entry| assert_texts(entry, seen));
        }
        serde_json::Value::Object(fields) => {
            fields.values().for_each(|field| assert_texts(field, seen));
        }
        _ => {}
    }
}

/// Whatever each setting holds, a text of the output is one that the module writes, and no key of
/// the input is there. Breaks: a text given as it is by any rule, the host or the end of a URL
/// kept, a port or a prefix length copied as text.
#[test]
fn no_text_of_any_file_goes_out() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut stand_ins = 0;
    for _ in 0..3000 {
        for rows in [NODE, SERVER] {
            let table = random.table(rows);
            let shown = shared_table(rows, &table, &mut StandIns::default());
            assert_eq!(shown.unlisted(), 1);
            let shown = serde_json::to_value(shown).unwrap();
            assert_texts(&shown, &mut stand_ins);
            let shown = shown.to_string();
            assert!(!shown.contains("marker") && !shown.contains('Ж'), "{shown}");
        }
    }
    assert!(stand_ins > 10_000, "{stand_ins} stand-ins");
}
