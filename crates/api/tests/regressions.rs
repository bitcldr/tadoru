//! Every input that ever failed the `settings_body` fuzz target, replayed under `cargo test`, and
//! the seeds of the target, written and replayed here.
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`: a named test per
//! input stating what it must do, and a replay of every file so a new crash file joins by being
//! copied in.

// Tests panic on purpose: an input that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::PathBuf;

/// The input of the target and what it holds the answer to.
#[path = "support/settings_body.rs"]
mod settings_body;

fn fuzz_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join("settings_body")
}

/// Every input file of `dir`, in a stable order. The README is not an input.
fn inputs(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));
    let mut found = Vec::new();
    for entry in entries {
        let path = entry.expect("an entry of the directory").path();
        let name = path
            .file_name()
            .expect("a file name")
            .to_string_lossy()
            .into_owned();
        // A file of the system, such as `.DS_Store`, is not an input either.
        if !path.is_file()
            || name.starts_with('.')
            || path.extension().is_some_and(|extension| extension == "md")
        {
            continue;
        }
        found.push((name, std::fs::read(&path).expect("an input file")));
    }
    found.sort();
    found
}

/// One seed of the target: its file name, the first byte, the body, and the status of the
/// problem it gives, or `None` for a payload.
struct Seed {
    name: &'static str,
    choice: u8,
    body: &'static str,
    refused: Option<u16>,
}

const SERVER: u8 = 0;
const NODE: u8 = 1;
const ZONE: u8 = 2;
const BLOCKING: u8 = settings_body::OWN_LISTS;
const CLIENTS: u8 = settings_body::OWN_LISTS | 1;
/// The bits of the first byte for `text/plain`, slot 3 of `TYPES`.
const TEXT_PLAIN: u8 = 3 << 2;
/// The bits for no content type, slot 2.
const NO_TYPE: u8 = 2 << 2;
/// The bits for `application/merge-patch+json`, slot 1.
const MERGE_PATCH: u8 = 1 << 2;

const fn seed(name: &'static str, choice: u8, body: &'static str, refused: Option<u16>) -> Seed {
    Seed {
        name,
        choice,
        body,
        refused,
    }
}

/// A small body for each branch of `settings_payload`.
const SEEDS: [Seed; 61] = [
    seed("value", SERVER, r#"{"max_retries": 4}"#, None),
    seed(
        "denial-without-soa-ttl",
        SERVER,
        r#"{"denial_without_soa_ttl": 60}"#,
        None,
    ),
    seed(
        "ecs-network",
        SERVER,
        r#"{"ecs_send": "24/56", "ecs_network": ["93.184.216.0/24"]}"#,
        None,
    ),
    seed(
        "forwarder-concurrency",
        SERVER,
        r#"{"forwarder_concurrency": 2}"#,
        None,
    ),
    seed(
        "recursion-parallel",
        SERVER,
        r#"{"recursion_parallel": 3}"#,
        None,
    ),
    seed(
        "edns-upstream",
        SERVER,
        r#"{"edns_upstream_payload": 1400}"#,
        None,
    ),
    seed(
        "edns-answer",
        SERVER,
        r#"{"edns_answer_payload": 1400}"#,
        None,
    ),
    seed("rate-prefix", SERVER, r#"{"rate_prefix": "16/48"}"#, None),
    seed(
        "rate-udp-queries",
        SERVER,
        r#"{"rate_udp_queries_per_minute": 100}"#,
        None,
    ),
    seed(
        "rate-strangers",
        SERVER,
        r#"{"rate_stranger_answers_per_minute": 0, "rate_stranger_answers_per_second": 1000000}"#,
        None,
    ),
    seed("null", SERVER, r#"{"max_retries": null}"#, None),
    seed("list", NODE, r#"{"listen": ["127.0.0.1:53"]}"#, None),
    seed(
        "proxy-settings",
        NODE,
        r#"{"outbound_proxy_for": ["acme", "forwarders"], "outbound_proxy_bypass": ["LAN.", "::ffff:10.0.0.0/104"], "outbound_proxy_user": "dns"}"#,
        None,
    ),
    seed(
        "proxy-user-null",
        NODE,
        r#"{"outbound_proxy_user": null}"#,
        None,
    ),
    seed(
        "proxy-address",
        NODE,
        r#"{"outbound_proxy": "socks5://127.0.0.1:9050"}"#,
        None,
    ),
    seed(
        "pkcs12-file",
        NODE,
        r#"{"tls_pkcs12_file": "/etc/tadoru/tls/server.p12"}"#,
        None,
    ),
    seed("self-signed", NODE, r#"{"tls_self_signed": true}"#, None),
    seed(
        "recursion-deny",
        NODE,
        r#"{"allow_recursion": ["10.0.0.0/8", "!10.1.0.0/16", "10.1.2.0/24"], "encrypted_allow_recursion": ["fd00::/8", "!fd00:1::/32", "fd00:1:2::/48"]}"#,
        None,
    ),
    seed(
        "api-trust-deny",
        NODE,
        r#"{"api_trust": ["192.168.1.0/24", "!192.168.1.0/28", "192.168.1.8/29"]}"#,
        None,
    ),
    seed(
        "http-trust-deny",
        NODE,
        r#"{"http_trust": ["198.51.100.0/24", "!198.51.100.0/28", "198.51.100.8/29"]}"#,
        None,
    ),
    seed(
        "tables",
        SERVER,
        r#"{"forward": [{"suffix": "lan", "to": ["192.168.1.1"], "note": null}]}"#,
        None,
    ),
    // An empty list holds no object, so it takes the path of a plain list by design, and goes
    // to the file as `[]`.
    seed("empty-list", SERVER, r#"{"forward": []}"#, None),
    // The rules of transfers go by the name of their list, `[]` and `null` as `forward` takes them.
    // The table that holds the list is refused by its own name, whatever its value.
    seed(
        "deferred-empty-list",
        SERVER,
        r#"{"zones.transfer.allow": []}"#,
        None,
    ),
    seed("deferred-null", ZONE, r#"{"transfer": null}"#, Some(400)),
    seed(
        "transfer-rules",
        ZONE,
        r#"{"'transfer'.allow": [{"from": ["192.0.2.53"]}]}"#,
        None,
    ),
    seed(
        "transfer-rules-server",
        SERVER,
        r#"{"zones.transfer.allow": [{"from": ["192.0.2.53"]}]}"#,
        None,
    ),
    seed(
        "held-table-quoted",
        SERVER,
        r#"{"\"zones\".transfer": null}"#,
        Some(400),
    ),
    // Controls: a sibling table of the zone, and a sibling key of `[zones]`, are not held tables.
    seed("sibling-table", ZONE, r#"{"update.aging": null}"#, None),
    seed("sibling-key", SERVER, r#"{"zones.notify": []}"#, None),
    seed(
        "null-in-list",
        NODE,
        r#"{"listen": ["127.0.0.1:53", null]}"#,
        Some(400),
    ),
    seed(
        "null-in-entry-list",
        SERVER,
        r#"{"forward": [{"suffix": "lan", "to": [null]}]}"#,
        Some(400),
    ),
    seed(
        "nested-object",
        SERVER,
        r#"{"zones": {"retry": 900}}"#,
        Some(400),
    ),
    seed(
        "object-in-entry",
        SERVER,
        r#"{"forward": [{"to": {}}]}"#,
        Some(400),
    ),
    seed(
        "mixed-list",
        SERVER,
        r#"{"forward": [{"suffix": "lan"}, 1]}"#,
        Some(400),
    ),
    seed(
        "tables-elsewhere",
        NODE,
        r#"{"listen": [{"at": 1}]}"#,
        Some(400),
    ),
    seed("dotted-key", SERVER, r#"{"zones.default_ttl": 600}"#, None),
    seed("quoted-key", ZONE, r#"{"\"default_ttl\"": 600}"#, None),
    seed(
        "huge-number",
        SERVER,
        r#"{"max_retries": 18446744073709551615}"#,
        Some(400),
    ),
    seed("huge-float", SERVER, r#"{"max_retries": 1.5e308}"#, None),
    seed(
        "batch",
        SERVER | MERGE_PATCH,
        r#"{"max_retries": 3, "zones.retry": null}"#,
        None,
    ),
    seed("empty-body", SERVER, "", Some(400)),
    seed(
        "text-plain",
        SERVER | TEXT_PLAIN,
        r#"{"max_retries": 4}"#,
        Some(415),
    ),
    seed(
        "no-content-type",
        SERVER | NO_TYPE,
        r#"{"max_retries": 4}"#,
        Some(415),
    ),
    seed("blocking-value", BLOCKING, r#"{"refresh_hours": 6}"#, None),
    seed(
        "blocking-tables",
        BLOCKING,
        r#"{"block": [{"name": "ads.example.com", "note": null}], "source": [{"id": "ours", "url": "https://lists.example/ours.txt"}]}"#,
        None,
    ),
    seed("blocking-empty-list", BLOCKING, r#"{"block": []}"#, None),
    seed("blocking-null-list", BLOCKING, r#"{"block": null}"#, None),
    seed(
        "blocking-object",
        BLOCKING,
        r#"{"source": {"id": "ours"}}"#,
        Some(400),
    ),
    seed(
        "blocking-tables-elsewhere",
        BLOCKING,
        r#"{"bypass": [{"at": 1}]}"#,
        Some(400),
    ),
    seed(
        "clients-tables",
        CLIENTS,
        r#"{"client": [{"name": "tv", "addresses": ["192.168.1.20"]}]}"#,
        None,
    ),
    seed(
        "clients-group-word",
        CLIENTS,
        r#"{"group": [{"name": "guests", "sources": "all", "blocking": false}]}"#,
        None,
    ),
    seed(
        "clients-rename",
        CLIENTS,
        r#"{"group": [{"name": "kids", "sources": ["strict"], "mode": null}], "client": [{"name": "tv", "addresses": ["192.168.1.20"], "subnets": null, "group": "kids"}]}"#,
        None,
    ),
    // A wrong shape of a setting of transfers over TLS, one for each row of the walk, then the
    // order of the walk and the refusals that would repeat a member.
    seed("xot-pins", ZONE, r#"{"primary_pins": "x"}"#, Some(422)),
    seed(
        "xot-flag",
        ZONE,
        r#"{"primary_client_certificate": "x"}"#,
        Some(422),
    ),
    seed(
        "xot-transfer",
        ZONE,
        r#"{"member": {"transfer": "x"}}"#,
        Some(422),
    ),
    seed(
        "xot-allow",
        SERVER,
        r#"{"zones.transfer.allow": ["x"]}"#,
        Some(422),
    ),
    seed(
        "xot-nested-rule",
        ZONE,
        r#"{"member": {"transfer": {"allow": [{"client_certificate": "x"}]}}}"#,
        Some(422),
    ),
    seed(
        "xot-shape-before-twice",
        ZONE,
        r#"{"member": {"transfer": "x", "y": 1, "y": 2}}"#,
        Some(422),
    ),
    seed(
        "xot-rule-key-twice",
        SERVER,
        r#"{"zones.transfer.allow": [{"d": 1, "d": 2}]}"#,
        Some(400),
    ),
    seed(
        "xot-rule-key-object",
        SERVER,
        r#"{"zones.transfer.allow": [{"k": {"a": 1}}]}"#,
        Some(400),
    ),
    seed(
        "xot-dropped-copy",
        ZONE,
        r#"{"member": {"transfer": {"allow": [{"client_certificate": ["a"], "s": 1, "s": 2}]}}, "member": {}}"#,
        Some(400),
    ),
];

/// The bytes of a seed, as `settings_body::decode` reads them.
fn bytes(seed: &Seed) -> Vec<u8> {
    let mut data = vec![seed.choice];
    data.extend_from_slice(seed.body.as_bytes());
    data
}

/// The seeds of the target: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the
/// files, which the target reads alike. Each gives the answer it was written for.
#[test]
fn seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    for seed in &SEEDS {
        let bytes = bytes(seed);
        let input = settings_body::decode(&bytes).expect("a seed decodes");
        let answer = settings_body::check(&input);
        let status = answer.as_ref().err().map(|problem| problem.status);
        assert_eq!(status, seed.refused, "{}: {answer:?}", seed.name);
        let path = dir.join(seed.name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &bytes).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(bytes),
            "{} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p api seeds",
            seed.name
        );
    }
}

/// The seeds `recursion-deny`, `api-trust-deny` and `http-trust-deny` send the lists that take
/// deny entries, each with an allow entry, a deny entry and a narrower allow entry. The `PATCH`
/// writes each string as sent, with its `!` and in its order, the written `node.toml` reads back
/// as the same entries, and it is a `node.toml` that the server reads. A list of
/// proxies does not believe a peer that its deny entry holds, and believes one that the narrower
/// allow entry gives back.
#[test]
fn a_patch_of_deny_entries_keeps_every_sign() {
    /// Each setting that a seed sends, with its three entries.
    type Sent = &'static [(&'static str, [&'static str; 3])];
    let lists: [(&str, Sent); 3] = [
        (
            "recursion-deny",
            &[
                (
                    "allow_recursion",
                    ["10.0.0.0/8", "!10.1.0.0/16", "10.1.2.0/24"],
                ),
                (
                    "encrypted_allow_recursion",
                    ["fd00::/8", "!fd00:1::/32", "fd00:1:2::/48"],
                ),
            ],
        ),
        (
            "api-trust-deny",
            &[(
                "api_trust",
                ["192.168.1.0/24", "!192.168.1.0/28", "192.168.1.8/29"],
            )],
        ),
        (
            "http-trust-deny",
            &[(
                "http_trust",
                ["198.51.100.0/24", "!198.51.100.0/28", "198.51.100.8/29"],
            )],
        ),
    ];
    for (name, settings) in lists {
        let seed = SEEDS
            .iter()
            .find(|seed| seed.name == name)
            .expect("the seed");
        let input = settings_body::decode(&bytes(seed)).expect("an input");
        let payload = settings_body::check(&input).expect("a payload");
        let members = match payload {
            config::Payload::Batch(members) => members,
            config::Payload::Set { .. } => vec![payload],
            other => panic!("{name}: a change of each list: {other:?}"),
        };
        let mut written = String::new();
        for member in &members {
            written = config::edit_text(std::path::Path::new("node.toml"), &written, member)
                .expect("the list is written");
        }
        for (setting, sent) in settings {
            let read = settings::setting_value_of("node.toml", &written, setting)
                .expect("the written node.toml reads")
                .expect("a value");
            let read: Vec<&str> = read
                .as_array()
                .expect("a list")
                .iter()
                .map(|entry| entry.as_str().expect("a string"))
                .collect();
            assert_eq!(read, sent, "{name}: {setting}\n{written}");
        }
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("node.toml");
        std::fs::write(&path, &written).expect("node.toml written");
        let node = settings::Node::read(&path).expect("the server reads it");
        // Each list of proxies, with a peer that the deny entry holds and one that the narrower
        // allow entry gives back.
        let proxies = match name {
            "api-trust-deny" => Some((node.api_trust(), "192.168.1.3", "192.168.1.9")),
            "http-trust-deny" => Some((node.http_trust(), "198.51.100.3", "198.51.100.9")),
            _ => None,
        };
        if let Some((list, denied, allowed)) = proxies {
            let entries: Vec<String> = list.entries().iter().map(ToString::to_string).collect();
            assert_eq!(entries, settings[0].1, "{written}");
            assert!(!list.allows(denied.parse().expect("an address")), "{name}");
            assert!(list.allows(allowed.parse().expect("an address")), "{name}");
        }
    }
}

/// The model names a held table in any spelling of its key path, on its own file alone, `update`
/// of `zone.toml` among them. The list inside it, a sibling table and a sibling key are not held
/// tables.
#[test]
fn the_model_names_the_held_tables_alone() {
    for (file, name) in [
        ("zones/home/zone.toml", "transfer"),
        ("zones/home/zone.toml", "'transfer'"),
        ("zones/home/zone.toml", " \"transfer\" "),
        ("server.toml", "zones.transfer"),
        ("server.toml", "\"zones\".'transfer'"),
        ("zones/home/zone.toml", "update"),
        ("zones/home/zone.toml", "'update'"),
    ] {
        assert!(settings_body::held_table(file, name), "{file} {name}");
    }
    for (file, name) in [
        ("zones/home/zone.toml", "transfer.allow"),
        ("zones/home/zone.toml", "'transfer'.allow"),
        ("zones/home/zone.toml", "update.allow"),
        ("zones/home/zone.toml", "update.aging"),
        ("zones/home/zone.toml", "zones.transfer"),
        ("server.toml", "transfer"),
        ("server.toml", "zones"),
        ("server.toml", "zones.notify"),
        ("server.toml", "zones.transfer.allow"),
        ("node.toml", "zones.transfer"),
    ] {
        assert!(!settings_body::held_table(file, name), "{file} {name}");
    }
}

/// Every first byte without `OWN_LISTS` reads the file and the content type that it read before
/// `blocking.toml` and `clients.toml` joined. No seed and no regression set that bit before, so
/// none of them moves.
#[test]
fn a_first_byte_without_own_lists_picks_the_file_and_type_it_picked_before() {
    for choice in (0..=u8::MAX).filter(|choice| choice & settings_body::OWN_LISTS == 0) {
        let input = settings_body::decode(&[choice]).expect("an input");
        let file =
            ["server.toml", "node.toml", "zones/home/zone.toml"][usize::from(choice & 0b11).min(2)];
        assert_eq!(input.file, file, "{choice:#04x}");
        let (kind, json) = settings_body::TYPES[usize::from((choice >> 2) & 0b11)];
        let sent = input
            .headers
            .get("content-type")
            .map(|value| value.to_str().expect("text"));
        assert_eq!((sent, input.json), (kind, json), "{choice:#04x}");
    }
    for (choice, file) in [(BLOCKING, "blocking.toml"), (CLIENTS, "clients.toml")] {
        let input = settings_body::decode(&[choice]).expect("an input");
        assert_eq!(input.file, file);
    }
}

/// The seeds `blocking-empty-list` and `blocking-null-list` take every `[[block]]` out of a file,
/// alike, and the comment above the first block stays. The model of the target says nothing of the
/// blocks, so this says it.
#[test]
fn an_empty_list_and_null_take_every_block_out() {
    let text = "mode = \"nxdomain\"\n\n# what this house blocks\n[[block]]\nname = \"ads.example.com\"\n\n[[block]]\nname = \"b.example\"\nnote = \"the banner\"\n";
    let mut results = Vec::new();
    for name in ["blocking-empty-list", "blocking-null-list"] {
        let seed = SEEDS
            .iter()
            .find(|seed| seed.name == name)
            .expect("the seed");
        let input = settings_body::decode(&bytes(seed)).expect("an input");
        let payload = settings_body::check(&input).expect("a payload");
        let written = config::edit_text(std::path::Path::new("blocking.toml"), text, &payload)
            .expect("the blocks go");
        assert!(!written.contains("[[block]]"), "{name}: {written}");
        assert!(!written.contains("example"), "{name}: {written}");
        assert!(
            written.contains("# what this house blocks"),
            "{name}: {written}"
        );
        assert!(
            written.starts_with("mode = \"nxdomain\"\n"),
            "{name}: {written}"
        );
        results.push(written);
    }
    assert_eq!(results[0], results[1]);
}

/// A refusal of a body of `blocking.toml` or `clients.toml` names the lists of that file, and not
/// `forward` or `[zones]`, which it does not hold.
#[test]
fn a_refusal_of_the_two_files_names_their_own_lists() {
    for (choice, body, lists) in [
        (
            BLOCKING,
            r#"{"source": {"id": "ours"}}"#,
            "source, block, allow or regex",
        ),
        (
            BLOCKING,
            r#"{"bypass": [{"at": 1}]}"#,
            "source, block, allow or regex",
        ),
        (CLIENTS, r#"{"client": {"name": "tv"}}"#, "client or group"),
        (CLIENTS, r#"{"nosuch": [{"at": 1}]}"#, "client or group"),
    ] {
        let input = settings_body::decode(&[&[choice], body.as_bytes()].concat()).expect("input");
        let problem = settings_body::check(&input).expect_err("refused");
        assert_eq!(problem.status, 400, "{body}");
        assert!(problem.detail.contains(lists), "{body}: {}", problem.detail);
        assert!(
            problem.detail.contains(input.file),
            "{body}: {}",
            problem.detail
        );
        assert!(
            !problem.detail.contains("forward"),
            "{body}: {}",
            problem.detail
        );
        assert!(
            !problem.detail.contains("zones"),
            "{body}: {}",
            problem.detail
        );
    }
}

/// An empty object names nothing to change, and a body that is no object is refused, both
/// before any member is read.
#[test]
fn a_body_of_no_settings_is_refused() {
    for body in ["{}", "[1]", "4"] {
        let input = settings_body::decode(&[[SERVER].as_slice(), body.as_bytes()].concat())
            .expect("an input");
        let problem = settings_body::check(&input).expect_err("refused");
        assert_eq!(problem.status, 400, "{body}");
    }
}

/// A reserved raw-value tag can fail while its JSON value is deserialized. The route answers
/// with a data refusal, even where the rest of the body also holds a syntax error.
#[test]
fn a_raw_value_data_error_is_a_422() {
    let bytes = include_bytes!(
        "../fuzz/regressions/settings_body/crash-305854ca0cf8b061161913a5cb66b9f907a3abe1"
    );
    let input = settings_body::decode(bytes).expect("the recorded input");
    let problem = settings_body::check(&input).expect_err("a data error");
    assert_eq!(problem.status, 422);
    assert_eq!(problem.kind, "/problems/unreadable-body");
}

/// A raw-value tag whose string cannot hold a JSON value is a data refusal too. The error
/// occurs inside the tagged string, rather than at its place in the outer body.
#[test]
fn an_invalid_value_inside_a_raw_value_tag_is_a_422() {
    let bytes = include_bytes!(
        "../fuzz/regressions/settings_body/crash-f8a12bab23375c5f51c13fecf47d0506c5f31fda"
    );
    let input = settings_body::decode(bytes).expect("the recorded input");
    let problem = settings_body::check(&input).expect_err("a data error");
    assert_eq!(problem.status, 422);
    assert_eq!(problem.kind, "/problems/unreadable-body");
}

/// The reserved tag is read as a raw JSON value. A null value names no settings. The content
/// type is still read before the body, so the same body sent as text is a 415.
#[test]
fn a_raw_value_tag_keeps_the_body_and_content_type_refusals() {
    for (body, status) in [
        (r#"{"$serde_json::private::RawValue":{}}"#, 422),
        (r#"{"$serde_json::private::RawValue":"null"}"#, 400),
    ] {
        for (choice, wanted) in [(SERVER, status), (TEXT_PLAIN, 415)] {
            let input = settings_body::decode(&[[choice].as_slice(), body.as_bytes()].concat())
                .expect("an input");
            let problem = settings_body::check(&input).expect_err("refused");
            assert_eq!(problem.status, wanted, "{body}");
        }
    }
}

/// Every recorded crash holds the rules of the target, so a fixed model failure stays fixed
/// between fuzz runs. The directory must hold at least one input.
#[test]
fn every_regression_holds() {
    let dir = fuzz_dir("regressions");
    assert!(
        !inputs(&dir).is_empty(),
        "the regression directory must hold an input"
    );
    for (name, bytes) in inputs(&dir) {
        if let Some(input) = settings_body::decode(&bytes) {
            // A refusal is an answer; a broken rule panics, after the name of its file.
            eprintln!("replaying {name}");
            let _ = settings_body::check(&input);
        }
    }
}

/// The seeds, the replay and the oracle of the fuzz target `dns_client_reply`, in a file of their
/// own, as `crates/outbound/tests/regressions.rs` keeps its second target.
#[path = "regressions/dns_client_reply.rs"]
mod dns_client_reply;

/// The seeds, the replay and the oracle of the fuzz target `secret_body`, in a file of their own.
#[path = "regressions/secret_body.rs"]
mod secret_body;

/// The seeds, the replay and the oracle of the fuzz target `pkcs12_body`, in a file of their own.
#[path = "regressions/pkcs12_body.rs"]
mod pkcs12_body;

/// The seeds, the replay and the oracle of the fuzz target `client_header`, in a file of their own.
#[path = "regressions/client_header.rs"]
mod client_header;

/// The seeds, the replay and the oracle of the fuzz target `proof_header`, in a file of their own.
#[path = "regressions/proof_header.rs"]
mod proof_header;

/// A body that names one member twice in one object, at any depth, or two names of one setting,
/// is refused with 400, and the model says each repeats. Bodies that only look alike repeat
/// nothing: a name inside a string, the same name in two objects, two settings with one start.
/// Break: `repeats` that never finds one, so the model carries a body that the route refuses.
#[test]
fn a_body_that_names_one_thing_twice_is_refused() {
    for body in [
        r#"{"notify": [], "notify": null}"#,
        r#"{"update.allow": [{"from": ["192.0.2.1"], "from": ["192.0.2.2"]}]}"#,
        r#"{"update.allow": [], "'update'.allow": null}"#,
        r#"{"default_ttl": 60, " default_ttl ": 90}"#,
    ] {
        assert!(settings_body::repeats(body), "{body}");
        let mut data = vec![2_u8];
        data.extend_from_slice(body.as_bytes());
        let input = settings_body::decode(&data).expect("an input");
        let problem = settings_body::check(&input).expect_err(body);
        assert_eq!(problem.status, 400, "{body}: {problem:?}");
    }
    for body in [
        r#"{"notify": [], "notify_key": null}"#,
        r#"{"a": {"b": 1}, "c": {"b": 2}}"#,
        r#"{"x": "\"x\": 1, \"x\""}"#,
        r#"{"update.allow": [{"from": ["192.0.2.1"]}, {"from": ["192.0.2.2"]}]}"#,
    ] {
        assert!(!settings_body::repeats(body), "{body}");
    }
}
