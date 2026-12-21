//! Tests of the reader of an answer of the routes of the TSIG keys: each answer as the routes write
//! it, and each that it refuses.

use super::*;
use tadoru_core::Revision;

/// A list as the route writes it, with names that hold an escape of their form, `\032` and `\"`,
/// reads into the words of this command. Break: a name read with its JSON escape left in.
#[test]
fn a_list_reads_as_the_route_writes_it() {
    let body = br#"{"keys":[{"name":"a\\\"b.example","algorithm":"hmac-sha1","secret_octets":20,"made":false,"created_at":1,"used_by":[]},{"name":"a\\032b.example","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1796032800,"used_by":[{"zone":"example-com","setting":"transfer.allow[0].key"},{"setting":"zones.notify_key"}]}],"fault":null}"#;
    let read = list(body).unwrap();
    assert_eq!(read.fault, None);
    assert_eq!(read.keys[0].name.as_str(), "a\\\"b.example");
    assert_eq!(
        read.keys[1..],
        [Key {
            name: Zeroizing::new(String::from("a\\032b.example")),
            algorithm: TsigAlgorithm::HmacSha256,
            secret_octets: 32,
            made: true,
            created_at: 1_796_032_800,
            used_by: vec![
                Use {
                    zone: Some(Zeroizing::new(String::from("example-com"))),
                    setting: String::from("transfer.allow[0].key"),
                },
                Use {
                    zone: None,
                    setting: String::from("zones.notify_key"),
                },
            ],
        }]
    );
    let damaged = list(br#"{"keys":[],"fault":"wrong_mode"}"#).unwrap();
    assert_eq!(damaged.fault, Some(TsigFileFault::WrongMode));
}

/// Each list that does not read: another escape, a word that this command does not know, a name
/// that is not a name, a setting with a control byte, a missing field. Break: `json` that takes
/// any escape in a value.
#[test]
fn a_list_that_does_not_read_is_refused() {
    let key = |name: &str, algorithm: &str, setting: &str| {
        format!(
            r#"{{"keys":[{{"name":"{name}","algorithm":"{algorithm}","secret_octets":32,"made":true,"created_at":1,"used_by":[{{"setting":"{setting}"}}]}}],"fault":null}}"#
        )
    };
    let good = "zones.notify_key";
    assert!(list(key("a.example", "hmac-sha256", good).as_bytes()).is_some());
    for body in [
        key("a\\u0041.example", "hmac-sha256", good),
        key("a\\/.example", "hmac-sha256", good),
        key("a.example", "hmac-md5", good),
        key("a..example", "hmac-sha256", good),
        key(".", "hmac-sha256", good),
        key("a.example", "hmac-sha256", "a b"),
        key("a.example", "hmac-sha256", "a\\\\b"),
        String::from(r#"{"keys":[],"fault":"no_such_word"}"#),
        String::from(r#"{"keys":[]}"#),
        String::from(r#"{"keys":[{"name":"a.example"}],"fault":null}"#),
    ] {
        assert!(list(body.as_bytes()).is_none(), "{body}");
    }
    assert!(list(b"{\"keys\":[],\"fault\":null}\\").is_none());
}

/// A 201 reads with its secret, and each that does not match the rule of a made secret is
/// refused: not base64, not canonical, of another length. Its `Debug` holds no secret. Break: a
/// secret taken whatever its length.
#[test]
fn an_add_reads_with_its_secret_checked() {
    let secret = "c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3I=";
    let body = |octets: usize, secret: &str| {
        format!(
            r#"{{"name":"x.example","algorithm":"hmac-sha256","secret_octets":{octets},"made":true,"created_at":1,"durable":true,"secret_base64":"{secret}"}}"#
        )
    };
    let text = body(32, secret);
    let read = added(text.as_bytes()).unwrap();
    assert_eq!(read.name.as_str(), "x.example");
    assert_eq!(read.secret, Some(secret));
    assert_eq!(read.secret_octets, 32);
    assert!(read.made && read.durable);
    assert!(!format!("{read:?}").contains("c2Vj"), "{read:?}");
    for (octets, secret) in [
        (31, secret),
        (32, "c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3J="),
        (32, "c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3I"),
        (32, "c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3*="),
    ] {
        assert!(added(body(octets, secret).as_bytes()).is_none(), "{secret}");
    }
    let given = r#"{"name":"x.example","algorithm":"hmac-sha1","secret_octets":20,"made":false,"created_at":1,"durable":false}"#;
    let read = added(given.as_bytes()).unwrap();
    assert_eq!(read.secret, None);
    assert!(!read.made && !read.durable);
}

/// The kind of a problem comes from its `type`, and its `detail` is not read.
#[test]
fn a_problem_reads_by_its_type() {
    let problem = |kind: &str| {
        format!(r#"{{"type":"/problems/{kind}","title":"t","status":409,"detail":"MARKER"}}"#)
    };
    for (word, kind) in [
        ("tsig-key-exists", Kind::Exists),
        ("tsig-key-unknown", Kind::Unknown),
        ("tsig-key-in-use", Kind::InUse),
        ("tsig-keys-full", Kind::Full),
        ("tsig-keys-uncertain", Kind::Uncertain),
        ("not-found", Kind::NotFound),
        ("something-else", Kind::Other),
    ] {
        assert_eq!(reply_kind(&problem(word)), Some(kind));
    }
    let in_use = r#"{"type":"/problems/tsig-key-in-use","title":"t","status":409,"detail":"d","used_by":[{"zone":"z","setting":"transfer.allow[1].key"}]}"#;
    assert_eq!(
        super::in_use(in_use.as_bytes()),
        Some(vec![Use {
            zone: Some(Zeroizing::new(String::from("z"))),
            setting: String::from("transfer.allow[1].key"),
        }])
    );
}

/// A remove is said only where the answer names the key that was asked, in the form of this
/// command, and says that it is gone. Break: `removed` that does not read the name.
#[test]
fn a_remove_reads_only_with_the_name_asked() {
    assert!(removed(
        br#"{"name":"x.example","removed":true}"#,
        "x.example"
    ));
    assert!(removed(
        br#"{"name":"X.Example","removed":true}"#,
        "x.example"
    ));
    assert!(removed(br#"{"name":"a\\\"b","removed":true}"#, "a\\\"b"));
    for body in [
        r#"{"name":"x.example","removed":false}"#,
        r#"{"name":"other.example","removed":true}"#,
        r#"{"removed":true}"#,
        r#"{"name":"x..example","removed":true}"#,
    ] {
        assert!(!removed(body.as_bytes(), "x.example"), "{body}");
    }
}

/// A value of another type than the reader asks, which a parser that words its errors would copy
/// into its error, is only `None`: a string at the top, for the list, an add, a remove and a
/// problem, a string for `keys` or `used_by`, and a string for a key or a use. No parser but
/// `json` sees the answer, as `the_readers_use_no_other_parser` holds. Break: `uses` that takes
/// a string as an empty list.
#[test]
fn a_value_of_another_type_is_refused() {
    let secret = "c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3I=";
    let top = format!(r#""{secret}""#);
    assert!(list(top.as_bytes()).is_none());
    assert!(added(top.as_bytes()).is_none());
    assert!(!removed(top.as_bytes(), "x.example"));
    assert!(kind(top.as_bytes()).is_none());
    assert!(super::in_use(top.as_bytes()).is_none());
    for body in [
        format!(r#"{{"keys":"{secret}","fault":null}}"#),
        format!(r#"{{"keys":["{secret}"],"fault":null}}"#),
        format!(
            r#"{{"keys":[{{"name":"a.example","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1,"used_by":"{secret}"}}],"fault":null}}"#
        ),
        format!(
            r#"{{"keys":[{{"name":"a.example","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1,"used_by":["{secret}"]}}],"fault":null}}"#
        ),
        format!(r#"{{"keys":[],"fault":["{secret}"]}}"#),
    ] {
        assert!(list(body.as_bytes()).is_none(), "{body}");
    }
    for body in [
        format!(r#"{{"type":"/problems/tsig-key-in-use","used_by":["{secret}"]}}"#),
        format!(r#"{{"type":"/problems/tsig-key-in-use","used_by":"{secret}"}}"#),
    ] {
        assert!(super::in_use(body.as_bytes()).is_none(), "{body}");
    }
    assert!(
        added(
            format!(r#"{{"name":["{secret}"],"algorithm":"hmac-sha256","secret_octets":32,"made":true,"durable":true}}"#)
                .as_bytes()
        )
        .is_none()
    );
}

/// A name reads as `Name::from_text` reads it, and is written as this command writes a name, for
/// each kind of octet; and a name that does not read is refused, such as a secret with an empty
/// label after it. The name is read in wiped buffers alone: no `Name` is made from it, as
/// `the_readers_use_no_other_parser` holds. Breaks: a label of 64 octets taken; the case of an
/// escaped letter kept.
#[test]
fn a_name_reads_as_a_name_does() {
    let as_json = |text: &str| text.replace('\\', "\\\\").replace('"', "\\\"");
    let read = |text: &str| {
        let body = format!(r#"{{"name":"{}","removed":true}}"#, as_json(text));
        let answer = json::object(body.as_bytes()).unwrap();
        name(answer.member("name").unwrap()).map(|name| name.as_str().to_owned())
    };
    let label63 = "a".repeat(63);
    let longest = format!("{label63}.{}", "b".repeat(62));
    for text in [
        "x.example",
        "X.Example.",
        "a\\032b.example",
        "a\\\"b",
        "a\\.b.example",
        "a\\\\b",
        "\\065\\090\\097\\255\\000.(;@$)",
        "a\\q.example",
        "é.example",
        longest.as_str(),
    ] {
        let expected =
            dns_proto::Name::from_text(text).map(|name| crate::cli::tsig::presented(&name));
        assert_eq!(read(text), expected, "{text}");
    }
    let secret = "c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3I=";
    for text in [
        format!("{secret}..example"),
        format!("{label63}a.example"),
        format!("{longest}.c"),
        String::from("."),
        String::from(""),
        String::from("a\\25"),
        String::from("a\\256"),
        String::from("a\\"),
    ] {
        assert_eq!(read(&text), None, "{text}");
    }
}

/// No parser but `json` reads an answer, no name is parsed by `Name::from_text`, no zone is
/// checked by `ZoneId::new`, which copies it. So a refusal leaves no copy in a buffer that nothing
/// wipes. Breaks: a reader that calls `serde_json`; a zone checked by `ZoneId::new`.
#[test]
fn the_readers_use_no_other_parser() {
    for (file, source) in [
        ("reply.rs", include_str!("../tsig/reply.rs")),
        ("json.rs", include_str!("../tsig/json.rs")),
    ] {
        for call in [
            "serde_json::",
            "serde::",
            "from_text(",
            "RawValue",
            "ZoneId::new(",
        ] {
            assert!(!source.contains(call), "{file} holds {call}");
        }
    }
}

/// A setting reads only in a form that names a key, with its index of up to ten digits, and a zone
/// only as a zone id. So a list or a refusal of a remove that holds other text in them, such as a
/// secret, does not read, and the words of this command never print it. Break: `setting` that
/// takes any word, or an index of five digits at most.
#[test]
fn a_setting_reads_only_in_a_form_that_names_a_key() {
    for good in [
        "notify_key",
        "primary_key",
        "transfer.allow[0].key",
        "transfer.allow[12].key[7]",
        "update.allow[3].key",
        "update.forward[99999].key[0]",
        "update.allow[123456].key",
        "update.allow[4294967295].key",
        "transfer.allow[123456].key",
    ] {
        assert_eq!(setting(good, true), Some(good), "{good}");
        assert_eq!(setting(good, false), None, "{good}");
    }
    for good in ["zones.notify_key", "zones.transfer.allow[2].key[1]"] {
        assert_eq!(setting(good, false), Some(good), "{good}");
        assert_eq!(setting(good, true), None, "{good}");
    }
    for bad in [
        "zones.primary_key",
        "zones.update.allow[0].key",
        "transfer.allow[01].key",
        "transfer.allow[].key",
        "transfer.allow[12345678901].key",
        "transfer.allow[0].key[8]",
        "transfer.allow[0].key[0][0]",
        "transfer.allow[0].keys",
        "transfer.allow[0]",
        "transfer.allow[0].key.c2VjcmV0",
        "c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3I=",
        "",
    ] {
        assert_eq!(setting(bad, true), None, "{bad}");
        assert_eq!(setting(bad, false), None, "{bad}");
    }
    let marker = "c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3I=";
    let listed = |used: &str| {
        format!(
            r#"{{"keys":[{{"name":"a.example","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1,"used_by":[{used}]}}],"fault":null}}"#
        )
    };
    let in_use = |used: &str| {
        format!(
            r#"{{"type":"/problems/tsig-key-in-use","title":"t","status":409,"detail":"d","used_by":[{used}]}}"#
        )
    };
    let good = r#"{"zone":"example-com","setting":"transfer.allow[0].key"}"#;
    assert!(list(listed(good).as_bytes()).is_some());
    assert!(super::in_use(in_use(good).as_bytes()).is_some());
    for used in [
        format!(r#"{{"zone":"example-com","setting":"{marker}"}}"#),
        format!(r#"{{"setting":"{marker}"}}"#),
        format!(r#"{{"zone":"{marker}","setting":"notify_key"}}"#),
        String::from(r#"{"zone":"Example-com","setting":"notify_key"}"#),
        String::from(r#"{"setting":"notify_key"}"#),
    ] {
        assert!(list(listed(&used).as_bytes()).is_none(), "{used}");
        assert!(super::in_use(in_use(&used).as_bytes()).is_none(), "{used}");
    }
}

/// The places of `[member]` and of a profile of a secondary catalog zone read in a zone, with the
/// index of a profile and of a rule of 0 to 15 and the index of a name of 0 to 7, and the replies of
/// a list and of a refused remove read with them. Each other form is refused: a rule of updates
/// under a table, an index past its bound or with a zero before it, a table twice, and a table in
/// `server.toml`. Breaks: a parser that refuses `member.primary_key`, and one that takes
/// `group[16].`.
#[test]
fn a_place_of_a_profile_reads_in_a_zone() {
    for good in [
        "member.primary_key",
        "member.notify_key",
        "member.transfer.allow[0].key",
        "member.transfer.allow[15].key[7]",
        "group[0].primary_key",
        "group[15].notify_key",
        "group[3].transfer.allow[2].key",
        "group[15].transfer.allow[15].key",
    ] {
        assert_eq!(setting(good, true), Some(good), "{good}");
        assert_eq!(setting(good, false), None, "{good}");
    }
    for bad in [
        "member.update.allow[0].key",
        "member.update.forward[0].key",
        "group[16].primary_key",
        "group[01].primary_key",
        "group[].primary_key",
        "group[0]primary_key",
        "member.transfer.allow[16].key",
        "member.transfer.allow[0].key[8]",
        "member.transfer.allow[0].key[07]",
        "member.member.primary_key",
        "member.zonemd",
        "group[0].group[0].primary_key",
    ] {
        assert_eq!(setting(bad, true), None, "{bad}");
        assert_eq!(setting(bad, false), None, "{bad}");
    }
    let listed = format!(
        r#"{{"keys":[{{"name":"a.example","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1,"used_by":[{}]}}],"fault":null}}"#,
        r#"{"zone":"catalog","setting":"member.primary_key"},{"zone":"catalog","setting":"group[2].transfer.allow[0].key"}"#
    );
    let read = list(listed.as_bytes()).expect("a list with the places of a profile");
    assert_eq!(read.keys[0].used_by.len(), 2);
    let in_use = r#"{"type":"/problems/tsig-key-in-use","title":"t","status":409,"detail":"d","used_by":[{"zone":"catalog","setting":"group[0].notify_key"}]}"#;
    assert!(super::in_use(in_use.as_bytes()).is_some());
}

fn reply_kind(body: &str) -> Option<Kind> {
    kind(body.as_bytes())
}

/// No `Debug` of a value of the reader or of a key or a use of the list holds text of the answer:
/// not a member name, not a string, not a number, not a name, a zone or a setting. Break: the text
/// of a string in the `Debug` of `Json`.
#[test]
fn no_debug_holds_text_of_the_answer() {
    let body = br#"{"keys":[{"name":"marker-n.example","algorithm":"hmac-sha256","secret_octets":32,"made":true,"created_at":1796032800,"used_by":[{"zone":"marker-z","setting":"transfer.allow[0].key"}],"MARKER-M":"MARKER-V","n":4242}],"fault":null}"#;
    let answer = json::object(body).unwrap();
    let read = list(body).unwrap();
    let added = added(
        br#"{"name":"marker-a.example","algorithm":"hmac-sha256","secret_octets":32,"made":true,"durable":true,"secret_base64":"c2VjcmV0IHNlY3JldCBzZWNyZXQgc2VjcmV0IHNlY3I="}"#,
    )
    .unwrap();
    let shown = format!("{answer:?} {:?} {read:?} {added:?}", answer.member("keys"));
    for marker in ["MARKER", "marker", "4242", "transfer", "hmac", "c2Vj"] {
        assert!(!shown.contains(marker), "{marker} in {shown}");
    }
    assert!(shown.contains("String(<"), "{shown}");
}

/// Each setting that `used_by` writes, in `server.toml` and in a `zone.toml` with the last index of
/// a rule, reads as a setting that names a key. A rule of updates has no cap of its own, so its
/// index here has six digits. Break: a form of `KeyUses` that the reader does not take, such as
/// `transfer.allow.0.key`, or an index of five digits at most.
#[test]
fn each_setting_that_used_by_writes_reads() {
    let name = || dns_proto::Name::from_text("xfr.example.com").unwrap();
    let rules = |count: usize| {
        let mut rules: Vec<zone::TransferRule> = (0..count - 1)
            .map(|at| {
                zone::TransferRule::new(vec![
                    dns_proto::IpNet::parse(&format!("10.0.{at}.0/24")).unwrap(),
                ])
                .unwrap()
            })
            .collect();
        rules.push(zone::TransferRule::with_keys(Vec::new(), vec![name()]).unwrap());
        zone::TransferRules::new(rules).unwrap()
    };
    let most = zone::TransferRules::MAX_RULES;
    let records = "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.example.\n";
    let zone = zone::Zone::read(
        zone::ZoneId::new(&"z".repeat(zone::ZoneId::MAX)).unwrap(),
        dns_proto::Name::from_text("home.example").unwrap(),
        records,
    )
    .unwrap()
    .with_overrides(zone::Overrides::new(None, None, None).with_transfer(Some(rules(most))));
    // 100,000 rules of updates by address, then one of the key, at the index 100000.
    let pattern = || vec![zone::NamePattern::parse("*.home.example").unwrap()];
    let by_address = zone::UpdateRule::new(
        vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()],
        pattern(),
        zone::UpdateTypes::Every,
        false,
    )
    .unwrap();
    let mut updates = vec![by_address; 100_000];
    updates.push(
        zone::UpdateRule::with_keys(
            Vec::new(),
            vec![name()],
            pattern(),
            zone::UpdateTypes::Every,
            true,
        )
        .unwrap(),
    );
    let zone = zone.with_policy(zone::UpdatePolicy::new(updates));
    let raw: settings::raw::Server = toml::from_str(&format!(
        "{}[[zones.transfer.allow]]\nkey = [\"xfr.example.com\"]\n",
        "[[zones.transfer.allow]]\nfrom = [\"192.0.2.1\"]\n".repeat(most - 1)
    ))
    .unwrap();
    let mut snapshot = settings::Snapshot::new(
        Revision::new(2),
        settings::Node::default(),
        settings::Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).unwrap()),
    );
    snapshot.server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    let uses = config::tsig_uses::KeyUses::of(&snapshot);
    let places = uses.of_key(&name());
    assert_eq!(places.len(), 3);
    for place in places {
        assert!(
            setting(&place.setting, place.zone.is_some()).is_some(),
            "{}",
            place.setting
        );
    }
    assert_eq!(places[0].setting, "zones.transfer.allow[15].key");
    assert_eq!(places[1].setting, "transfer.allow[15].key");
    assert_eq!(places[2].setting, "update.allow[100000].key");
}

/// The bound of the uses counts each setting of a key that the configuration can hold: the rules
/// of transfers in `server.toml` and in each zone, the rules of updates in each zone, the rules of
/// `[[update.forward]]` in each zone, the `notify_key` of each file, the `primary_key` of each
/// zone, and the places of the tables of each secondary catalog zone. The test of the largest list
/// below reads `MOST_USES`, so it cannot see a term left out of it. Breaks: the term of the rules
/// of updates, the term of the rules of forwards, the term of `notify_key`, the term of
/// `primary_key` and the term of the tables, each left out of `MOST_USES`.
#[test]
fn the_bound_of_the_uses_counts_the_rules_of_updates() {
    use super::super::online::MOST_USES;
    let transfers =
        (zone::MAX_ZONES + 1) * zone::TransferRules::MAX_RULES * zone::TransferRule::MAX_KEYS;
    let updates =
        zone::MAX_ZONES * zone::UpdatePolicy::MAX_KEYED_RULES * zone::UpdateRule::MAX_KEYS;
    let forwards = zone::MAX_ZONES * zone::UpdateForward::MAX_RULES * zone::TransferRule::MAX_KEYS;
    let notify_keys = zone::MAX_ZONES + 1;
    let primary_keys = zone::MAX_ZONES;
    let tables = zone::MAX_ZONES
        * (settings::zones::MAX_PROFILE_KEYS + 2 * (1 + settings::zones::MAX_PROFILES));
    assert_eq!(
        MOST_USES,
        transfers + updates + forwards + notify_keys + primary_keys + tables
    );
    assert_eq!(MOST_USES, 77_729);
}

/// The largest list that the constants allow reads within the bound of the answer and of its
/// values: 256 keys of the longest names, each escaped, and every setting that the rules can hold,
/// each of the longest zone id and half of them of the rules of updates. Breaks, each with its
/// `const` assertion taken out: `LIST_LIMIT` of 4 MiB, or `VALUES` of 100,000.
#[test]
fn the_largest_list_reads_within_its_bounds() {
    use super::super::online::{LIST_LIMIT, MOST_USES};
    // Each `\\DDD` is one octet: with the label of the index, about 128 octets in wire format.
    let label = "\\\\065".repeat(60);
    let name = format!("{label}.{}", "\\\\066".repeat(60));
    let per_key = MOST_USES / tadoru_core::TsigKeys::MAX + 1;
    let zone = "z".repeat(zone::ZoneId::MAX);
    // Half of the settings in the zone are of the rules of updates, at the longest index.
    let used: Vec<String> = (0..per_key)
        .map(|at| match at {
            0 => String::from(r#"{"setting":"zones.transfer.allow[15].key"}"#),
            at if at % 2 == 0 => {
                format!(r#"{{"zone":"{zone}","setting":"update.allow[4294967295].key"}}"#)
            }
            _ => format!(r#"{{"zone":"{zone}","setting":"group[15].transfer.allow[15].key"}}"#),
        })
        .collect();
    let used = used.join(",");
    let keys: Vec<String> = (0..tadoru_core::TsigKeys::MAX)
        .map(|at| {
            format!(
                r#"{{"name":"{at}.{name}","algorithm":"hmac-sha512","secret_octets":64,"made":true,"created_at":1796032800,"used_by":[{used}]}}"#
            )
        })
        .collect();
    let body = format!(r#"{{"keys":[{}],"fault":null}}"#, keys.join(","));
    assert!(body.len() <= LIST_LIMIT, "{} past {LIST_LIMIT}", body.len());
    assert!(per_key * tadoru_core::TsigKeys::MAX >= MOST_USES);
    let read = list(body.as_bytes()).expect("the largest list reads");
    assert_eq!(read.keys.len(), tadoru_core::TsigKeys::MAX);
    assert_eq!(read.keys[0].used_by.len(), per_key);
}
