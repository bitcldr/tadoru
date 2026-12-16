//! `notify_key`: its read in `zone.toml` and in `[zones]`, the kinds that refuse it, which key a
//! zone takes, and the warning of a key that the set does not hold. The refusals come first in
//! each test, each beside its control.

use std::path::{Path, PathBuf};

use dns_proto::Name;
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};
use zone::{Overrides, Zone, ZoneId, Zones};

use crate::transfer::{TransferWarning, key_warnings};
use crate::zone_defaults::ZoneDefaults;

const ZONE: &str = "zones/home/zone.toml";

/// The heads of a `zone.toml` of each kind that sends a NOTIFY.
const SENDERS: [(&str, &str); 4] = [
    ("a primary", "name = \"home.arpa\"\n"),
    (
        "a secondary",
        "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
    ),
    (
        "a catalog zone",
        "name = \"catalog.invalid\"\nkind = \"catalog\"\n",
    ),
    (
        "a secondary catalog zone",
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n",
    ),
];

fn check(file: &str, text: &str) -> Result<(), crate::error::ConfigError> {
    crate::check_file(Path::new(file), text)
}

/// The key that the `zone.toml` of `text` names, read by the reader of the file.
fn zone_key(text: &str) -> Option<Name<'static>> {
    let raw: crate::raw::Zone = toml::from_str(text).unwrap();
    let path = Path::new(ZONE);
    let meta = crate::zones::validate_meta(&raw, path).unwrap();
    crate::zones::overrides_of(&raw, &meta, path)
        .unwrap()
        .notify_key()
        .cloned()
}

/// The `[zones]` table of `lines`.
fn defaults(lines: &str) -> ZoneDefaults {
    let raw: crate::raw::Server = toml::from_str(&format!("[zones]\n{lines}")).unwrap();
    crate::Server::validate(raw, Path::new("server.toml"))
        .unwrap()
        .zone_defaults()
        .clone()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// A key name of `octets` octets in wire format, of labels of `a` under `example`.
fn long_name(octets: usize) -> String {
    let mut left = octets - 9;
    let mut labels = Vec::new();
    while left > 0 {
        let mut len = (left - 1).min(63);
        if left - (len + 1) == 1 {
            len -= 1;
        }
        labels.push("a".repeat(len));
        left -= len + 1;
    }
    let text = format!("{}.example", labels.join("."));
    assert_eq!(name(&text).wire_len(), octets);
    text
}

/// Each refusal of `notify_key` names its setting, in both files, through the check that `tadoru
/// config validate` and the write path run: a name that does not read, the root, and a name of
/// 129 octets. The control: 128 octets read, in `zone.toml` of each kind that sends a NOTIFY and in
/// `[zones]`, with or without the last dot, and are kept in lower case. Break: the root let
/// through.
#[test]
fn notify_key_reads_in_each_file_and_refuses_a_bad_name() {
    let too_long = long_name(129);
    for (file, head, setting) in [
        (ZONE, SENDERS[0].1, "notify_key"),
        ("server.toml", "[zones]\n", "zones.notify_key"),
    ] {
        for (value, why) in [
            ("a..b", "is not a domain name"),
            (".", "a key name cannot be the root"),
            (too_long.as_str(), "at most 128 octets"),
        ] {
            let text = format!("{head}notify_key = {value:?}\n");
            let refused = check(file, &text).expect_err(&text).to_string();
            assert!(refused.contains(setting), "{refused}");
            assert!(refused.contains(why), "{refused}");
        }
        let text = format!("{head}notify_key = {:?}\n", long_name(128));
        check(file, &text).unwrap();
    }
    for (kind, head) in SENDERS {
        let text = format!("{head}notify_key = \"Notify.Example.\"\n");
        check(ZONE, &text).unwrap_or_else(|error| panic!("{kind}: {error}"));
        let wire = name("notify.example.").wire().to_vec();
        let read = zone_key(&text).expect("the key of the zone");
        assert_eq!(read.wire(), &wire[..], "{kind}: kept in lower case");
    }
    assert_eq!(
        zone_key(&format!(
            "{}notify_key = \"notify.example\"\n",
            SENDERS[0].1
        )),
        Some(name("notify.example."))
    );
    assert_eq!(zone_key(SENDERS[0].1), None);
    let zones = defaults("notify_key = \"Notify.Example\"\n");
    assert_eq!(
        zones.notify_key().map(|key| key.wire().to_vec()),
        Some(name("notify.example.").wire().to_vec())
    );
    assert_eq!(defaults("").notify_key(), None);
}

/// A stub sends no NOTIFY and refuses `notify_key` with the words of a primary or a secondary; a
/// local root answers no client and refuses it; `[member]` and `[[group]]` of a secondary catalog
/// zone refuse it in this build. The control is each kind of [`SENDERS`] above. Break: no refusal
/// of a stub.
#[test]
fn the_kinds_that_send_no_notify_refuse_notify_key() {
    let stub = "name = \"home.arpa\"\nkind = \"stub\"\nnotify_key = \"notify.example\"\n";
    let refused = check(ZONE, stub).unwrap_err().to_string();
    assert!(refused.contains("notify_key"), "{refused}");
    assert!(
        refused.contains("is a key of a primary or a secondary zone"),
        "{refused}"
    );
    let root = "name = \".\"\nkind = \"local_root\"\nnotify_key = \"notify.example\"\n";
    let refused = check(ZONE, root).unwrap_err().to_string();
    assert!(refused.contains("notify_key"), "{refused}");
    assert!(
        refused.contains("a local root answers no client"),
        "{refused}"
    );
    let catalog = SENDERS[3].1;
    for (table, setting) in [
        ("[member]\n", "member.notify_key"),
        ("[[group]]\nname = \"g\"\n", "group[0].notify_key"),
    ] {
        let text = format!("{catalog}{table}notify_key = \"notify.example\"\n");
        let refused = check(ZONE, &text).unwrap_err().to_string();
        assert!(refused.contains(setting), "{refused}");
        assert!(
            refused.contains("a member names no key from its catalog in this build"),
            "{refused}"
        );
    }
}

/// The zone at `id.example`, with `overrides`.
fn zone(id: &str, overrides: Overrides) -> Zone {
    let text = "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                @ IN NS ns.example.\n";
    Zone::read(
        ZoneId::new(id).unwrap(),
        name(&format!("{id}.example")),
        text,
    )
    .unwrap()
    .with_overrides(overrides)
}

/// The overrides of a zone with its own `notify_key` where `key` names one.
fn keyed(key: Option<&str>) -> Overrides {
    Overrides::new(None, None, None).with_notify_key(key.map(name))
}

/// A zone takes its own `notify_key` over that of `[zones]`, and that of `[zones]` where it names
/// none, whatever its notify list. With neither, no key. Break: the key of the zone alone.
#[test]
fn a_zone_takes_its_own_key_and_else_that_of_zones() {
    let zones = defaults("notify_key = \"all.example\"\n");
    let none = defaults("");
    let own = zone("own", keyed(Some("own.example")));
    let listed = zone(
        "listed",
        keyed(None).with_notify(zone::NotifyTargets::new(vec![
            "192.0.2.53:53".parse().unwrap(),
        ])),
    );
    assert_eq!(
        super::key_of(&own, &zones),
        Some(&name("own.example")),
        "the zone's own"
    );
    assert_eq!(
        super::key_of(&listed, &zones),
        Some(&name("all.example")),
        "a zone with its own list and no key takes the key of [zones]"
    );
    assert_eq!(super::key_of(&listed, &none), None);
    assert_eq!(super::key_of(&own, &none), Some(&name("own.example")));
}

/// A set of the keys `names`.
fn keys(names: &[&str]) -> TsigKeys {
    let mut keys = TsigKeys::new();
    for one in names {
        keys.add(TsigKey::new(&name(one), TsigAlgorithm::HmacSha256, &[7; 32]).unwrap())
            .unwrap();
    }
    keys
}

/// A `notify_key` that the set does not hold warns once for its file, in the words of a NOTIFY that
/// stops: `[zones]` and a zone, a zone turned off too. A zone whose rule names the same key warns
/// twice, once for the rule and once for the NOTIFY. A key that the set holds, in another case,
/// warns nothing. Break: no read of `notify_key` in the warnings.
#[test]
fn a_notify_key_that_the_set_does_not_hold_warns() {
    let raw: crate::raw::Server = toml::from_str(
        "[zones]\nnotify_key = \"gone.example\"\n[[zones.transfer.allow]]\nkey = [\"held.example\"]\n",
    )
    .unwrap();
    let zones_table = crate::Server::validate(raw, Path::new("server.toml"))
        .unwrap()
        .zone_defaults()
        .clone();
    let rules = zone::TransferRules::new(vec![
        zone::TransferRule::with_keys(Vec::new(), vec![name("lost.example")]).unwrap(),
    ]);
    let set = Zones::new(
        vec![
            zone("home", keyed(Some("lost.example")).with_transfer(rules)),
            zone("off", keyed(Some("lost.example"))).with_enabled(false),
            zone("held", keyed(Some("HELD.example"))),
            zone("plain", keyed(None)),
        ],
        zone::Served::Upstream,
    )
    .unwrap();
    let said: Vec<(PathBuf, String)> = key_warnings(&zones_table, &set, &keys(&["held.example"]))
        .into_iter()
        .map(|(path, warning)| (path, warning.to_string()))
        .collect();
    assert_eq!(
        said,
        [
            (
                PathBuf::from("server.toml"),
                String::from(
                    "[zones] names the key gone.example for the NOTIFY of its zones, which this \
                     server does not hold, so they send no NOTIFY"
                )
            ),
            (
                PathBuf::from("zones/home/zone.toml"),
                String::from(
                    "zone home names the key lost.example, which this server does not hold"
                )
            ),
            (
                PathBuf::from("zones/home/zone.toml"),
                String::from(
                    "zone home names the key lost.example for its NOTIFY, which this server does \
                     not hold, so it sends no NOTIFY"
                )
            ),
            (
                PathBuf::from("zones/off/zone.toml"),
                String::from(
                    "zone off names the key lost.example for its NOTIFY, which this server does \
                     not hold, so it sends no NOTIFY"
                )
            ),
        ]
    );
    let every = keys(&["held.example", "gone.example", "lost.example"]);
    assert!(key_warnings(&zones_table, &set, &every).is_empty());
}

/// The words of a `notify_key` that the set does not hold, for a zone and for `[zones]`.
#[test]
fn the_words_of_a_missing_notify_key() {
    let key = name("notify.example.com");
    let zone = TransferWarning::UnheldNotifyKey {
        id: Some(ZoneId::new("home").unwrap()),
        key: key.clone(),
    };
    assert_eq!(
        zone.to_string(),
        "zone home names the key notify.example.com for its NOTIFY, which this server does not \
         hold, so it sends no NOTIFY"
    );
    let server = TransferWarning::UnheldNotifyKey { id: None, key };
    assert!(
        server
            .to_string()
            .starts_with("[zones] names the key notify.example.com for the NOTIFY of its zones")
    );
}
