//! The conditions `encrypted` and `client_certificate` of a rule of transfers: their checks, the
//! warnings of their channel, and the warnings of a family and of NOTIFY that read them.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use tadoru_core::Revision;

use dns_proto::{KeyPin, Name};
use zone::{NotifyTargets, Overrides, TransferRules, Zone, ZoneId, Zones};

use super::channel_warnings;
use crate::error::ConfigError;
use crate::node::Node;
use crate::revision_warnings::WarningCode;
use crate::transfer::{Work, rules_of, warnings_with};
use crate::zone_defaults::ZoneDefaults;

/// The two files that hold rules, with what comes before the rules and the name of a rule's table.
const FILES: [(&str, &str, &str); 2] = [
    ("server.toml", "", "zones.transfer.allow"),
    (
        "zones/home/zone.toml",
        "name = \"home.arpa\"\n",
        "transfer.allow",
    ),
];

/// The pin of the octets `fill` 32 times, in its text.
fn pin(fill: u8) -> String {
    KeyPin::new([fill; 32]).to_string()
}

/// `client_certificate` of the pins of `fills`.
fn pins(fills: impl IntoIterator<Item = u8>) -> String {
    let quoted: Vec<String> = fills
        .into_iter()
        .map(|fill| format!("{:?}", pin(fill)))
        .collect();
    format!("client_certificate = [{}]\n", quoted.join(", "))
}

/// The text of a file of `head` with one `[[table]]` block for each entry of `rules`.
fn text(head: &str, table: &str, rules: &[&str]) -> String {
    let mut text = head.to_string();
    for lines in rules {
        text.push_str(&format!("[[{table}]]\n{lines}"));
    }
    text
}

fn check(file: &str, text: &str) -> Result<(), ConfigError> {
    crate::check_file(Path::new(file), text)
}

/// The rules of the `[transfer]` table of `lines`, each a block of `[[transfer.allow]]`, read by
/// the reader of the file.
fn rules(lines: &[&str]) -> TransferRules {
    let raw: crate::raw::Zone =
        toml::from_str(&text("name = \"home.arpa\"\n", "transfer.allow", lines)).unwrap();
    rules_of(
        Path::new("zones/home/zone.toml"),
        "transfer.allow",
        raw.transfer.as_ref(),
    )
    .unwrap()
    .unwrap()
}

/// The `[zones]` table whose `query_from` is every address, with the blocks of `lines`.
fn defaults(lines: &[&str]) -> ZoneDefaults {
    let head = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    let raw: crate::raw::Server =
        toml::from_str(&text(head, "zones.transfer.allow", lines)).unwrap();
    crate::Server::validate(raw, Path::new("server.toml"))
        .unwrap()
        .zone_defaults()
        .clone()
}

/// The zone `id` at `id.example`, every address may ask it, with its own rules where given, and
/// its own NOTIFY targets where given.
fn zone(id: &str, own: Option<&[&str]>, notify: Option<&[&str]>) -> Zone {
    zone_asked(id, own, notify, &["0.0.0.0/0", "::/0"])
}

/// [`zone`] with its own `query_from` of `query_from`.
fn zone_asked(
    id: &str,
    own: Option<&[&str]>,
    notify: Option<&[&str]>,
    query_from: &[&str],
) -> Zone {
    let text = "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                @ IN NS ns.example.\n";
    let every: Vec<dns_proto::IpNet> = query_from
        .iter()
        .map(|net| dns_proto::IpNet::parse(net).unwrap())
        .collect();
    let notify = notify.map(|list| {
        NotifyTargets::new(
            list.iter()
                .map(|text| text.parse::<SocketAddr>().unwrap())
                .collect(),
        )
        .unwrap()
    });
    Zone::read(
        ZoneId::new(id).unwrap(),
        Name::from_text(&format!("{id}.example")).unwrap(),
        text,
    )
    .unwrap()
    .with_overrides(
        Overrides::new(None, None, Some(every))
            .with_transfer(own.map(|lines| match lines {
                [] => TransferRules::default(),
                lines => rules(lines),
            }))
            .with_notify(notify),
    )
}

fn set(zones: Vec<Zone>) -> Zones {
    Zones::new(zones, zone::Served::Upstream).unwrap()
}

/// `node.toml` of `lines`, with a certificate where a listener of TLS or QUIC needs one.
fn node(lines: &str) -> Node {
    let certificate = "tls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\n\
                       tls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n";
    let raw: crate::raw::Node = toml::from_str(&format!("{lines}{certificate}")).unwrap();
    Node::validate(raw, Path::new("node.toml")).unwrap()
}

/// A warning as a test reads it: the file, the code and the words.
type Said = (String, WarningCode, String);

/// The channel warnings of `zones` on `node` under `defaults`: the file, the code and the words.
fn channel(
    defaults: &ZoneDefaults,
    node: &Node,
    zones: &Zones,
) -> Vec<(String, WarningCode, String)> {
    channel_warnings(defaults, node, zones, &Default::default())
        .into_iter()
        .map(|(file, warning)| {
            (
                file.display().to_string(),
                warning.code(),
                warning.to_string(),
            )
        })
        .collect()
}

/// The words of a rule of no condition, and of a rule of `encrypted` alone.
const NO_CONDITION: &str = "names no network, no key and no pin. A rule names who can transfer \
                            the zone: the networks of `from`, the TSIG keys of `key`, the pins of \
                            `client_certificate`, or more than one";
const ENCRYPTED_ALONE: &str = "names `encrypted` and no network, no key and no pin, so it would \
                               allow every client over TLS or QUIC. A rule names who can transfer \
                               the zone: the networks of `from`, the TSIG keys of `key`, the pins \
                               of `client_certificate`, or more than one";

/// Each form of the two keys reads: `encrypted` with `from`, pins alone, and `encrypted = false`,
/// which reads as no key at all. A rule of pins with `encrypted = false` still needs an encrypted
/// channel. Breaks: `encrypted` read as false; `false` read as true; the pins dropped.
#[test]
fn each_form_of_the_two_keys_reads() {
    let read = rules(&[
        "from = [\"192.0.2.53\"]\nencrypted = true\n",
        &pins([1, 2]),
        "from = [\"192.0.2.54\"]\nencrypted = false\n",
        &format!("encrypted = false\n{}", pins([3])),
    ]);
    let [encrypted, pinned, unencrypted, pinned_false] = read.rules() else {
        panic!("four rules: {read:?}");
    };
    assert!(encrypted.encrypted());
    assert!(encrypted.client_keys().is_empty());
    assert!(!pinned.encrypted());
    assert_eq!(
        pinned.client_keys(),
        [KeyPin::new([1; 32]), KeyPin::new([2; 32])]
    );
    assert!(!unencrypted.encrypted_only());
    assert_eq!(
        *unencrypted,
        rules(&["from = [\"192.0.2.54\"]\n"]).rules()[0],
        "`encrypted = false` reads as no key"
    );
    assert!(pinned_false.encrypted_only());
    assert!(!pinned_false.encrypted());
}

/// Each refusal of the two keys names its place and says what is wrong, in the same words in both
/// files, through the check that `tadoru config validate` and the write path run. The refused rule
/// is the second, after a good one, so the place names its index. Each has its control: eight pins,
/// pins with `encrypted = false`, and `encrypted` with `from` load. Breaks: no check of `encrypted`
/// alone; a bound of 9; the index of a place off by one; no check of a pin named twice; no read of
/// a pin by `KeyPin::from_text`.
#[test]
fn each_refusal_of_the_two_keys_names_its_place_in_both_files() {
    let good = "from = [\"192.0.2.53\"]\n";
    let bad =
        |at: usize, text: &str| format!("client_certificate = [{:?}, {text:?}]\n", pin(at as u8));
    // The words repeat no part of the text, which can be a key pasted into the wrong field.
    let not_a_pin = |_: &str| {
        String::from(
            "is not a pin. A pin is the SHA-256 of the SubjectPublicKeyInfo of a certificate, in \
             padded standard base64: 44 characters",
        )
    };
    let short = &pin(9)[..43];
    let url = pin(0xfb).replace('+', "-").replace('/', "_");
    let spaced = format!(" {}", &pin(9)[1..]);
    for (file, head, table) in FILES {
        let cases: Vec<(String, String, String)> = vec![
            (String::new(), String::new(), NO_CONDITION.to_owned()),
            (
                String::from("encrypted = false\n"),
                String::new(),
                NO_CONDITION.to_owned(),
            ),
            (
                String::from("encrypted = true\n"),
                String::new(),
                ENCRYPTED_ALONE.to_owned(),
            ),
            (
                String::from("client_certificate = []\n"),
                String::from(".client_certificate"),
                String::from("names no pin. Write 1 to 8 pins, or take out `client_certificate`"),
            ),
            (
                pins(0..9),
                String::from(".client_certificate"),
                String::from("holds 9 pins, and it takes 8 at most"),
            ),
            (
                pins(0..12),
                String::from(".client_certificate"),
                String::from("holds 12 pins, and it takes 8 at most"),
            ),
            (
                bad(1, short),
                String::from(".client_certificate[1]"),
                not_a_pin(short),
            ),
            (
                bad(1, &url),
                String::from(".client_certificate[1]"),
                not_a_pin(&url),
            ),
            (
                bad(1, &spaced),
                String::from(".client_certificate[1]"),
                not_a_pin(&spaced),
            ),
            (
                format!("from = [\"192.0.2.53\"]\n{}", pins([4, 5, 4])),
                String::from(".client_certificate[2]"),
                format!("{} is named twice in this list", pin(4)),
            ),
        ];
        for (lines, under, words) in cases {
            let refused = check(file, &text(head, table, &[good, &lines])).unwrap_err();
            assert_eq!(
                refused.setting.as_deref(),
                Some(format!("{table}[1]{under}").as_str()),
                "{file}: {lines}"
            );
            assert_eq!(refused.problem, words, "{file}: {lines}");
        }
        // A wrong type is refused at the key of the rule, with the fixed words of a setting of
        // transfers over TLS, since a rule is a part of `transfer`.
        for (lines, key, words) in [
            (
                "from = [\"192.0.2.53\"]\nencrypted = \"yes\"\n",
                "encrypted",
                crate::xot_input::WORDS,
            ),
            (
                "client_certificate = \"x\"\n",
                "client_certificate",
                crate::xot_input::WORDS,
            ),
        ] {
            let refused = check(file, &text(head, table, &[good, lines])).unwrap_err();
            assert_eq!(
                refused.setting.as_deref(),
                Some(format!("{table}[1].{key}").as_str()),
                "{file}: {lines}: {refused}"
            );
            assert_eq!(refused.problem, words, "{file}: {lines}");
        }
        for lines in [
            pins(0..8),
            format!("encrypted = false\n{}", pins([1])),
            String::from("from = [\"192.0.2.53\"]\nencrypted = true\n"),
            format!("key = [\"xfr.example\"]\nencrypted = true\n{}", pins([1])),
        ] {
            check(file, &text(head, table, &[good, &lines]))
                .unwrap_or_else(|refused| panic!("{file}: {lines}: {refused}"));
        }
    }
}

/// The smallest secondary catalog zone, as its tests write it.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";

fn checked(text: &str) -> Result<crate::zones::ZoneMeta, ConfigError> {
    let raw: crate::raw::Zone = toml::from_str(text).expect("a zone.toml that parses");
    crate::zones::validate_meta(&raw, Path::new(crate::zones::META))
}

/// A rule of `[member]` or of a `[[group]]` names neither key in this build, at the place of the
/// key, `encrypted = false` included. The control: the same rule with `from` alone is taken, and
/// the `zone.toml` of a secondary, which a member writes, takes both keys. Break: the refusal left
/// out.
#[test]
fn a_rule_of_a_profile_names_no_channel_in_this_build() {
    let words = "a rule of a member names no channel and no client certificate in this build. \
                 Write the rule in the zone.toml of the member";
    for (group, place) in [(false, "member"), (true, "group[0]")] {
        let head = match group {
            false => format!("{CATALOG}[member]\n"),
            true => format!("{CATALOG}[[group]]\nname = \"a\"\n"),
        };
        let table = if group {
            "group.transfer"
        } else {
            "member.transfer"
        };
        for (lines, key) in [
            (String::from("encrypted = true\n"), "encrypted"),
            (String::from("encrypted = false\n"), "encrypted"),
            (pins([1]), "client_certificate"),
        ] {
            let text = format!(
                "{head}[[{table}.allow]]\nfrom = [\"192.0.2.53\"]\n[[{table}.allow]]\n\
                 from = [\"198.51.100.0/24\"]\n{lines}"
            );
            let refused = checked(&text).unwrap_err();
            assert_eq!(
                refused.setting.as_deref(),
                Some(format!("{place}.transfer.allow[1].{key}").as_str()),
                "{text}"
            );
            assert_eq!(refused.problem, words, "{text}");
            let plain = text.replace(&lines, "");
            checked(&plain).unwrap_or_else(|refused| panic!("{plain}: {refused}"));
        }
    }
    let secondary = format!(
        "name = \"member.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n\
         [[transfer.allow]]\nfrom = [\"198.51.100.0/24\"]\nencrypted = true\n\
         [[transfer.allow]]\n{}",
        pins([2])
    );
    checked(&secondary).unwrap_or_else(|refused| panic!("{refused}"));
}

/// A `[[update.forward]]` rule takes neither key: its table refuses them as keys it does not know,
/// through the check of the file. The control: the same rule without them is taken. A guard of a
/// fact of today, with no break.
#[test]
fn a_rule_of_a_forward_takes_neither_key() {
    let head = "name = \"member.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n\
                [[update.forward]]\nkey = [\"k.example\"]\n";
    check("zones/member/zone.toml", head).unwrap_or_else(|refused| panic!("{refused}"));
    for (lines, key) in [
        (String::from("encrypted = true\n"), "encrypted"),
        (pins([1]), "client_certificate"),
    ] {
        let text = format!("{head}{lines}");
        let refused = check("zones/member/zone.toml", &text).unwrap_err();
        assert!(
            refused
                .to_string()
                .contains(&format!("unknown field `{key}`"))
                || refused.to_string().contains(&format!("\"{key}\"")),
            "{refused}"
        );
    }
}

/// Each warning of the channel comes beside its control, with its file. The mix warns in both
/// orders, and for a rule of pins beside a plain one. The rule that proves no client warns for
/// `encrypted` with `from` alone and with `key` alone, and not with both or with a pin. The
/// listener warns on a node with neither listener, for `encrypted` and for pins, and not on a node
/// with `tls_listen` alone or `quic_listen` alone. A zone turned off, a zone with no rule, and a
/// zone of plain rules give none. Breaks: the mix read from the first rule alone; the proof read
/// as `from` OR `key`; the listener read from `tls_listen` alone.
#[test]
fn each_warning_of_the_channel_comes_beside_its_control() {
    let none = Node::default();
    let tls = node("tls_listen = [\"192.0.2.1:853\"]\n");
    let quic = node("quic_listen = [\"192.0.2.1:853\"]\n");
    let open = defaults(&[]);
    let at = |id: &str| format!("zones/{id}/zone.toml");
    let mixed = |id: &str| {
        (
            at(id),
            WarningCode::TransferMixedChannels,
            format!(
                "zone {id} has a transfer rule that needs TLS or QUIC and a transfer rule that takes \
         plain TCP, which permits transfers in clear text, subject to the other transfer checks"
            ),
        )
    };
    let unproven = |id: &str| {
        (
            at(id),
            WarningCode::TransferUnprovenClient,
            format!(
                "zone {id} has a transfer rule that needs TLS or QUIC and proves no client: RFC 9103 asks \
         for a client certificate, or an address and a key"
            ),
        )
    };
    let listener = |id: &str| {
        (
            String::from("node.toml"),
            WarningCode::TransferNoEncryptedListener,
            format!(
                "zone {id} has a transfer rule that needs TLS or QUIC, and this node has no TLS or QUIC \
         listener"
            ),
        )
    };
    let proven = "from = [\"192.0.2.53\"]\nkey = [\"xfr.example\"]\nencrypted = true\n";
    let plain = "from = [\"192.0.2.53\"]\n";
    let pin_rule = pins([1]);
    let pin_on = format!("encrypted = true\n{pin_rule}");
    let cases: Vec<(&str, Vec<&str>, Vec<Said>)> = vec![
        ("first", vec![proven, plain], vec![mixed("first")]),
        ("second", vec![plain, proven], vec![mixed("second")]),
        ("pinned", vec![&pin_rule, plain], vec![mixed("pinned")]),
        ("both", vec![proven, &pin_rule], vec![]),
        ("plain", vec![plain, "key = [\"xfr.example\"]\n"], vec![]),
        (
            "from",
            vec!["from = [\"192.0.2.53\"]\nencrypted = true\n"],
            vec![unproven("from")],
        ),
        (
            "key",
            vec!["key = [\"xfr.example\"]\nencrypted = true\n"],
            vec![unproven("key")],
        ),
        ("proven", vec![proven], vec![]),
        ("pin", vec![&pin_rule], vec![]),
        ("pin-on", vec![&pin_on], vec![]),
    ];
    for (id, own, expected) in &cases {
        let zones = set(vec![zone(id, Some(own), None)]);
        for on in [&tls, &quic] {
            assert_eq!(channel(&open, on, &zones), *expected, "{id}");
        }
        let mut alone = expected.clone();
        if own
            .iter()
            .any(|lines| lines.contains("encrypted = true") || lines.contains("client_certificate"))
        {
            alone.push(listener(id));
        }
        assert_eq!(
            channel(&open, &none, &zones),
            alone,
            "{id} with no listener"
        );
    }
    // The controls of the zone: turned off, no rule, and the rules of `[zones]`, whose file is
    // `server.toml`.
    let off = set(vec![
        zone(
            "off",
            Some(&["from = [\"192.0.2.53\"]\nencrypted = true\n"]),
            None,
        )
        .with_enabled(false),
    ]);
    assert_eq!(channel(&open, &none, &off), []);
    let closed = set(vec![zone("closed", Some(&[]), None)]);
    assert_eq!(
        channel(
            &defaults(&["from = [\"192.0.2.53\"]\nencrypted = true\n"]),
            &none,
            &closed
        ),
        []
    );
    let inherits = set(vec![zone("inherits", None, None)]);
    let server = defaults(&[proven, plain]);
    assert_eq!(
        channel(&server, &tls, &inherits),
        [(
            String::from("server.toml"),
            WarningCode::TransferMixedChannels,
            mixed("inherits").2
        )]
    );
}

/// The two warnings of a family count no rule with a pin, which reaches the holders of a client key
/// alone. `encrypted` alone still counts: it lets in every client of the network over TLS or QUIC.
/// Each beside its control without the pin. Break: the family read from the rules without `key`,
/// pins included.
#[test]
fn the_warnings_of_a_family_count_no_rule_with_a_pin() {
    let open = defaults(&[]);
    let warned = |own: &[&str]| -> Vec<String> {
        warnings_with(
            &open,
            &set(vec![zone("home", Some(own), None)]),
            &mut Work::default(),
        )
        .into_iter()
        .map(|(_, warning)| warning.to_string())
        .collect()
    };
    let pinned = pins([1]);
    for (from, words) in [
        (
            "from = [\"0.0.0.0/0\"]\n",
            "zone home can be transferred by every address of IPv4",
        ),
        (
            "from = [\"10.0.0.0/7\"]\n",
            "zone home can be transferred by 10.0.0.0/7, a network wider than a /8 of IPv4",
        ),
    ] {
        assert_eq!(warned(&[from]), [words], "{from}");
        assert_eq!(
            warned(&[&format!("{from}encrypted = true\n")]),
            [words],
            "{from}"
        );
        assert_eq!(
            warned(&[&format!("{from}{pinned}")]),
            Vec::<String>::new(),
            "{from}"
        );
    }
}

/// A NOTIFY target that a rule with `encrypted`, or with `key` and `encrypted`, names by address
/// can transfer the zone, so it gets no `NotifyWarning::Refused`, nor under a rule of pins alone. A
/// target outside every `from` gets it, and so does a target inside `from` that `query_from`
/// refuses. Break: `reach` that leaves out a rule that needs an encrypted channel.
#[test]
fn a_notify_target_that_an_encrypted_rule_names_is_not_refused() {
    let open = defaults(&[]);
    let refused = |own: &[&str], target: &str, query_from: Option<&str>| -> bool {
        let zone = match query_from {
            Some(net) => zone_asked("home", Some(own), Some(&[target]), &[net]),
            None => zone("home", Some(own), Some(&[target])),
        };
        crate::notify::warnings(&open, &Node::default(), &set(vec![zone]))
            .iter()
            .any(|(_, warning)| matches!(warning, crate::notify::NotifyWarning::Refused { .. }))
    };
    let encrypted = "from = [\"192.0.2.0/24\"]\nencrypted = true\n";
    let keyed = "from = [\"192.0.2.0/24\"]\nkey = [\"xfr.example\"]\nencrypted = true\n";
    let pinned = pins([1]);
    assert!(!refused(&[encrypted], "192.0.2.53:53", None));
    assert!(!refused(&[keyed], "192.0.2.53:53", None));
    assert!(!refused(&[&pinned], "198.51.100.53:53", None));
    assert!(refused(&[encrypted], "198.51.100.53:53", None));
    assert!(refused(&[keyed], "198.51.100.53:53", None));
    assert!(refused(&[encrypted], "192.0.2.53:53", Some("10.0.0.0/8")));
}

/// The list of a revision holds the warnings of the channel after those of the transfers, each with
/// its file, its code and its words, and the log writes the same. Breaks: the chain of the channel
/// left out; the channel put before the transfers; the codes of two cases swapped.
#[test]
fn the_list_of_a_revision_holds_the_channel_after_the_transfers() {
    let raw: crate::raw::Server =
        toml::from_str("[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n").unwrap();
    let server = crate::Server::validate(raw, Path::new("server.toml")).unwrap();
    let zones = set(vec![zone(
        "home",
        Some(&[
            "from = [\"0.0.0.0/0\"]\n",
            "from = [\"10.0.0.0/8\"]\nencrypted = true\n",
        ]),
        None,
    )]);
    let snapshot = crate::Snapshot::new(
        Revision::new(1),
        Node::default(),
        server,
        crate::Blocking::default(),
        crate::clients::Checked::default(),
        BTreeMap::new(),
        Arc::new(zones),
    );
    let list = crate::revision_warnings::revision_warnings(None, &snapshot, None);
    let said: Vec<(String, WarningCode, String)> = list
        .iter()
        .map(|warning| {
            (
                warning.file.display().to_string(),
                warning.code,
                warning.detail.clone(),
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            (
                String::from("zones/home/zone.toml"),
                WarningCode::TransferWholeFamily,
                String::from("zone home can be transferred by every address of IPv4"),
            ),
            (
                String::from("zones/home/zone.toml"),
                WarningCode::TransferMixedChannels,
                String::from(
                    "zone home has a transfer rule that needs TLS or QUIC and a transfer rule \
                     that takes plain TCP, which permits transfers in clear text, subject to the \
                     other transfer checks"
                ),
            ),
            (
                String::from("zones/home/zone.toml"),
                WarningCode::TransferUnprovenClient,
                String::from(
                    "zone home has a transfer rule that needs TLS or QUIC and proves no client: \
                     RFC 9103 asks for a client certificate, or an address and a key"
                ),
            ),
            (
                String::from("node.toml"),
                WarningCode::TransferNoEncryptedListener,
                String::from(
                    "zone home has a transfer rule that needs TLS or QUIC, and this node has no \
                     TLS or QUIC listener"
                ),
            ),
        ]
    );
    let words: Vec<String> = [
        WarningCode::TransferMixedChannels,
        WarningCode::TransferUnprovenClient,
        WarningCode::TransferNoEncryptedListener,
    ]
    .into_iter()
    .map(|code| {
        serde_json::to_value(code)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    })
    .collect();
    assert_eq!(
        words,
        [
            "transfer_mixed_channels",
            "transfer_unproven_client",
            "transfer_no_encrypted_listener"
        ]
    );
}

/// The read of `[zones]` that `GET /api/server` answers holds both keys, `encrypted` always, and
/// reads back to the same rules, so a read sent back keeps a rule that needs TLS or QUIC. Breaks:
/// the read drops `encrypted`; the read drops the pins.
#[test]
fn the_server_read_holds_both_keys_and_reads_back() {
    let lines = [
        String::from("from = [\"192.0.2.53\"]\nencrypted = true\n"),
        pins([1, 2]),
        String::from("key = [\"xfr.example\"]\n"),
    ];
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let text = text("", "zones.transfer.allow", &lines);
    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, Path::new("server.toml")).unwrap()
    };
    let server = read(&text);
    let answer = serde_json::to_value(crate::raw::Server::from(&server)).unwrap();
    assert_eq!(
        answer["zones"]["transfer"]["allow"],
        serde_json::json!([
            {"from": ["192.0.2.53"], "key": null, "encrypted": true, "client_certificate": null},
            {"from": null, "key": null, "encrypted": false, "client_certificate": [pin(1), pin(2)]},
            {"from": null, "key": ["xfr.example"], "encrypted": false, "client_certificate": null},
        ])
    );
    let again = toml::to_string(&crate::raw::Server::from(&server)).unwrap();
    assert_eq!(read(&again).zone_defaults(), server.zone_defaults());
}

/// The encrypted secondaries `ids`, each with one primary over TLS, as a revision carries them.
fn copies(ids: &[&str]) -> crate::zones::EncryptedSecondaries {
    ids.iter()
        .map(|id| {
            let raw: crate::raw::Zone = toml::from_str(
                "name = \"x.example\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.53\"]\n",
            )
            .unwrap();
            let checked = crate::zones::validate_meta(&raw, Path::new("zone.toml")).unwrap();
            let crate::zones::ZoneKind::Secondary(secondary) = checked.kind() else {
                panic!("a secondary");
            };
            let crate::zones::PrimaryChannel::Encrypted(encrypted) = secondary.channel().clone()
            else {
                panic!("encrypted");
            };
            (ZoneId::new(id).unwrap(), *encrypted)
        })
        .collect()
}

/// [`channel`] with the encrypted secondaries `ids`.
fn channel_of_copies(
    defaults: &ZoneDefaults,
    node: &Node,
    zones: &Zones,
    ids: &[&str],
) -> Vec<Said> {
    channel_warnings(defaults, node, zones, &copies(ids))
        .into_iter()
        .map(|(file, warning)| {
            (
                file.display().to_string(),
                warning.code(),
                warning.to_string(),
            )
        })
        .collect()
}

/// The words of the third warning for `id`.
fn plain_copy(id: &str) -> String {
    format!(
        "zone {id} is configured to take its copy over TLS or QUIC, and its transfer rules allow \
         plain TCP"
    )
}

/// A secondary whose copy comes over TLS or QUIC and whose rules take plain TCP warns, at the file
/// of its rules. Controls: the same zone with every rule encrypted, and a plain secondary with the
/// plain rule. Breaks: the warning never; the warning with every rule encrypted.
#[test]
fn a_copy_over_tls_with_a_plain_rule_warns() {
    let node = node("tls_listen = [\"192.0.2.1:853\"]\n");
    let plain = ["from = [\"192.0.2.0/24\"]\n"];
    let encrypted = ["from = [\"192.0.2.0/24\"]\nkey = [\"xfr.example.\"]\nencrypted = true\n"];
    let zones = set(vec![zone("home", Some(&plain), None)]);
    let said = channel_of_copies(&defaults(&[]), &node, &zones, &["home"]);
    assert_eq!(
        said,
        [(
            String::from("zones/home/zone.toml"),
            WarningCode::TransferPlainCopy,
            plain_copy("home"),
        )]
    );
    let zones = set(vec![zone("home", Some(&encrypted), None)]);
    assert!(
        channel_of_copies(&defaults(&[]), &node, &zones, &["home"]).is_empty(),
        "every rule encrypted"
    );
    let zones = set(vec![zone("home", Some(&plain), None)]);
    assert!(
        channel_of_copies(&defaults(&[]), &node, &zones, &[]).is_empty(),
        "a plain secondary"
    );
    // The rules of `[zones]` give the file `server.toml`.
    let zones = set(vec![zone("home", None, None)]);
    let said = channel_of_copies(&defaults(&plain), &node, &zones, &["home"]);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, "server.toml");
    assert_eq!(said[0].1, WarningCode::TransferPlainCopy);
}

/// In one zone the four warnings come in the order of the table: the mix, the rule that proves no
/// client, the copy, then the listener.
#[test]
fn the_four_warnings_of_one_zone_come_in_order() {
    let rules = [
        "from = [\"192.0.2.0/24\"]\nencrypted = true\n",
        "from = [\"198.51.100.0/24\"]\n",
    ];
    let zones = set(vec![zone("home", Some(&rules), None)]);
    let codes: Vec<WarningCode> = channel_of_copies(&defaults(&[]), &node(""), &zones, &["home"])
        .into_iter()
        .map(|(_, code, _)| code)
        .collect();
    assert_eq!(
        codes,
        [
            WarningCode::TransferMixedChannels,
            WarningCode::TransferUnprovenClient,
            WarningCode::TransferPlainCopy,
            WarningCode::TransferNoEncryptedListener,
        ]
    );
}
