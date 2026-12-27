#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Value as Json, json};

use super::classes::Class;
use super::{
    KeptChanges, KeptFile, KeptPart, MAX_KEPT_BYTES, NotKept, kept_lines, kept_values, walked,
};
use crate::raw;

const FILES: [&str; 6] = [
    "node.toml",
    "server.toml",
    "blocking.toml",
    "clients.toml",
    "sign-in.toml",
    "zones/lab/zone.toml",
];

fn kept(path: &str, before: &str, after: &str) -> KeptFile {
    let mut room = MAX_KEPT_BYTES;
    let sides = (Some(before.as_bytes()), Some(after.as_bytes()));
    let kept = walked(Path::new(path), sides.0, sides.1, &mut room);
    let Ok(KeptPart::Values(file)) = kept else {
        panic!("the values are kept: {kept:?}");
    };
    file
}

fn json_of(file: &KeptFile) -> Json {
    serde_json::to_value(file).unwrap()
}

/// The keys of a type of `raw`, from its schema.
fn keys_of<T: utoipa::PartialSchema>() -> BTreeSet<String> {
    let schema = serde_json::to_value(T::schema()).unwrap();
    let keys = schema["properties"].as_object().expect("a table has keys");
    keys.keys().cloned().collect()
}

/// The keys of the table at `place`, a dotted name in the file at `path`.
fn classes_at(path: &str, place: &str) -> &'static [(&'static str, Class)] {
    let mut keys = Class::of_file(Path::new(path)).unwrap();
    for part in place.split('.').filter(|part| !part.is_empty()) {
        let Some(Class::Table(below)) = super::classes::below(keys, part) else {
            panic!("{path}: {place} is no table of classes");
        };
        keys = below;
    }
    keys
}

/// Each key of each type of the files has one class, and no class is for a key that is not there.
/// Break: a new setting with no class, or a class of a setting that went.
#[test]
fn each_setting_has_a_class() {
    let [node, server, blocking, clients, sign_in, zone] = FILES;
    let mut tables = 0;
    let mut holds = |path: &str, place: &str, keys: BTreeSet<String>| {
        let classes = classes_at(path, place);
        let named: BTreeSet<String> = classes.iter().map(|(key, _)| (*key).to_owned()).collect();
        assert_eq!(named.len(), classes.len(), "{path} {place}: a key twice");
        assert_eq!(named, keys, "{path} {place}");
        tables += 1;
    };
    holds(node, "", keys_of::<raw::Node>());
    holds(server, "", keys_of::<raw::Server>());
    holds(server, "forward", keys_of::<raw::Forward>());
    holds(
        server,
        "negative_trust_anchor",
        keys_of::<raw::NegativeTrustAnchor>(),
    );
    holds(server, "zones", keys_of::<raw::ZoneDefaults>());
    holds(server, "audit", keys_of::<raw::Audit>());
    holds(blocking, "", keys_of::<raw::Blocking>());
    holds(blocking, "source", keys_of::<raw::Source>());
    holds(blocking, "block", keys_of::<raw::Entry>());
    holds(blocking, "allow", keys_of::<raw::Entry>());
    holds(blocking, "regex", keys_of::<raw::Regex>());
    holds(clients, "", keys_of::<raw::Clients>());
    holds(clients, "client", keys_of::<raw::Client>());
    holds(clients, "group", keys_of::<raw::Group>());
    holds(sign_in, "", keys_of::<raw::SignIn>());
    holds(sign_in, "oidc", keys_of::<raw::Oidc>());
    holds(zone, "", keys_of::<raw::Zone>());
    holds(zone, "member", keys_of::<raw::MemberSettings>());
    holds(zone, "group", keys_of::<raw::MemberSettings>());
    holds(zone, "signing", keys_of::<raw::ZoneSigning>());
    holds(zone, "update", keys_of::<raw::ZoneUpdate>());
    holds(zone, "update.allow", keys_of::<raw::UpdateAllow>());
    holds(zone, "update.forward", keys_of::<raw::UpdateForward>());
    holds(zone, "update.aging", keys_of::<raw::UpdateAging>());

    fn count(classes: &[(&str, Class)]) -> usize {
        let below = classes.iter().map(|(_, class)| match class {
            Class::Table(keys) => count(keys),
            _ => 0,
        });
        1 + below.sum::<usize>()
    }
    let all: usize = FILES.map(|path| count(classes_at(path, ""))).iter().sum();
    assert_eq!(
        tables, all,
        "a table of classes that this test does not hold"
    );
}

/// Every setting that is not plain, with a marker in each place that can hold a secret: no marker is
/// in the record, and the safe parts are. Break: make one of them plain.
#[test]
fn no_private_text_is_kept() {
    let cases = [
        (
            "node.toml",
            "acme_directory = \"https://ca.example:8443/m5rk/dir?m5rk\"\n\
             acme_contact = [\"m5rk@example.net\"]\ntls_private_key_file = \"/etc/m5rk.pem\"\n\
             tls_certificate_file = \"/etc/m5rk\"\ntls_pkcs12_file = \"/etc/m5rk\"\n\
             http_path = \"/m5rk\"\nhttp_client_header = \"m5rk\"\napi_client_header = \"m5rk\"\n\
             outbound_proxy = \"http://192.0.2.1:3128/m5rk\"\noutbound_proxy_user = \"m5rk\"\n\
             clock_synchronized_file = \"/m5rk\"\nm5rk = 1\n",
            &["https://ca.example:8443\"", "http://192.0.2.1:3128\""][..],
        ),
        (
            "server.toml",
            "forwarders = [\"192.0.2.1\", \"https://dns.example/m5rk (192.0.2.7)\", \
             \"m5rk://dns.example\", \"m5rk\", \"tls://m5rk@dns.example\", \"tls://a.example#m5rk@b\", \
             \"tls://a.example:m5rk\", \"https://[m5rk]/\", \"https://\"]\n\
             [[forward]]\nsuffix = \"lan\"\nto = [\"h3://h.example/m5rk\"]\nnote = \"m5rk\"\n\
             [[negative_trust_anchor]]\nsuffix = \"x.example\"\nnote = \"m5rk\"\n\
             [zones]\nresponsible = \"m5rk\"\nnotify_key = \"m5rk\"\n\
             [[zones.transfer.allow]]\nfrom = [\"m5rk\"]\nkey = [\"m5rk\"]\n",
            &[
                "\"192.0.2.1\"",
                "https://dns.example\"",
                "h3://h.example\"",
                "x.example",
            ][..],
        ),
        (
            "blocking.toml",
            "[[source]]\nid = \"ads\"\nurl = \"https://lists.example/m5rk.txt?key=m5rk\"\n\
             [[source]]\nid = \"own\"\npath = \"blocklists/m5rk.txt\"\n\
             [[block]]\nname = \"bad.example\"\nnote = \"m5rk\"\n\
             [[regex]]\npattern = \"m5rk\"\nnote = \"m5rk\"\naction = \"block\"\n",
            &["https://lists.example\"", "bad.example", "own"][..],
        ),
        (
            "sign-in.toml",
            "[oidc]\nenabled = true\nname = \"m5rk\"\nissuer = \"https://id.example/m5rk/\"\n\
             metadata_url = \"https://meta.example/?m5rk\"\nclient_id = \"m5rk\"\n\
             scopes = [\"openid\", \"m5rk\"]\ngroups_claim = \"m5rk\"\nsign_up = \"all\"\n",
            &["\"openid\"", "\"all\""][..],
        ),
        (
            "zones/lab/zone.toml",
            "name = \"lab.example\"\nprimaries = [\"192.0.2.9:53\", \"tls://m5rk (192.0.2.1)\"]\n\
             primary_key = \"m5rk\"\nprimary_pins = [\"m5rk\"]\ncatalog_groups = [\"m5rk\"]\n\
             member_label = \"m5rk\"\nmember_groups = [\"m5rk\"]\nnotify_key = \"m5rk\"\n\
             primary_client_certificate = \"m5rk\"\n\
             [transfer]\nm5rk = 1\n[member.update]\nm5rk = \"m5rk\"\n\
             [[group]]\nname = \"m5rk\"\nprimary_key = \"m5rk\"\ntake = true\n\
             [[update.allow]]\nkey = [\"m5rk\"]\nnames = [\"a.lab.example\"]\n\
             [[update.forward]]\nkey = [\"m5rk\"]\n",
            &["192.0.2.9:53", "a.lab.example", "lab.example", "take"][..],
        ),
    ];
    for (path, text, safe) in cases {
        for (before, after) in [("", text), (text, "")] {
            let shown = serde_json::to_string(&kept(path, before, after)).unwrap();
            assert!(!shown.contains("m5rk"), "{path}: {shown}");
            assert!(shown.contains("\"hidden\":true"), "{path}: {shown}");
            for part in safe {
                assert!(shown.contains(part), "{path}: no {part} in {shown}");
            }
        }
    }
    // The address of a provider is kept where it is a host and a port alone.
    let shown = |address: &str| {
        let text = format!("[oidc]\nissuer = \"{address}\"\n");
        json_of(&kept("sign-in.toml", "[oidc]\nissuer = \"\"\n", &text))["settings"][0]["value"]
            .clone()
    };
    for address in ["https://id.example", "https://id.example:8443/"] {
        assert_eq!(shown(address), json!({"before": "", "after": address}));
    }
    for address in ["https://id.example/a", "https://id.example?a", "a"] {
        let hidden = json!({"hidden": true});
        assert_eq!(shown(address), json!({"before": "", "after": hidden}));
    }
    let node = kept("node.toml", "", "m5rk = 1\n'cache_bytes.x' = 2\n");
    assert_eq!(json_of(&node), json!({"settings": [], "unknown": 2}));
}

/// A setting has its value on each side, where it is `null` for a side with the default. Break: swap
/// the sides.
#[test]
fn a_value_has_both_sides() {
    let file = kept(
        "server.toml",
        "cache_bytes = 1\nhedge = true\n[zones]\nretry = 60\n",
        "cache_bytes = 2\nhedge = true\nstale_ttl = 5\n",
    );
    assert_eq!(
        json_of(&file),
        json!({"settings": [
            {"setting": "cache_bytes", "value": {"before": 1, "after": 2}},
            {"setting": "stale_ttl", "value": {"before": null, "after": 5}},
            {"setting": "zones.retry", "value": {"before": 60, "after": null}},
        ]})
    );
    let read: KeptFile = serde_json::from_value(json_of(&file)).unwrap();
    assert_eq!(read, file);
}

/// A list keeps what came and went, each as often as it did, and an entry whose note alone changed is
/// on both sides. A new order has neither. Break: keep the whole list, or compare after the hiding.
#[test]
fn a_list_keeps_what_came_and_went() {
    let entries = |names: &[(&str, &str)]| -> String {
        let entry = |(name, note): &(&str, &str)| {
            format!("[[block]]\nname = \"{name}\"\nnote = \"{note}\"\n")
        };
        names.iter().map(entry).collect()
    };
    let shown = |before: &[(&str, &str)], after: &[(&str, &str)]| {
        json_of(&kept("blocking.toml", &entries(before), &entries(after)))["settings"][0]["list"]
            .clone()
    };
    let (a, b, c) = (("a.example", ""), ("b.example", ""), ("c.example", ""));
    let entry = |name: &str| json!({"name": name, "note": {"hidden": true}});
    assert_eq!(
        shown(&[a, b, b], &[c, b, a]),
        json!({"removed": [entry("b.example")], "added": [entry("c.example")]})
    );
    assert_eq!(shown(&[a, b], &[b, a]), json!({"removed": [], "added": []}));
    assert_eq!(
        shown(&[a, b], &[a, ("b.example", "new")]),
        json!({"removed": [entry("b.example")], "added": [entry("b.example")]})
    );
}

/// One new name in a list of 5,000 is one entry, and 5,000 new names pass the bound. The room goes
/// over from one file to the next. Break: count characters, or no bound.
#[test]
fn the_values_have_a_bound() {
    let entries = |count: usize| -> String {
        (0..count)
            .map(|at| format!("[[block]]\nname = \"n{at}.example\"\n"))
            .collect()
    };
    let (many, more) = (entries(5_000), entries(5_001));
    let path = Path::new("blocking.toml");
    let mut room = MAX_KEPT_BYTES;
    let one = kept_values(
        path,
        Some(many.as_bytes()),
        Some(more.as_bytes()),
        &mut room,
    )
    .unwrap();
    let text = serde_json::to_string(&one).unwrap();
    assert!(text.len() < 200, "{text}");
    assert!(text.len() <= MAX_KEPT_BYTES - room + 32, "{room}");
    let all = kept_values(
        path,
        None,
        Some(many.as_bytes()),
        &mut MAX_KEPT_BYTES.clone(),
    );
    assert_eq!(all, Err(NotKept::TooLarge));
    let mut little = 10;
    let none = kept_values(
        path,
        Some(many.as_bytes()),
        Some(more.as_bytes()),
        &mut little,
    );
    assert_eq!(none, Err(NotKept::TooLarge));
}

/// The room that the values take is never less than their JSON, so what fits here fits its column.
/// Break: count the characters of a text, or leave out what JSON escapes.
#[test]
fn the_room_covers_the_json() {
    let text = "[[client]]\nname = \"\\u0001\\u0002 \\\" é\"\naddresses = [\"192.0.2.1\", \"::1\"]\n\
                [[group]]\nname = \"g\"\nsources = \"all\"\nblocking = true\nallow = [\"x\", \"y\"]\n";
    let mut room = MAX_KEPT_BYTES;
    let path = Path::new("clients.toml");
    let file = kept_values(path, None, Some(text.as_bytes()), &mut room).unwrap();
    let length = serde_json::to_string(&file).unwrap().len();
    assert!(length <= MAX_KEPT_BYTES - room + 32, "{length} {room}");
}

/// A file with no settings and a text that does not read say so. Break: read them as empty.
#[test]
fn what_does_not_read_says_so() {
    let read = |path: &str, text: &[u8]| {
        kept_values(
            Path::new(path),
            Some(text),
            Some(b""),
            &mut MAX_KEPT_BYTES.clone(),
        )
    };
    assert_eq!(read("zones/lab/records.zone", b""), Err(NotKept::Unread));
    assert_eq!(read("server.toml", b"= m5rk"), Err(NotKept::Unread));
    assert_eq!(read("server.toml", b"\xff"), Err(NotKept::Unread));
}

/// The lines that came and went, each as often as it did. A new order is no change, and an absent
/// side has no line. Break: compare the counts of the lines, or a set of them.
#[test]
fn the_lines_that_came_and_went() {
    let lines = |before: Option<&str>, after: Option<&str>| {
        let kept = kept_lines(before.map(str::as_bytes), after.map(str::as_bytes));
        let KeptPart::Lines { added, removed } = kept else {
            panic!("{kept:?}");
        };
        (added, removed)
    };
    assert_eq!(lines(Some("a\nb\n"), Some("b\na")), (0, 0));
    assert_eq!(lines(Some("a\nb\nb\n"), Some("a\nb\nc\n")), (1, 1));
    assert_eq!(lines(None, Some("a\n\n")), (2, 0));
    assert_eq!(lines(Some("a\na\n"), None), (0, 2));
}

/// The JSON of a change with every part, and each file past the room is counted. Break: drop a file
/// that does not fit with no word.
#[test]
fn a_change_has_its_json() {
    let mut kept = KeptChanges::default();
    let mut room = KeptChanges::ROOM;
    let values = kept_values(
        Path::new("server.toml"),
        None,
        Some(b"hedge = true\n"),
        &mut room,
    );
    kept.push(Path::new("server.toml"), values, &mut room);
    kept.push(
        Path::new("zones/a/records.zone"),
        Ok(kept_lines(None, Some(b"a\n"))),
        &mut room,
    );
    kept.push(Path::new("a"), Err(NotKept::Unread), &mut room);
    kept.push(Path::new("b"), Err(NotKept::TooLarge), &mut room);
    kept.push(Path::new("c"), Err(NotKept::Unread), &mut 10);
    let text = kept.clone().into_text(MAX_KEPT_BYTES);
    assert_eq!(
        serde_json::from_str::<Json>(&text).unwrap(),
        json!({"files": [
            {"file": "server.toml",
             "values": {"settings": [{"setting": "hedge", "value": {"before": null, "after": true}}]}},
            {"file": "zones/a/records.zone", "lines": {"added": 1, "removed": 0}},
            {"file": "a", "unread": true},
            {"file": "b", "too_large": true},
        ], "more": 1})
    );
    assert_eq!(serde_json::from_str::<KeptChanges>(&text).unwrap(), kept);
    assert_eq!(kept.into_text(40), "{\"more\":5}");
    assert_eq!(KeptChanges::unread().into_text(40), "{\"unread\":true}");
}

/// Each setting whose value is not kept whole, by name. A class that becomes plain changes this list, so
/// somebody decides it. Break: make any of them plain.
#[test]
fn the_settings_that_are_not_kept_whole() {
    fn walk(classes: &[(&str, Class)], at: &str, found: &mut Vec<String>) {
        for (key, class) in classes {
            match class {
                Class::Plain => {}
                Class::Hidden => found.push(format!("{at}{key}")),
                Class::Shown(_) => found.push(format!("{at}{key} (a part)")),
                Class::Table(below) => walk(below, &format!("{at}{key}."), found),
            }
        }
    }
    let found = |path: &str| {
        let mut found = Vec::new();
        walk(classes_at(path, ""), "", &mut found);
        found.join("\n")
    };
    let all = FILES.map(|path| format!("# {path}\n{}\n", found(path)));
    assert_eq!(all.concat(), include_str!("not_whole.txt"));
}

/// A side with a value of a wrong type, and a name of a file that no check knows, keep nothing. Break:
/// walk the text with no look at its types, or compare the path by its parts.
#[test]
fn a_side_with_other_types_keeps_nothing() {
    let read = |path: &str, before: &str, after: &str| {
        let sides = (Some(before.as_bytes()), Some(after.as_bytes()));
        kept_values(
            Path::new(path),
            sides.0,
            sides.1,
            &mut MAX_KEPT_BYTES.clone(),
        )
    };
    for wrong in [
        "max_retries = \"m5rk\"",
        "max_retries = [[\"m5rk\"]]",
        "m5rk = 1",
    ] {
        assert_eq!(read("server.toml", "", wrong), Err(NotKept::Unread));
        assert_eq!(read("server.toml", wrong, ""), Err(NotKept::Unread));
    }
    let blocking = "enabled = true";
    assert!(read("blocking.toml", "", blocking).is_ok());
    assert_eq!(read("blocking.toml/", "", blocking), Err(NotKept::Unread));
}

/// A `sign-in.toml` that its check refuses keeps nothing on either side, though its types fit: a word that is
/// none of the closed ones can be anything. Break: look at the types alone.
#[test]
fn a_refused_sign_in_file_keeps_nothing() {
    let read = |before: &str, after: &str| {
        let mut room = MAX_KEPT_BYTES;
        let sides = (Some(before.as_bytes()), Some(after.as_bytes()));
        kept_values(Path::new("sign-in.toml"), sides.0, sides.1, &mut room)
    };
    let good = "outside_login_days = 7\n";
    for old in [
        "[oidc]\nclient_auth = \"m5rk\"\n",
        "[oidc]\nsign_up = \"m5rk\"\n",
    ] {
        assert_eq!(read(old, good), Err(NotKept::Unread));
        assert_eq!(read(good, old), Err(NotKept::Unread));
    }
    assert!(read("", good).is_ok());
}

/// An empty list and an absent one are two things. Break: read an absent list as an empty one.
#[test]
fn an_empty_list_is_not_an_absent_one() {
    let file = kept("server.toml", "", "[zones]\nnotify = []\n");
    assert_eq!(
        json_of(&file)["settings"],
        json!([{"setting": "zones.notify", "value": {"before": null, "after": []}}])
    );
}
