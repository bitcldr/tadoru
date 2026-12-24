//! The tests of the files of a configuration that go out.

use serde_json::json;

use super::*;

const ID: &str = "zones/marker-lan/zone.toml";

fn shown(files: &[(&str, &str)]) -> serde_json::Value {
    serde_json::to_value(shared_settings(files, &mut StandIns::default())).unwrap()
}

fn refusal(path: &str, text: &str) -> serde_json::Value {
    let checks = shared_check(&[(path, text)], &mut StandIns::default());
    serde_json::to_value(checks).unwrap()[0]["refused"].clone()
}

/// No text of the files below is in `shown`, in any case.
fn assert_no_marker(shown: &serde_json::Value) {
    let shown = shown.to_string().to_ascii_lowercase();
    for marker in ["marker", "192.168.7", "2001:db8", "198.51.100", "mn2v8w1b"] {
        assert!(!shown.contains(marker), "{marker} is in {shown}");
    }
}

/// Each value of `blocking.toml` goes out by its rule. Breaks: the path or the query of a list kept,
/// the path of a file kept, the names of an operator given in place of their count.
#[test]
fn a_blocking_file_goes_out_with_stand_ins() {
    let text = r#"
mode = "address"
block_v4 = "192.168.7.1"
bypass = ["192.168.7.0/24"]

[[source]]
id = "marker-ads"
url = "https://lists.marker.example/marker/list?token=marker"
format = "abp"
min_rules = 7

[[source]]
id = "marker-own"
path = "lists/marker.txt"
action = "allow"

[[block]]
name = "marker.example"
note = "marker note"

[[regex]]
pattern = "marker"
qtype = ["A"]
groups = ["marker-kids"]
note = "marker note"
"#;
    let files = shown(&[("blocking.toml", text)]);
    let blocking = &files[2];
    assert_eq!(blocking["file"], json!("blocking.toml"));
    let settings = &blocking["settings"];
    assert_eq!(settings["mode"], json!("address"));
    assert_eq!(settings["block_v4"], json!("private4-1"));
    assert_eq!(settings["block_v6"], json!(null));
    assert_eq!(settings["bypass"], json!(["private4-2/24"]));
    assert_eq!(settings["refresh_hours"], json!(24));
    assert_eq!(settings["block"], json!(1));
    assert_eq!(settings["allow"], json!(0));
    assert_eq!(settings["regex"], json!(1));
    let [ads, own] = [&settings["source"][0], &settings["source"][1]];
    assert_eq!(ads["id"], json!("list-1"));
    assert_eq!(ads["url"], json!("https://host-1"));
    assert_eq!(ads["path"], json!("not set"));
    assert_eq!(ads["format"], json!("abp"));
    assert_eq!(ads["min_rules"], json!(7));
    assert_eq!(own["id"], json!("list-2"));
    assert_eq!(own["url"], json!(null));
    assert_eq!(own["path"], json!("set"));
    assert_eq!(own["action"], json!("allow"));
    assert_no_marker(&files);
}

/// A client, its group and the lists of the group have stand-ins, a list has one in both files, and
/// the names that every server has go out. Breaks: `default` or `all` given a stand-in, the names
/// that a group allows kept, a list with two stand-ins.
#[test]
fn a_clients_file_goes_out_with_stand_ins() {
    let blocking = "[[source]]\nid = \"marker-a\"\nurl = \"https://marker.example/a\"\n\
        [[source]]\nid = \"marker-b\"\nurl = \"https://marker.example/b\"\n";
    let clients = r#"
[[client]]
name = "marker-tv"
addresses = ["192.168.7.20", "2001:db8:7::20"]
subnets = ["192.168.7.0/28"]
group = "marker-kids"

[[client]]
name = "marker-kids"
arrived_on = ["192.168.7.53"]
group = "default"

[[group]]
name = "marker-kids"
sources = ["marker-b"]
allow = ["marker.example"]
mode = "nxdomain"

[[group]]
name = "default"
sources = "all"
"#;
    let files = shown(&[("clients.toml", clients), ("blocking.toml", blocking)]);
    let settings = &files[3]["settings"];
    assert_eq!(
        settings["client"],
        json!([
            {"name": "client-1", "addresses": ["private4-1", "public6-1"],
             "subnets": ["private4-2/28"], "arrived_on": null, "group": "group-1"},
            {"name": "client-2", "addresses": null, "subnets": null,
             "arrived_on": ["private4-3"], "group": "default"},
        ])
    );
    let [kids, default] = [&settings["group"][0], &settings["group"][1]];
    assert_eq!(kids["name"], json!("group-1"));
    assert_eq!(kids["sources"], json!(["list-2"]));
    assert_eq!(kids["allow"], json!(1));
    assert_eq!(kids["block"], json!(null));
    assert_eq!(kids["mode"], json!("nxdomain"));
    assert_eq!(default["name"], json!("default"));
    assert_eq!(default["sources"], json!("all"));
    assert_no_marker(&files);
}

/// The settings of a primary zone and of a secondary zone go out. Breaks: the names of an update
/// rule kept, a pin kept, an interval given as text.
#[test]
fn a_zone_file_goes_out_with_stand_ins() {
    let primary = r#"
name = "marker.lan"
serial = "date"
notify = ["192.168.7.53"]

[[update.allow]]
from = ["192.168.7.0/24"]
key = ["ddns.marker.example"]
names = ["*.marker.lan", "tv.marker.lan"]
types = ["A", "type65000"]

[[update.allow]]
key = ["ddns.marker.example."]
names = ["marker.lan"]
types = ["*"]

[update.aging]
refresh_interval = "36h"
"#;
    let secondary = r#"
name = "second.marker.example"
kind = "secondary"
enabled = false
primaries = ["tls://ns.marker.example (198.51.100.7)"]
primary_pins = ["mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="]
primary_key = "xfr.marker.example"
zonemd = "verify"
"#;
    let files = shown(&[(ID, primary), ("zones/marker-2/zone.toml", secondary)]);
    let (first, second) = (&files[4], &files[5]);
    assert_eq!(first["zone"], json!("zone-1"));
    let settings = &first["settings"];
    assert_eq!(settings["name"], json!("zone-1"));
    assert_eq!(settings["kind"], json!("primary"));
    assert_eq!(settings["enabled"], json!(true));
    assert_eq!(settings["serial"], json!("date"));
    assert_eq!(settings["notify"], json!(["private4-2"]));
    assert_eq!(
        settings["update"],
        json!({
            "allow": [
                {"from": ["private4-1/24"], "key": ["key-1"], "names": 2,
                 "types": ["A", "TYPE65000"], "udp": null},
                {"from": null, "key": ["key-1"], "names": 1, "types": ["*"], "udp": null},
            ],
            "aging": {"no_refresh_interval": null, "refresh_interval": 129_600},
            "forward": null,
        })
    );
    assert_eq!(second["zone"], json!("zone-2"));
    let settings = &second["settings"];
    assert_eq!(settings["enabled"], json!(false));
    assert_eq!(settings["primaries"], json!(["tls://host-1 (public4-1)"]));
    assert_eq!(settings["primary_pins"], json!(1));
    assert_eq!(settings["primary_key"], json!("key-2"));
    assert_eq!(settings["zonemd"], json!("verify"));
    assert_no_marker(&files);
}

/// A zone has one stand-in for its id and for its name, in every file: a name of `server.toml`, and
/// the id of a catalog zone whose own file comes later. A secondary catalog zone shows its profiles.
/// Breaks: no link of the zones, a link as each file is read, a catalog named by its id alone.
#[test]
fn a_zone_has_one_stand_in_for_its_id_and_its_name() {
    let server = "ecs_exclude = [\"other.example\"]\n\
        [[forward]]\nsuffix = \"MARKER.lan\"\nto = [\"192.168.7.1\"]\n";
    let member = "name = \"marker.lan.\"\ncatalog = \"marker-z\"\ncatalog_groups = [\"marker\"]\n";
    let catalog = "name = \"catalog.marker.example\"\nkind = \"catalog\"\n";
    let consumer = "name = \"c.marker.example\"\nkind = \"secondary_catalog\"\n\
        primaries = [\"192.168.7.1\"]\nmember_names = [\".\", \"marker.lan\"]\n\
        [[group]]\nname = \"marker\"\ntake = false\n[member]\nmin_refresh = 900\n";
    let files = shown(&[
        ("server.toml", server),
        (ID, member),
        ("zones/marker-z/zone.toml", catalog),
        ("zones/marker-c/zone.toml", consumer),
    ]);
    assert_eq!(
        files[1]["settings"]["forward"][0]["suffix"],
        json!("zone-1")
    );
    assert_eq!(files[1]["settings"]["ecs_exclude"], json!(["zone-4"]));
    assert_eq!(files[4]["zone"], json!("zone-1"));
    assert_eq!(files[4]["settings"]["name"], json!("zone-1"));
    assert_eq!(files[4]["settings"]["catalog"], json!("zone-2"));
    assert_eq!(
        files[4]["settings"]["catalog_groups"],
        json!(["member-group-1"])
    );
    assert_eq!(files[5]["zone"], json!("zone-2"));
    assert_eq!(files[5]["settings"]["name"], json!("zone-2"));
    let consumer = &files[6]["settings"];
    assert_eq!(consumer["member_names"], json!([".", "zone-1"]));
    assert_eq!(consumer["group"][0]["name"], json!("member-group-1"));
    assert_eq!(consumer["group"][0]["take"], json!(false));
    assert_eq!(consumer["member"]["min_refresh"], json!(900));
    assert_no_marker(&files);
}

/// A zone that a catalog made names the catalog and its groups by stand-ins, and its label stays
/// out: a person can write any text there. Break: the label of a member kept.
#[test]
fn a_member_of_a_catalog_shows_no_label() {
    let member = "name = \"tv.marker.lan\"\nkind = \"secondary\"\nprimaries = [\"192.168.7.1\"]\n\
        member_of = \"marker-c\"\nmember_label = \"marker\"\nmember_groups = [\"marker\"]\n";
    let files = shown(&[(ID, member)]);
    let settings = &files[4]["settings"];
    assert_eq!(settings["member_of"], json!("zone-2"));
    assert_eq!(settings["member_groups"], json!(["member-group-1"]));
    assert_eq!(settings.get("member_label"), None);
    assert_no_marker(&files);
}

/// A name that a run met before the folder of its zone gives its stand-in to the zone. Break: the
/// name not looked for as the zone gets its stand-in.
#[test]
fn a_zone_takes_the_stand_in_that_its_name_has() {
    let mut stand_ins = StandIns::default();
    let server = "ecs_exclude = [\"other.example\", \"marker.lan\"]\n";
    shared_settings(&[("server.toml", server)], &mut stand_ins);
    let files = shared_settings(&[(ID, "name = \"marker.lan\"\n")], &mut stand_ins);
    let files = serde_json::to_value(files).unwrap();
    assert_eq!(files[4]["zone"], json!("zone-2"));
    assert_eq!(files[4]["settings"]["name"], json!("zone-2"));
}

/// Two reads with one value of stand-ins give one zone the same stand-in, also where the second
/// configuration renames it. A swap of the names of two zones shows as one.
#[test]
fn a_renamed_zone_keeps_its_stand_in() {
    let mut stand_ins = StandIns::default();
    let two = |a: &str, b: &str| [format!("name = \"{a}\"\n"), format!("name = \"{b}\"\n")];
    let mut names = |[a, b]: [String; 2]| {
        let files = shared_settings(
            &[("zones/a/zone.toml", &a), ("zones/b/zone.toml", &b)],
            &mut stand_ins,
        );
        let files = serde_json::to_value(files).unwrap();
        [4, 5].map(|at| {
            [&files[at]["zone"], &files[at]["settings"]["name"]]
                .map(|name| name.as_str().unwrap().to_owned())
        })
    };
    assert_eq!(names(two("a.lan", "b.lan")), [["zone-1"; 2], ["zone-2"; 2]]);
    assert_eq!(
        names(two("new.lan", "b.lan")),
        [["zone-1"; 2], ["zone-2"; 2]]
    );
    assert_eq!(
        names(two("b.lan", "a.lan")),
        [["zone-1", "zone-2"], ["zone-2", "zone-1"]]
    );
}

/// The four files with one place each go out with their defaults where the configuration lacks
/// them. A file that its check refuses says so and stops no other. The records of a zone and a file
/// that the server does not read hold no setting.
#[test]
fn the_files_of_a_configuration_go_out_in_order() {
    let files = shown(&[
        ("notes-marker.txt", "marker"),
        ("node.toml", "marker = 1"),
        ("zones/marker-lan/records.zone", "marker"),
        (ID, "name = \"marker.lan\"\nmarker = 1\n"),
    ]);
    let kinds: Vec<_> = files
        .as_array()
        .unwrap()
        .iter()
        .map(|file| &file["file"])
        .collect();
    assert_eq!(
        kinds,
        [
            "node.toml",
            "server.toml",
            "blocking.toml",
            "clients.toml",
            "zone.toml"
        ]
    );
    assert_eq!(files[0]["settings"], json!(null));
    assert_eq!(files[1]["settings"]["resolution"], json!("forward"));
    assert_eq!(files[2]["settings"]["mode"], json!("zero"));
    assert_eq!(files[3]["settings"]["client"], json!(null));
    assert_eq!(
        files[4],
        json!({"file": "zone.toml", "zone": "zone-1", "settings": null})
    );
    assert_no_marker(&files);
}

/// The check gives each file in its order, with its kind and its zone and never its name.
#[test]
fn the_check_says_what_each_file_is() {
    let checks = shared_check(
        &[
            ("node.toml", ""),
            ("marker.txt", "marker"),
            (ID, "name = \"marker.lan\"\n"),
            ("zones/marker-lan/records.zone", "@ 60 IN NS ns.marker.\\\n"),
            ("zones/marker-lan/marker.zone", ""),
            ("zones/Marker_Lan/zone.toml", "name = \"marker.lan\"\n"),
        ],
        &mut StandIns::default(),
    );
    let checks = serde_json::to_value(checks).unwrap();
    assert_no_marker(&checks);
    assert_eq!(checks[0], json!({"file": "node.toml", "refused": null}));
    assert_eq!(checks[1], json!({"file": "other", "refused": null}));
    let zone = |file: &str| json!({"file": file, "zone": "zone-1", "refused": null});
    assert_eq!(checks[2], zone("zone.toml"));
    assert_eq!(checks[3]["file"], json!("records.zone"));
    assert_eq!(checks[3]["zone"], json!("zone-1"));
    assert_ne!(checks[3]["refused"], json!(null));
    assert_eq!(checks[4], zone("included records"));
    assert_eq!(checks[5]["file"], json!("stray"));
    assert_eq!(checks[5]["refused"]["setting"], json!("other"));
}

/// A refusal gives the setting by the keys of the rows, the line and the rule, and no word of the
/// file: neither the value, nor a key that no row names, nor the name of a group. Breaks: the words
/// of the refusal added, the setting given as the check writes it.
#[test]
fn a_refusal_says_where_and_never_what() {
    let source = "[[source]]\nid = \"a\"\nurl = \"https://a.example/\"\n";
    let cases = [
        (
            "node.toml",
            "name = \"marker marker\"".into(),
            json!("name"),
            json!(null),
        ),
        (
            "node.toml",
            "log_level = \"info\"\nlisten = 5\n".into(),
            json!("listen"),
            json!(2),
        ),
        (
            "node.toml",
            "hunter = [marker\n".into(),
            json!(null),
            json!(1),
        ),
        (
            "server.toml",
            "[zones]\nmarker = 1\n".into(),
            json!("zones"),
            json!(2),
        ),
        (
            "server.toml",
            "forwarders = [\"192.168.7.1\", \"marker\"]".into(),
            json!("forwarders[1]"),
            json!(null),
        ),
        (
            "blocking.toml",
            format!("{source}{source}min_rules = -1\n"),
            json!("source[1].min_rules"),
            json!(7),
        ),
        (
            "clients.toml",
            "[[group]]\nname = \"marker\"\nsources = \"marker\"\n".into(),
            json!("group.sources"),
            json!(null),
        ),
        (
            "clients.toml",
            "[[group]]\nname = \"marker marker\"\nsources = \"all\"\n".into(),
            json!("name"),
            json!(null),
        ),
        (
            "clients.toml",
            "[[client]]\nname = \"marker\"\naddresses = [\"marker\"]\n".into(),
            json!("client[0].addresses"),
            json!(null),
        ),
        (
            ID,
            "name = \"marker.lan\"\n[[update.allow]]\nfrom = [\"marker\"]\n".into(),
            json!("update.allow[0].from"),
            json!(null),
        ),
    ];
    for (path, text, setting, line) in cases {
        let refused = refusal(path, &text);
        assert_eq!(refused["setting"], setting, "{text}");
        assert_eq!(refused["line"], line, "{text}");
        assert_eq!(refused["rule"], json!(null), "{text}");
        assert_no_marker(&refused);
    }
}

/// A place is spelled by the keys of the rows. The name of a group is left out also where it is a
/// key of a group, and a place that no row names is `other`.
#[test]
fn a_place_holds_the_keys_of_the_rows_alone() {
    let cases = [
        (CLIENTS, "group.marker.private_relay", "group.private_relay"),
        (CLIENTS, "group.mode.sources", "group.sources"),
        (CLIENTS, "group.marker.marker", "group"),
        (CLIENTS, "client[3]", "client[3]"),
        (
            ZONE,
            "group[1].transfer.allow[2].from",
            "group[1].transfer.allow[2].from",
        ),
        (ZONE, "member.transfer.allow", "member.transfer.allow"),
        (ZONE, "group[marker].name", "other"),
        (ZONE, "from", "from"),
        (BLOCKING, "block[4].name", "block[4]"),
        (BLOCKING, "marker", "other"),
        (BLOCKING, "marker.source", "other"),
        (BLOCKING, "", "other"),
        (&[], "content", "other"),
    ];
    for (rows, written, shown) in cases {
        assert_eq!(
            SharedSetting::of(rows, written).to_string(),
            shown,
            "{written}"
        );
    }
}

/// The rule of a refusal goes out by its name.
#[test]
fn a_named_rule_goes_out() {
    let refused = SharedRefusal {
        setting: None,
        line: None,
        rule: Some(crate::error::Rule::ApexNsExpiry.token()),
    };
    assert_eq!(
        serde_json::to_value(refused).unwrap(),
        json!({"setting": null, "line": null, "rule": "apex-ns-expiry"})
    );
}
