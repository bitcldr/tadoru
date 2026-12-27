//! The tests of the files of a configuration that go out.

use serde_json::json;

use super::*;

/// A config root that is not there, for the tests whose files name no other file.
const ROOT: &str = "/tadoru-test-no-such-root";

const ID: &str = "zones/marker-lan/zone.toml";

fn shown(files: &[(&str, &str)]) -> serde_json::Value {
    serde_json::to_value(shared_settings(
        Path::new(ROOT),
        files,
        Judged::Change,
        &mut StandIns::default(),
    ))
    .unwrap()
}

fn refusal(path: &str, text: &str) -> serde_json::Value {
    let checks = shared_check(
        Path::new(ROOT),
        &[(path, text)],
        Judged::Change,
        &mut StandIns::default(),
    );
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
    assert_eq!(
        [&ads["action"], &ads["private"]],
        [&json!("block"), &json!(false)]
    );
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
    let (first, second) = (&files[5], &files[6]);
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
    assert_eq!(files[5]["zone"], json!("zone-1"));
    assert_eq!(files[5]["settings"]["name"], json!("zone-1"));
    assert_eq!(files[5]["settings"]["catalog"], json!("zone-2"));
    assert_eq!(
        files[5]["settings"]["catalog_groups"],
        json!(["member-group-1"])
    );
    assert_eq!(files[6]["zone"], json!("zone-2"));
    assert_eq!(files[6]["settings"]["name"], json!("zone-2"));
    let consumer = &files[7]["settings"];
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
    let settings = &files[5]["settings"];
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
    shared_settings(
        Path::new(ROOT),
        &[("server.toml", server)],
        Judged::Change,
        &mut stand_ins,
    );
    let files = shared_settings(
        Path::new(ROOT),
        &[(ID, "name = \"marker.lan\"\n")],
        Judged::Change,
        &mut stand_ins,
    );
    let files = serde_json::to_value(files).unwrap();
    assert_eq!(files[5]["zone"], json!("zone-2"));
    assert_eq!(files[5]["settings"]["name"], json!("zone-2"));
}

/// The stand-ins of the folder and of the name of each zone, from the last of `configurations`, which
/// one value of stand-ins reads in their order.
fn zones_of(configurations: &[&[(&str, &str)]]) -> Vec<[String; 2]> {
    let mut stand_ins = StandIns::default();
    let mut last = Vec::new();
    for files in configurations {
        last = shared_settings(Path::new(ROOT), files, Judged::Change, &mut stand_ins);
    }
    let last = serde_json::to_value(last).unwrap();
    let text = |value: &serde_json::Value| value.as_str().unwrap_or("none").to_owned();
    last.as_array().unwrap()[5..]
        .iter()
        .map(|file| [text(&file["zone"]), text(&file["settings"]["name"])])
        .collect()
}

const A: &str = "zones/a/zone.toml";
const B: &str = "zones/b/zone.toml";

/// A second read shows a new name of a zone as a rename: the folder keeps its stand-in, and the name
/// has a number of its own. A swap of the names of two zones shows as one. Break: the new name takes
/// the stand-in of the folder.
#[test]
fn a_renamed_zone_shows_as_a_rename() {
    let [a, b, new] = ["a.lan", "b.lan", "new.lan"].map(|name| format!("name = \"{name}\"\n"));
    let first: &[(&str, &str)] = &[(A, &a), (B, &b)];
    assert_eq!(zones_of(&[first]), [["zone-1"; 2], ["zone-2"; 2]]);
    assert_eq!(
        zones_of(&[first, &[(A, &new), (B, &b)]]),
        [["zone-1", "zone-3"], ["zone-2", "zone-2"]]
    );
    assert_eq!(
        zones_of(&[first, &[(A, &b), (B, &a)]]),
        [["zone-1", "zone-2"], ["zone-2", "zone-1"]]
    );
}

/// Two folders never have one stand-in. The first one with a name keeps the stand-in of the name,
/// whatever the order of the folders is and also where its file is refused. An id that is spelled as
/// the name of another zone is no name. Break: each folder takes the stand-in of its name.
#[test]
fn two_folders_with_one_name_have_two_stand_ins() {
    let same = "name = \"same.lan\"\n";
    let refused = "name = \"same.lan\"\nmarker = 1\n";
    assert_eq!(
        zones_of(&[&[(A, same), (B, same)]]),
        [["zone-1", "zone-1"], ["zone-2", "zone-1"]]
    );
    assert_eq!(
        zones_of(&[&[(B, same), (A, same)]]),
        [["zone-1", "zone-1"], ["zone-2", "zone-1"]]
    );
    assert_eq!(
        zones_of(&[&[(A, refused), (B, same)]]),
        [["zone-1", "none"], ["zone-2", "zone-1"]]
    );
    assert_eq!(
        zones_of(&[&[(A, same), (B, refused)]]),
        [["zone-1", "zone-1"], ["zone-2", "none"]]
    );
    assert_eq!(
        zones_of(&[&[(A, "name = \"b\"\n"), (B, "name = \"a\"\n")]]),
        [["zone-1"; 2], ["zone-2"; 2]]
    );
}

/// The name of one folder in the first configuration can be the name of another folder in the second
/// one, and the two folders still have two stand-ins. The same holds where the first folder is gone.
#[test]
fn a_name_that_moves_to_another_folder_joins_no_two_folders() {
    let first: &[(&str, &str)] = &[(A, "name = \"a.lan\"\n")];
    let (new, moved) = ("name = \"c.lan\"\n", "name = \"a.lan\"\n");
    assert_eq!(
        zones_of(&[first, &[(A, new), (B, moved)]]),
        [["zone-1", "zone-2"], ["zone-3", "zone-1"]]
    );
    assert_eq!(zones_of(&[first, &[(B, moved)]]), [["zone-2", "zone-1"]]);
}

/// Each spelling of one name of the DNS has one stand-in, and another name has another one. A name
/// that does not read has one for its text in any case. Break: the text compared with no read of
/// the name.
#[test]
fn each_spelling_of_a_name_has_one_stand_in() {
    let mut stand_ins = StandIns::default();
    let mut zone = |name: &str| stand_ins.name(Kind::Zone, name).to_string();
    let spelled = ["aq.example", r"a\q.EXAMPLE.", r"\097q.example"].map(&mut zone);
    assert_eq!(spelled, ["zone-1"; 3]);
    let others = [r"a\.q.example", "a.q.example", "b..example", "B..example."].map(&mut zone);
    assert_eq!(others, ["zone-2", "zone-3", "zone-4", "zone-4"]);
}

/// The host of a URL is compared by its text in any case, because the fetch of a list keeps a backslash
/// that a name of the DNS reads as an escape. A host with no backslash is the same name as in every
/// other setting. Break: the host of a URL read as a name of the DNS.
#[test]
fn the_host_of_a_url_is_compared_by_its_text() {
    let hosts = [r"a\\q.example", r"A\\Q.Example", "aq.example", "AQ.example"];
    let blocking: String = hosts
        .iter()
        .enumerate()
        .map(|(n, host)| format!("[[source]]\nid = \"s{n}\"\nurl = \"https://{host}/feed\"\n"))
        .collect();
    let files = shown(&[
        ("server.toml", "rebind_allow = [\"aq.example\"]\n"),
        ("blocking.toml", &blocking),
    ]);
    assert_eq!(files[1]["settings"]["rebind_allow"], json!(["host-1"]));
    let urls: Vec<_> = (0..hosts.len())
        .map(|at| &files[2]["settings"]["source"][at]["url"])
        .collect();
    let (broken, name) = ("https://host-2", "https://host-1");
    assert_eq!(urls, [broken, broken, name, name]);
}

/// A start serves a forwarder under `onion` with addresses, which a build of before took, and a
/// change with one is refused. The two answers follow the judge of the set. Break: one check for
/// both.
#[test]
fn a_configuration_that_runs_is_judged_as_the_start_judges_it() {
    let files = [(
        "server.toml",
        "forwarders = [\"tls://marker.onion (198.51.100.7)\"]\n",
    )];
    let of = |judged| {
        let mut stand_ins = StandIns::default();
        let settings = shared_settings(Path::new(ROOT), &files, judged, &mut stand_ins);
        let checks = shared_check(Path::new(ROOT), &files, judged, &mut stand_ins);
        let both = json!([settings, checks]);
        assert_no_marker(&both);
        (
            both[0][1]["settings"].clone(),
            both[1][0]["refused"].clone(),
        )
    };
    let (settings, refused) = of(Judged::Running);
    assert_eq!(settings["forwarders"], json!(["tls://host-1 (public4-1)"]));
    assert_eq!(refused, json!(null));
    let (settings, refused) = of(Judged::Change);
    assert_eq!(settings, json!(null));
    assert_eq!(refused["setting"], json!("forwarders[0]"));
}

/// The groups of the members of a catalog are compared by their exact text, as the server does, so a
/// wrong case shows. Break: the text folded as a name of the DNS.
#[test]
fn two_spellings_of_a_member_group_are_two_groups() {
    let consumer = "name = \"c.lan\"\nkind = \"secondary_catalog\"\n\
        primaries = [\"192.168.7.1\"]\nmember_names = [\".\"]\n[[group]]\nname = \"Lab\"\ntake = false\n\
        [[group]]\nname = \"lab\"\n[[group]]\nname = \"lab.\"\n";
    let member = "name = \"tv.lan\"\nkind = \"secondary\"\nprimaries = [\"192.168.7.1\"]\n\
        member_of = \"a\"\nmember_label = \"m\"\nmember_groups = [\"lab\"]\n";
    let files = shown(&[(A, consumer), (B, member)]);
    let groups = files[5]["settings"]["group"].as_array().unwrap();
    let names: Vec<_> = groups.iter().map(|group| &group["name"]).collect();
    assert_eq!(
        names,
        ["member-group-1", "member-group-2", "member-group-3"]
    );
    assert_eq!(
        files[6]["settings"]["member_groups"],
        json!(["member-group-2"])
    );
}

/// `sources = "all"` is the word, and `all` in a list is the id of a list, which has the stand-in of
/// that list. Break: the word read in the list too.
#[test]
fn a_list_with_the_id_all_has_a_stand_in() {
    let blocking = "[[source]]\nid = \"ads\"\nurl = \"https://a.example/\"\n\
        [[source]]\nid = \"all\"\nurl = \"https://b.example/\"\n";
    let clients = "[[group]]\nname = \"kids\"\nsources = [\"all\"]\n\
        [[group]]\nname = \"tv\"\nsources = \"all\"\n";
    let files = shown(&[("blocking.toml", blocking), ("clients.toml", clients)]);
    assert_eq!(files[2]["settings"]["source"][1]["id"], json!("list-2"));
    let groups = &files[3]["settings"]["group"];
    assert_eq!(groups[0]["sources"], json!(["list-2"]));
    assert_eq!(groups[1]["sources"], json!("all"));
}

/// The defaults that an entry has of its own are filled in, and what the file says wins. A key that
/// takes its value from another table shows as not set. Break: no default filled in.
#[test]
fn an_entry_shows_its_own_defaults() {
    let blocking = "[[source]]\nid = \"a\"\nurl = \"https://a.example/\"\n\
        [[source]]\nid = \"b\"\nurl = \"https://b.example/\"\naction = \"allow\"\n\
        private = true\n";
    let clients = "[[client]]\nname = \"tv\"\naddresses = [\"192.168.7.2\"]\n\
        [[group]]\nname = \"kids\"\nsources = \"all\"\n\
        [[group]]\nname = \"old\"\nsources = \"all\"\nblocking = false\n";
    let files = shown(&[("blocking.toml", blocking), ("clients.toml", clients)]);
    let source = &files[2]["settings"]["source"];
    let shown = |at: usize| [&source[at]["action"], &source[at]["private"]];
    assert_eq!(shown(0), [&json!("block"), &json!(false)]);
    assert_eq!(shown(1), [&json!("allow"), &json!(true)]);
    assert_eq!(source[0]["min_rules"], json!(null));
    let clients = &files[3]["settings"];
    assert_eq!(clients["client"][0]["group"], json!("default"));
    assert_eq!(clients["group"][0]["blocking"], json!(true));
    assert_eq!(clients["group"][1]["blocking"], json!(false));
    assert_eq!(clients["group"][0]["canary"], json!(null));
}

/// A list shows its first 256 entries and then how many it left out, and the entries that it left
/// out take no stand-in. Breaks: no bound, no count, the entries read before the bound.
#[test]
fn a_long_list_says_how_many_entries_it_left_out() {
    let zone = |count: usize| {
        let from: Vec<String> = (0..count)
            .map(|at| format!("\"192.168.{}.{}\"", at / 250, at % 250 + 1))
            .collect();
        format!(
            "name = \"a.lan\"\nnotify = [\"192.168.9.9\"]\n[[update.allow]]\n\
             names = [\"a.lan\"]\ntypes = [\"*\"]\nfrom = [{}]\n",
            from.join(",")
        )
    };
    let list = |count: usize| {
        let files = shown(&[(A, &zone(count))]);
        let settings = &files[5]["settings"];
        let list = settings["update"]["allow"][0]["from"]
            .as_array()
            .unwrap()
            .clone();
        (list, settings["notify"].clone())
    };
    let (whole, notify) = list(256);
    assert_eq!((whole.len(), &whole[255]), (256, &json!("private4-256")));
    assert_eq!(notify, json!(["private4-257"]));
    let (cut, notify) = list(259);
    assert_eq!(cut.len(), 257);
    assert_eq!(cut[..256], whole[..]);
    assert_eq!(cut[256], json!({"left_out": 3}));
    assert_eq!(notify, json!(["private4-257"]));
}

/// A scheme is the same in any case. Break: the scheme compared as it is written.
#[test]
fn a_scheme_in_another_case_is_the_scheme() {
    let of = |scheme: &str| {
        let text =
            format!("[[source]]\nid = \"a\"\nurl = \"{scheme}://lists.example:8443/feed\"\n");
        shown(&[("blocking.toml", &text)])[2]["settings"]["source"][0]["url"].clone()
    };
    assert_eq!(of("https"), json!("https://host-1:8443"));
    assert_eq!(of("HTTPS"), of("https"));
}

/// The folder of a zone with no `zone.toml` changes nothing of the settings, and the check still
/// names it. Break: the stand-in taken before the file is left out.
#[test]
fn a_file_with_no_settings_takes_no_stand_in() {
    let server = ("server.toml", "ecs_exclude = [\"other.example\"]\n");
    let orphan = ("zones/orphan/records.zone", "");
    assert_eq!(shown(&[server, orphan]), shown(&[server]));
    let checks = shared_check(
        Path::new(ROOT),
        &[server, orphan],
        Judged::Change,
        &mut StandIns::default(),
    );
    let checks = serde_json::to_value(checks).unwrap();
    assert_eq!(checks[1]["zone"], json!("zone-1"));
}

/// The path of a list is looked at under the config root and nowhere else. A link there refuses the
/// file in both answers. The test runs in the folder of the crate, where `src/lib.rs` is a file and
/// no folder, so a check that looks there refuses the second path. Breaks: the check given the bare
/// name of the file, in each of the two answers.
#[cfg(unix)]
#[test]
fn the_path_of_a_list_is_looked_at_under_the_root() {
    let source = |path: &str| format!("[[source]]\nid = \"a\"\npath = \"{path}\"\n");
    let both = |root: &Path, path: &str| {
        let text = source(path);
        let files = [("blocking.toml", text.as_str())];
        let settings = shared_settings(root, &files, Judged::Change, &mut StandIns::default());
        let checks = shared_check(root, &files, Judged::Change, &mut StandIns::default());
        let refused = checks[0].refused.as_ref();
        let place = refused.map(|refused| refused.setting.as_ref().unwrap().to_string());
        (settings[2].settings.is_some(), place)
    };
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("real")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("lists")).unwrap();
    let refused = (false, Some(String::from("source[0].path")));
    assert_eq!(both(dir.path(), "lists/own.txt"), refused);
    assert_eq!(both(dir.path(), "real/own.txt"), (true, None));

    let inside = "src/lib.rs/own.txt";
    assert!(Path::new("src/lib.rs").is_file());
    assert_eq!(both(Path::new("."), inside), refused);
    assert_eq!(both(dir.path(), inside), (true, None));
}

/// The settings of a file show only where the check passes, and the check of `blocking.toml` builds
/// the one program of its patterns. Each pattern here is small enough alone. Break: the settings
/// read with no such build.
#[test]
fn the_settings_and_the_check_refuse_the_same_file() {
    let patterns = |count: usize| -> String {
        (0..count)
            .map(|at| format!("[[regex]]\npattern = \"^a{{4000}}b{at}$\"\n"))
            .collect()
    };
    for (count, passes) in [(1, true), (200, false)] {
        let text = patterns(count);
        let files = [("blocking.toml", text.as_str())];
        let settings = shown(&files);
        assert_eq!(settings[2]["settings"] != json!(null), passes);
        let refused = refusal("blocking.toml", &text);
        assert_eq!(refused == json!(null), passes);
        if !passes {
            assert_eq!(refused["setting"], json!("regex"));
        }
    }
}

/// The five files with one place each go out with their defaults where the configuration lacks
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
            "sign-in.toml",
            "zone.toml"
        ]
    );
    assert_eq!(files[0]["settings"], json!(null));
    assert_eq!(files[1]["settings"]["resolution"], json!("forward"));
    assert_eq!(files[2]["settings"]["mode"], json!("zero"));
    assert_eq!(files[3]["settings"]["client"], json!(null));
    assert_eq!(
        files[5],
        json!({"file": "zone.toml", "zone": "zone-1", "settings": null})
    );
    assert_no_marker(&files);
}

/// The check gives each file in its order, with its kind and its zone and never its name. A file that
/// the server does not read is not checked, also where it has the name of one that it reads. Breaks:
/// the path of a file given, `old/node.toml` read as `node.toml`.
#[test]
fn the_check_says_what_each_file_is() {
    let checks = shared_check(
        Path::new(ROOT),
        &[
            ("node.toml", ""),
            ("marker.txt", "marker"),
            ("old/node.toml", "marker = 1"),
            (ID, "name = \"marker.lan\"\n"),
            ("zones/marker-lan/records.zone", "@ 60 IN NS ns.marker.\\\n"),
            ("zones/marker-lan/marker.zone", ""),
            ("zones/Marker_Lan/zone.toml", "name = \"marker.lan\"\n"),
        ],
        Judged::Change,
        &mut StandIns::default(),
    );
    assert_no_marker(&json!(format!("{checks:?}")));
    let checks = serde_json::to_value(checks).unwrap();
    assert_no_marker(&checks);
    assert_eq!(checks[0], json!({"file": "node.toml", "refused": null}));
    for at in [1, 2] {
        assert_eq!(checks[at], json!({"file": "other", "refused": null}));
    }
    let zone = |file: &str| json!({"file": file, "zone": "zone-1", "refused": null});
    assert_eq!(checks[3], zone("zone.toml"));
    assert_eq!(checks[4]["file"], json!("records.zone"));
    assert_eq!(checks[4]["zone"], json!("zone-1"));
    assert_ne!(checks[4]["refused"], json!(null));
    assert_eq!(checks[5], zone("included records"));
    assert_eq!(checks[6]["file"], json!("stray"));
    assert_eq!(checks[6]["refused"]["setting"], json!("other"));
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

/// A provider goes out with a stand-in for each host, and with no other text of the file. Breaks: a
/// host as it is; the path of the issuer; an id of a client; an empty name shown as one that is set.
#[test]
fn a_sign_in_file_goes_out_with_stand_ins() {
    let text = "outside_login_days = 7\n[oidc]\nenabled = true\nname = \"marker\"\n\
        issuer = \"https://id.marker.example:8443/marker/\"\n\
        metadata_url = \"https://192.168.7.3/?marker\"\nclient_id = \"marker\"\n\
        client_auth = \"post\"\nscopes = [\"openid\", \"marker\", \"groups\"]\n\
        groups_claim = \"marker\"\nsign_up = \"off\"\n";
    let node = "console_url = \"https://marker.example:5343\"\n";
    let files = shown(&[("sign-in.toml", text), ("node.toml", node)]);
    assert_eq!(
        files[0]["settings"]["console_url"],
        json!("https://host-1:5343")
    );
    assert_eq!(
        files[4],
        json!({"file": "sign-in.toml", "settings": {
            "outside_login_days": 7,
            "oidc": {
                "enabled": true,
                "name": "set",
                "issuer": "https://host-2:8443",
                "metadata_url": "https://private4-1",
                "client_id": "set",
                "client_auth": "post",
                "scopes": ["openid", "other", "groups"],
                "groups_claim": "other",
                "sign_up": "off",
            },
        }})
    );
    assert_no_marker(&files);

    let off = &shown(&[])[4]["settings"]["oidc"];
    assert_eq!(
        *off,
        json!({
            "enabled": false,
            "name": "not set",
            "issuer": null,
            "metadata_url": null,
            "client_id": "not set",
            "client_auth": "basic",
            "scopes": ["openid", "profile"],
            "groups_claim": "groups",
            "sign_up": "mapped",
        })
    );
    // A key that is no setting takes the whole file out, and its name with it.
    let legacy = "[oidc]\nclient_secret = \"marker\"\n";
    let refused = shown(&[("sign-in.toml", legacy)]);
    assert_eq!(refused[4]["settings"], json!(null));
    assert_no_marker(&refusal("sign-in.toml", legacy));
}
