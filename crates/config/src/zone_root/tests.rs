//! The readers of the zones of a config root, against the write path: a tree that one of them
//! accepts and the other refuses is the bug that the tests "on both paths" catch.

use std::path::PathBuf;

use dns_proto::Name;

use super::*;
use settings::raw;
use settings::zones::{directory_allowed, overrides_of, placement_of, validate_meta};

const META_TEXT: &str = "name = \"home.arpa\"\nkind = \"primary\"\n";
const RECORDS_TEXT: &str = "$TTL 300\n\
     @   IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
     @   IN NS  ns.home.arpa.\n\
     ns  IN A   192.168.1.2\n\
     nas IN A   192.168.1.10\n";
const SECONDARY_TEXT: &str =
    "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n";
const LOCAL_ROOT_TEXT: &str = "name = \".\"\nkind = \"local_root\"\n";
const CATALOG_TEXT: &str = "name = \"catalog.invalid\"\nkind = \"catalog\"\n";

/// How many zones a set holds that no operator wrote, so a count test says what it counts.
///
/// Every set holds the special names of RFC 6761, and `Served::Locally` adds the private
/// reverse zones. The zone crate owns both lists, so this asks it rather than repeating them.
fn built_in(served: Served) -> usize {
    Zones::new(Vec::new(), served)
        .expect("the built-in zones alone")
        .len()
}

/// The size of a set holding the one zone these tests write, which is at `home.arpa`.
///
/// The same as the built-in count, because this build serves `home.arpa` itself and an
/// operator's zone at that name replaces the built-in one rather than joining it.
fn with_one_zone(served: Served) -> usize {
    built_in(served)
}

/// `zone.toml` with `name = "corp.example"` and these lines after it.
fn meta_of(lines: &str) -> raw::Zone {
    let text = format!("name = \"corp.example\"\n{lines}");
    toml::from_str(&text).expect("a zone.toml that parses")
}

#[test]
fn check_one_refuses_a_target_that_is_an_alias_inside_the_zone() {
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join(DIR).join("home");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), META_TEXT).unwrap();
    std::fs::write(
        directory.join(RECORDS),
        format!("{RECORDS_TEXT}files IN CNAME nas\n@ IN MX 10 files\n"),
    )
    .unwrap();
    let refused = check_one(&directory).expect_err("an MX target that is an alias");
    assert!(refused.to_string().contains("is an alias"), "{refused}");
    std::fs::write(
        directory.join(RECORDS),
        format!("{RECORDS_TEXT}@ IN MX 10 nas\n"),
    )
    .unwrap();
    check_one(&directory).expect("an MX target that is a host");
}

#[test]
fn check_one_refuses_a_zone_at_localhost() {
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join(DIR).join("mine");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), "name = \"localhost\"\n").unwrap();
    // Every address in it is loopback, so the records alone hold no mistake.
    std::fs::write(
        directory.join(RECORDS),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n@ IN A 127.0.0.1\n",
    )
    .unwrap();
    let refused = check_one(&directory).expect_err("a zone at localhost");
    assert_eq!(refused.setting.as_deref(), Some("name"), "{refused}");
}

/// `tadoru config validate` of a zone directory refuses a backslash at the very end of any
/// `.zone` file in it, read by the zone or not yet, with the file and the line, though the zone
/// loads it. Two backslashes pass.
#[test]
fn check_one_refuses_a_backslash_at_the_end_of_a_zone_file() {
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join(DIR).join("home");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), META_TEXT).unwrap();
    let ended = format!("{RECORDS_TEXT}note IN TXT a\\");
    std::fs::write(directory.join(RECORDS), &ended).unwrap();
    let refused = check_one(&directory).expect_err("a backslash at the end");
    assert_eq!(refused.file, directory.join(RECORDS));
    assert_eq!(refused.line, Some(6));
    assert!(
        refused
            .problem
            .starts_with("the file ends in a backslash that escapes nothing"),
        "{refused}"
    );
    std::fs::write(directory.join(RECORDS), format!("{ended}\\")).unwrap();
    check_one(&directory).expect("an escaped backslash");
    std::fs::write(directory.join("spare.zone"), "spare IN A 192.0.2.8\\").unwrap();
    let refused = check_one(&directory).expect_err("a file that no line reads");
    assert_eq!(
        (refused.file, refused.line),
        (directory.join("spare.zone"), Some(1))
    );
    // An error before the end hides nothing.
    let earlier = "bad IN TXT \"open\nspare IN A 192.0.2.8\\";
    std::fs::write(directory.join("spare.zone"), earlier).unwrap();
    let refused = check_one(&directory).expect_err("an earlier error");
    assert_eq!(
        (refused.file, refused.line),
        (directory.join("spare.zone"), Some(2))
    );
}

/// `tadoru config validate` of a zone directory refuses a backslash right before a CRLF line end
/// in any of its `.zone` files, read by the zone or not, as the text that a command brings.
/// The same file with `\013` passes.
#[test]
fn check_one_refuses_a_backslash_before_a_crlf_line_end() {
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join(DIR).join("home");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), META_TEXT).unwrap();
    std::fs::write(directory.join(RECORDS), RECORDS_TEXT).unwrap();
    std::fs::write(directory.join("spare.zone"), "spare IN TXT a\\\r\n").unwrap();
    let refused = check_one(&directory).expect_err("a file that no line reads");
    assert_eq!(
        (refused.file, refused.line, refused.problem.as_str()),
        (
            directory.join("spare.zone"),
            Some(1),
            "a backslash escapes the end of the line"
        )
    );
    std::fs::write(directory.join("spare.zone"), "spare IN TXT a\\013\r\n").unwrap();
    check_one(&directory).expect("a decimal escape");
    // A backslash before an LF too, at the first line of either line end.
    let both = "ok IN A 192.0.2.8\nspare IN TXT a\\\nmore IN TXT b\\\r\n";
    std::fs::write(directory.join("spare.zone"), both).unwrap();
    let refused = check_one(&directory).expect_err("both line ends");
    assert_eq!(
        (refused.file, refused.line),
        (directory.join("spare.zone"), Some(2))
    );
    // A `records.zone` that the zone reads, with the CRLF case on line 6 and an LF case on line
    // 7: the reader would refuse line 7, so the check comes first and names line 6.
    std::fs::remove_file(directory.join("spare.zone")).unwrap();
    let read = format!("{RECORDS_TEXT}note IN TXT a\\\r\nmore IN TXT b\\\n");
    std::fs::write(directory.join(RECORDS), read).unwrap();
    let refused = check_one(&directory).expect_err("both line ends in the read file");
    assert_eq!(
        (refused.file, refused.line, refused.problem.as_str()),
        (
            directory.join(RECORDS),
            Some(6),
            "a backslash escapes the end of the line"
        )
    );
}

/// The start reads the included files from the directory as the write path reads them from a
/// file set, and refuses a link in place of one.
#[test]
fn an_included_file_reads_on_both_paths_and_a_link_is_refused() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let directory = good_zone(root.path());
    std::fs::write(
        directory.join(RECORDS),
        format!("{RECORDS_TEXT}$INCLUDE iot.zone iot\n"),
    )
    .expect("the records");
    std::fs::write(directory.join("iot.zone"), "plug IN A 192.168.2.1\n").expect("iot.zone");
    let zones = read(root.path(), Served::Upstream).expect("a zone of three files");
    let zone = zones.iter().find(|zone| zone.id().as_str() == "home-arpa");
    assert_eq!(zone.expect("the zone").records(), 5);
    written(root.path()).expect("the write path reads it too");
    check_one(&directory).expect("and the check of one directory");

    #[cfg(unix)]
    {
        let elsewhere = tempfile::tempdir().expect("another temporary directory");
        let target = elsewhere.path().join("iot.zone");
        std::fs::write(&target, "plug IN A 192.168.2.1\n").expect("the target");
        std::fs::remove_file(directory.join("iot.zone")).expect("the file goes");
        std::os::unix::fs::symlink(&target, directory.join("iot.zone")).expect("a link");
        let refused = read(root.path(), Served::Upstream).expect_err("a linked file");
        assert!(refused.to_string().contains("symbolic link"), "{refused}");
        let refused = check_one(&directory).expect_err("a linked file");
        assert!(refused.to_string().contains("symbolic link"), "{refused}");
    }
}

/// No `zones/` directory is not an error, and the set is the built-in zones alone.
#[test]
fn a_config_root_with_no_zones_directory_has_only_the_built_in_ones() {
    let root = tempfile::tempdir().expect("a temporary directory");
    for served in [Served::Upstream, Served::Locally] {
        let zones = read(root.path(), served).expect("no zones is not an error");
        assert_eq!(zones.len(), built_in(served));
    }
}

#[test]
fn a_config_root_is_read_the_way_a_file_set_is() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let directory = root.path().join(DIR).join("home-arpa");
    std::fs::create_dir_all(&directory).expect("the zone directory");
    std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
    std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");

    let zones = read(root.path(), Served::Upstream).expect("one zone on disk");
    assert_eq!(zones.len(), with_one_zone(Served::Upstream));
    assert_eq!(
        zones
            .iter()
            .next()
            .expect("the one zone")
            .apex()
            .to_string(),
        "home.arpa."
    );
}

/// The start and the write path accept the same trees.
///
/// A third file in a zone directory, a directory inside one, a file directly in `zones/` and
/// a symbolic link are each a refused revision. So each must be a refused start, or a config
/// root somebody hand-edited runs until the next revision, which is then refused for a file
/// the start said nothing about.
#[test]
fn the_start_refuses_the_trees_a_file_set_refuses() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let directory = root.path().join(DIR).join("home-arpa");
    std::fs::create_dir_all(&directory).expect("the zone directory");
    std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
    std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");
    read(root.path(), Served::Upstream).expect("a zone of two files");

    // A third file in the zone directory. The write path refuses it, so this does.
    let third = directory.join("notes.txt");
    std::fs::write(&third, "mine\n").expect("a third file");
    let refused =
        read(root.path(), Served::Upstream).expect_err("a third file in a zone directory");
    assert!(refused.to_string().contains("notes.txt"), "{refused}");
    assert!(refused.to_string().contains(RECORDS), "{refused}");
    // And the command line's own pass over the directory refuses it too.
    let refused = check_one(&directory).expect_err("a third file in a zone directory");
    assert!(refused.to_string().contains("notes.txt"), "{refused}");
    std::fs::remove_file(&third).expect("the third file goes");

    // A directory inside the zone directory.
    std::fs::create_dir(directory.join("sub")).expect("a directory inside it");
    let refused =
        read(root.path(), Served::Upstream).expect_err("a directory inside a zone directory");
    assert!(refused.to_string().contains("sub"), "{refused}");
    std::fs::remove_dir(directory.join("sub")).expect("it goes");

    // A file directly in `zones/`, which is not a zone because a zone is a directory.
    let loose = root.path().join(DIR).join("home.arpa");
    std::fs::write(&loose, META_TEXT).expect("a loose file");
    let refused =
        read(root.path(), Served::Upstream).expect_err("a file directly in the zones directory");
    assert!(
        refused.to_string().contains("sits directly in the zones"),
        "{refused}"
    );
    std::fs::remove_file(&loose).expect("it goes");

    // A symbolic link, which would read a file from anywhere on the machine.
    let elsewhere = root.path().join("elsewhere.zone");
    std::fs::write(&elsewhere, RECORDS_TEXT).expect("a file outside the zone");
    std::fs::remove_file(directory.join(RECORDS)).expect("the records go");
    std::os::unix::fs::symlink(&elsewhere, directory.join(RECORDS)).expect("the link");
    let refused = read(root.path(), Served::Upstream).expect_err("a linked records file");
    assert!(
        refused.to_string().contains("is a symbolic link"),
        "{refused}"
    );
}

/// One file of a zone is read under the bound the write path applies.
///
/// A master file over the bound passed the command line and was then refused by the write
/// path, which is the worst order: the operator is told the zone is good and the revision
/// carrying it is refused.
#[test]
fn a_zone_file_past_the_size_bound_is_refused_on_both_paths() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let directory = root.path().join(DIR).join("home-arpa");
    std::fs::create_dir_all(&directory).expect("the zone directory");
    std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
    let mut records = String::from(RECORDS_TEXT);
    while records.len() as u64 <= settings::MAX_ZONE_FILE_BYTES {
        records.push_str("; a comment nobody reads\n");
    }
    std::fs::write(directory.join(RECORDS), &records).expect("a large records file");

    let refused = read(root.path(), Served::Upstream).expect_err("a records file past the bound");
    assert!(
        refused
            .to_string()
            .contains(&settings::MAX_ZONE_FILE_BYTES.to_string()),
        "{refused}"
    );
    let refused = check_one(&directory).expect_err("a records file past the bound");
    assert!(
        refused
            .to_string()
            .contains(&settings::MAX_ZONE_FILE_BYTES.to_string()),
        "{refused}"
    );
}

/// `zone.toml` keeps the bound of every configuration file, on both paths: the master file
/// beside it holds more, and the metadata does not.
#[test]
fn a_zone_toml_keeps_the_bound_of_a_configuration_file() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let directory = root.path().join(DIR).join("home-arpa");
    std::fs::create_dir_all(&directory).expect("the zone directory");
    let mut meta = String::from(META_TEXT);
    while meta.len() as u64 <= settings::MAX_FILE_BYTES {
        meta.push_str("# a comment nobody reads\n");
    }
    std::fs::write(directory.join(META), &meta).expect("a large metadata file");
    std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");
    let limit = settings::MAX_FILE_BYTES.to_string();
    let refused = check_one(&directory).expect_err("a zone.toml past its bound");
    assert!(refused.to_string().contains(&limit), "{refused}");
    let refused = read(root.path(), Served::Upstream).expect_err("a zone.toml past its bound");
    assert!(refused.to_string().contains(&limit), "{refused}");
    let meta_path = Path::new("zones/home-arpa/zone.toml");
    assert_eq!(settings::max_bytes_of(meta_path), settings::MAX_FILE_BYTES);
    let records_path = Path::new("zones/home-arpa/records.zone");
    assert_eq!(
        settings::max_bytes_of(records_path),
        settings::MAX_ZONE_FILE_BYTES
    );
}

#[test]
fn one_zone_directory_is_checked_on_its_own() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let directory: PathBuf = root.path().join(DIR).join("home-arpa");
    std::fs::create_dir_all(&directory).expect("the zone directory");
    std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
    std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");
    check_one(&directory).expect("a zone of two good files");

    // And the same directory with one file gone.
    std::fs::remove_file(directory.join(RECORDS)).expect("the records go");
    let refused = check_one(&directory).expect_err("half a zone");
    assert!(refused.to_string().contains(RECORDS), "{refused}");
}

/// What the write path says about a whole config root: the walk, then the set.
///
/// The start reads the root with [`read`], and a revision reads it with this. A tree one
/// accepts and the other refuses is the bug the three tests below exist to catch, because
/// the server then either refuses every change or refuses to start.
fn written(root: &Path) -> Result<(), ConfigError> {
    let files = crate::command::read_set(root)?;
    let pairs: Vec<(String, String)> = files
        .iter()
        .filter_map(|(path, (bytes, _))| {
            let name = path.to_str()?;
            let text = std::str::from_utf8(bytes).ok()?;
            Some((String::from(name), String::from(text)))
        })
        .collect();
    let pairs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_str()))
        .collect();
    settings::check_set(root, &pairs)
}

/// A zone directory this build writes, for a test that then breaks the tree around it.
fn good_zone(root: &Path) -> PathBuf {
    let directory = root.join(DIR).join("home-arpa");
    std::fs::create_dir_all(&directory).expect("the zone directory");
    std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
    std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");
    directory
}

#[test]
fn a_zones_directory_that_is_a_link_is_refused_on_both_paths() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let elsewhere = tempfile::tempdir().expect("another temporary directory");
    good_zone(elsewhere.path());
    std::os::unix::fs::symlink(elsewhere.path().join(DIR), root.path().join(DIR))
        .expect("the link");

    let refused = read(root.path(), Served::Upstream).expect_err("a linked zones directory");
    assert!(refused.to_string().contains("symbolic link"), "{refused}");
    let refused = written(root.path()).expect_err("a linked zones directory");
    assert!(refused.to_string().contains("symbolic link"), "{refused}");
}

#[test]
fn a_directory_inside_a_zone_is_refused_on_both_paths() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let directory = good_zone(root.path());
    // Empty, which is the case a file set cannot see.
    std::fs::create_dir(directory.join("junk")).expect("a directory inside the zone");

    let refused = read(root.path(), Served::Upstream).expect_err("a directory inside a zone");
    assert!(refused.to_string().contains("junk"), "{refused}");
    let refused = written(root.path()).expect_err("a directory inside a zone");
    assert!(refused.to_string().contains("junk"), "{refused}");
}

#[test]
fn an_empty_zone_directory_is_no_zone_on_both_paths() {
    let root = tempfile::tempdir().expect("a temporary directory");
    good_zone(root.path());
    // `mkdir zones/later` and nothing else, which is where an operator starts.
    std::fs::create_dir(root.path().join(DIR).join("later")).expect("an empty zone directory");

    let zones = read(root.path(), Served::Upstream).expect("an empty directory is not a zone");
    assert_eq!(
        zones.len(),
        with_one_zone(Served::Upstream),
        "only the zone with files in it"
    );
    // The count alone passes if the zone with files in it disappeared too, because this build
    // serves `home.arpa` and the two counts are the same. Review asked for the zone itself.
    let mine = zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator)
        .expect("the zone with files in it");
    assert_eq!(mine.id().as_str(), "home-arpa");
    assert!(mine.records() > 0, "and it holds what its file holds");
    written(root.path()).expect("an empty directory is not a zone");

    // And one file in it is still half a zone, on both paths.
    std::fs::write(root.path().join(DIR).join("later").join(META), META_TEXT).expect("half a zone");
    let refused = read(root.path(), Served::Upstream).expect_err("half a zone");
    assert!(refused.to_string().contains(RECORDS), "{refused}");
    let refused = written(root.path()).expect_err("half a zone");
    assert!(refused.to_string().contains(RECORDS), "{refused}");
}

/// The zones directory spelled another way is refused on every path.
///
/// A capital Z. On a case-insensitive filesystem, which macOS has by default, `root/zones`
/// opens this directory. So a read path that joined the name served a zone that the write path
/// called an ordinary file and never checked. Ignoring the name was the first fix, and review
/// showed it leaves the write path writing `Zones/home-arpa/zone.toml` into the real zone.
#[test]
fn a_zones_directory_spelled_another_way_is_refused_on_both_paths() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let directory = root.path().join("Zones").join("home-arpa");
    std::fs::create_dir_all(&directory).expect("the zone directory");
    std::fs::write(directory.join(META), META_TEXT).expect("the metadata");
    std::fs::write(directory.join(RECORDS), RECORDS_TEXT).expect("the records");

    let refused =
        read(root.path(), Served::Upstream).expect_err("another spelling of the zones directory");
    assert!(refused.to_string().contains("another way"), "{refused}");
    let refused = written(root.path()).expect_err("another spelling of the zones directory");
    assert!(refused.to_string().contains("another way"), "{refused}");

    // And the path rules say the same about one path, which is what a command carries.
    let inside = Path::new("Zones").join("home-arpa").join(META);
    let refused = placement_of(&inside).expect_err("another spelling in a command");
    assert!(refused.to_string().contains("another way"), "{refused}");
    let refused =
        directory_allowed(Path::new("Zones/home-arpa")).expect_err("another spelling walked");
    assert!(refused.to_string().contains("another way"), "{refused}");
}

#[test]
fn a_stray_file_in_a_zone_is_refused_on_both_paths() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let directory = good_zone(root.path());
    // `bootstrap.toml` on purpose: it is the one name the config root itself skips, and a
    // rule written for the root and reused inside a zone skipped it here as well.
    std::fs::write(directory.join(crate::Bootstrap::FILE), "roots = {}\n")
        .expect("a stray file in the zone");

    let refused = read(root.path(), Served::Upstream).expect_err("a stray file in a zone");
    assert!(
        refused.to_string().contains(crate::Bootstrap::FILE),
        "{refused}"
    );
    let refused = written(root.path()).expect_err("a stray file in a zone");
    assert!(
        refused.to_string().contains(crate::Bootstrap::FILE),
        "{refused}"
    );
}

/// A zone read through the configuration carries the policy of its `zone.toml`, and a check of
/// `zone.toml` alone refuses what the read refuses.
#[test]
fn a_zone_read_carries_its_policy() {
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join(DIR).join("home");
    std::fs::create_dir_all(&directory).unwrap();
    let rules = "[[update.allow]]\nfrom = [\"192.168.1.2\"]\nnames = [\"*.dhcp.home.arpa\"]\n\
                 types = [\"A\"]\n";
    std::fs::write(directory.join(META), format!("{META_TEXT}{rules}")).unwrap();
    std::fs::write(directory.join(RECORDS), RECORDS_TEXT).unwrap();
    let zones = read(dir.path(), Served::Upstream).unwrap();
    let held = zones
        .covering(&Name::from_text("home.arpa").unwrap())
        .expect("the zone");
    assert_eq!(held.policy().map(|policy| policy.rules().len()), Some(1));

    let empty = format!("{META_TEXT}[update]\nallow = []\n");
    let refused = settings::check_file(&directory.join(META), &empty).unwrap_err();
    assert_eq!(refused.setting.as_deref(), Some("update.allow"));
}

/// The three keys of `[zones]` that a zone can set are read into its overrides, each `None`
/// where the file writes none, and an empty `query_from` reads as a list of no network. A zone
/// read through the configuration carries them.
#[test]
fn the_keys_of_the_zone_defaults_are_read() {
    let read_meta = |lines: &str| {
        let raw = meta_of(lines);
        let checked = validate_meta(&raw, Path::new(META)).unwrap();
        overrides_of(&raw, &checked, Path::new(META)).unwrap()
    };
    assert_eq!(read_meta(""), zone::Overrides::default());
    let all = read_meta(
        "default_ttl = 600\nns_ttl = 86400\nserial = \"date\"\n\
         query_from = [\"192.168.1.0/24\", \"fd00::/8\"]\n",
    );
    assert_eq!(all.default_ttl(), Some(600));
    assert_eq!(all.ns_ttl(), Some(86400));
    assert_eq!(read_meta("default_ttl = 600\n").ns_ttl(), None);
    assert_eq!(all.serial(), Some(zone::SerialScheme::Date));
    assert_eq!(all.query_from().map(<[_]>::len), Some(2));
    assert_eq!(read_meta("query_from = []\n").query_from(), Some(&[][..]));
    // No table lets `[zones]` decide. A table, with rules or with none, names the rules of the
    // zone, so `[transfer]` alone closes it as `allow = []` does.
    assert_eq!(read_meta("").transfer(), None);
    let one = read_meta("[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n");
    assert_eq!(one.transfer().map(|rules| rules.rules().len()), Some(1));
    for closed in ["[transfer]\nallow = []\n", "[transfer]\n"] {
        assert_eq!(
            read_meta(closed).transfer(),
            Some(&zone::TransferRules::default()),
            "{closed:?}"
        );
    }
    // No key lets `[zones]` decide, and `notify = []` names a list of nobody.
    assert_eq!(read_meta("").notify(), None);
    assert_eq!(
        read_meta("notify = []\n").notify(),
        Some(&zone::NotifyTargets::default())
    );
    // A link-local target keeps its link here too, so one address on two links is two.
    let linked = read_meta("notify = [\"[fe80::53%2]:53\", \"fe80::53%3\"]\n");
    assert_eq!(
        linked
            .notify()
            .map(|list| list.targets().iter().map(ToString::to_string).collect()),
        Some(vec![
            String::from("[fe80::53%2]:53"),
            String::from("[fe80::53%3]:53")
        ])
    );
    let two = read_meta("notify = [\"192.0.2.53\", \"[2001:db8::53]:5300\"]\n");
    assert_eq!(
        two.notify().map(zone::NotifyTargets::targets),
        Some(
            &[
                "192.0.2.53:53".parse().unwrap(),
                "[2001:db8::53]:5300".parse().unwrap()
            ][..]
        )
    );

    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join(DIR).join("home");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(
        directory.join(META),
        format!("{META_TEXT}serial = \"unixtime\"\n"),
    )
    .unwrap();
    std::fs::write(directory.join(RECORDS), RECORDS_TEXT).unwrap();
    let zones = read(dir.path(), Served::Upstream).unwrap();
    let held = zones
        .covering(&Name::from_text("home.arpa").unwrap())
        .expect("the zone");
    assert_eq!(
        held.overrides().serial(),
        Some(zone::SerialScheme::UnixTime)
    );
    assert_eq!(held.overrides().query_from(), None, "the table decides");
}

/// Test 32. `tadoru config validate` of the folder of a secondary passes, and a fault of its files
/// is still named. Break: keep the refusal of the kind in the check of one zone.
#[test]
fn the_check_of_one_zone_takes_a_secondary() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(DIR).join("corp");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), SECONDARY_TEXT).unwrap();
    let checked = check_one(&directory);
    assert!(checked.is_ok(), "{checked:?}");
    std::fs::write(
        directory.join(META),
        format!("{SECONDARY_TEXT}serial = \"increment\"\n"),
    )
    .unwrap();
    let refused = check_one(&directory).expect_err("a key of a primary");
    assert_eq!(refused.setting.as_deref(), Some("serial"), "{refused}");
}

/// `tadoru config validate` of the folder of a local root takes it, as the write path
/// does, and still names a fault of its files. Break: the check of one zone refuses the kind.
#[test]
fn the_check_of_one_zone_takes_a_local_root() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(DIR).join("root");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), LOCAL_ROOT_TEXT).unwrap();
    check_one(&directory).expect("a local root");
    std::fs::write(
        directory.join(META),
        format!("{LOCAL_ROOT_TEXT}serial = \"increment\"\n"),
    )
    .unwrap();
    let refused = check_one(&directory).expect_err("a key of a primary");
    assert_eq!(refused.setting.as_deref(), Some("serial"), "{refused}");
}

/// The check of one zone, `tadoru config validate zones/<id>`, takes a catalog zone that reads,
/// as the server serves the kind, and still refuses a fault of its files. Break: keep the refusal
/// of the kind in the check of one zone.
#[test]
fn the_check_of_one_zone_takes_a_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join(DIR).join("catalog");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), CATALOG_TEXT).unwrap();
    check_one(&directory).expect("a catalog zone");
    std::fs::write(directory.join(RECORDS), "@ 0 IN NS invalid.\n").unwrap();
    let refused = check_one(&directory).expect_err("a records.zone beside it");
    assert_eq!(refused.setting.as_deref(), Some("zones"));
}

/// Test 28. `tadoru config validate` of the folder of a member with no primaries of its own passes:
/// the check of one zone knows no catalog, and the set is not checked. Break: a member refused
/// where its file writes no primaries.
#[test]
fn a_member_reads_alone() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(DIR).join("shop");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), MEMBER_TEXT).unwrap();
    check_one(&directory).expect("a member alone");
    let meta = checked(MEMBER_TEXT).expect("a member");
    let settings::zones::ZoneKind::Secondary(read) = meta.kind() else {
        panic!("not a secondary");
    };
    assert_eq!(read.primaries(), None);
    assert_eq!(read.notifiers(), None);
}

/// The smallest member of the secondary catalog zone `catalog`, with no primaries of its own.
const MEMBER_TEXT: &str = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                           member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";

/// The text `text`, checked as a `zone.toml`.
fn checked(text: &str) -> Result<settings::zones::ZoneMeta, ConfigError> {
    let raw: raw::Zone = toml::from_str(text).expect("a zone.toml that parses");
    validate_meta(&raw, Path::new(META))
}
