//! Tests of the import and the export of `tadoru blocklist`.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::cli::tests::{adopted, applied};
use crate::cli::*;
use config::{Decided, Source};

/// An import adds the names and leaves the rest of the file alone.
///
/// The sources, the comments and the entries somebody typed all survive. The first
/// version of this command rebuilt the file from the running generation, which wrote a
/// file holding nothing but the imported names. It took the sources away. Found by
/// running it.
#[test]
fn an_import_adds_names_and_keeps_the_rest_of_the_file() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    // Through the write path, so the config root and the configuration agree about it. An
    // import refuses where they differ.
    applied(
        &roots,
        "# the lists this house uses\n[[source]]\nid = \"ours\"\nurl = \
         \"https://lists.example.com/names.txt\"\n\n[[allow]]\nname = \
         \"clicks.example.com\"\nnote = \"the shop\"\n",
    );

    let list = dir.path().join("names.txt");
    std::fs::write(
        &list,
        "# from the old server\ntracker.example.net\n*.metrics.example.org\n0.0.0.0 \
         ads.example.co.uk\n\nclicks.example.com\n",
    )
    .unwrap();

    import(&roots, Place::Allow, list.to_str().unwrap()).unwrap();

    let after = std::fs::read_to_string(&file).unwrap();
    assert!(after.contains("# the lists this house uses"), "{after}");
    assert!(after.contains("id = \"ours\""), "{after}");
    assert!(after.contains("note = \"the shop\""), "{after}");

    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    assert_eq!(blocking.sources().len(), 1, "the source is still there");
    let names: Vec<String> = blocking
        .allows()
        .iter()
        .map(|entry| blocklist::text_of(entry.name().encoded()))
        .collect();
    assert_eq!(
        names,
        vec![
            "clicks.example.com",
            "tracker.example.net",
            "metrics.example.org",
            "ads.example.co.uk",
        ],
        "a `*.name` line and a hosts line are the same name as a plain one"
    );

    // Twice is once. A second run of the same file has nothing to add, so it makes no
    // revision, which is what lets a script run it on every deploy.
    let before = std::fs::read_to_string(&file).unwrap();
    import(&roots, Place::Allow, list.to_str().unwrap()).unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
}

/// A file that writes its list inline keeps its entries.
///
/// `allow = [{ name = "..." }]` is the same configuration as `[[allow]]`, and TOML lets
/// somebody write either. Writing an array of tables over the inline array threw the
/// entries away. Found by review.
#[test]
fn an_import_keeps_a_list_that_was_written_inline() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    applied(&roots, "allow = [{ name = \"kept.example.com\" }]\n");

    let list = dir.path().join("names.txt");
    std::fs::write(&list, "added.example.net\nKEPT.Example.com.\n").unwrap();
    import(&roots, Place::Allow, list.to_str().unwrap()).unwrap();

    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    let mut names: Vec<String> = blocking
        .allows()
        .iter()
        .map(|entry| blocklist::text_of(entry.name().encoded()))
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["added.example.net", "kept.example.com"],
        "the inline entry is still there, and the name written in upper case with a \
         trailing dot is the one it already held"
    );
    let after = std::fs::read_to_string(&file).unwrap();
    assert!(
        after.contains("allow = ["),
        "the list stays written the way the file writes it: {after}"
    );
}

/// A broken `blocking.toml` in a checkout that no revision runs yet is a refusal that names
/// the file, and the import changes nothing: the checkout keeps its bytes, and no revision and
/// no row are made. The text, `==\n.=`, panicked `toml_edit` 0.23.10 before the strict read of
/// `settings::toml_text`. The control: the same import over a file that reads adds the name.
#[test]
fn an_import_over_a_broken_checkout_is_a_refusal_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    // A start that refused the file made the lock of the state root and the state file before it
    // read the file.
    drop(crate::cli::tests::owned(&roots.state.path));
    state::testing::state_file(&roots.state.path).unwrap();
    let file = roots.config.path.join(settings::blocking::FILE);
    std::fs::write(&file, "==\n.=").unwrap();
    let list = dir.path().join("names.txt");
    std::fs::write(&list, "tracker.example.net\n").unwrap();

    let refused = import(&roots, Place::Allow, list.to_str().unwrap()).expect_err("a broken file");
    assert!(
        refused.starts_with("blocking.toml: TOML parse error at line 1"),
        "{refused}"
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "==\n.=");
    let manager = ConfigManager::open(&roots).unwrap();
    assert_eq!(manager.generations().current().unwrap(), None);
    assert!(manager.revisions(None, 10).unwrap().is_empty());
    drop(manager);

    std::fs::write(&file, "# ours\n").unwrap();
    import(&roots, Place::Allow, list.to_str().unwrap()).unwrap();
    let after = std::fs::read_to_string(&file).unwrap();
    assert!(after.contains("# ours\n"), "{after}");
    assert!(after.contains("name = \"tracker.example.net\""), "{after}");
}

/// A hosts line holding several names imports all of them.
///
/// `read_line` gives back the first rule of a line, so the first version of this imported
/// half of `0.0.0.0 a.example b.example`. Found by review.
#[test]
fn a_hosts_line_of_several_names_imports_every_one() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    let list = dir.path().join("names.txt");
    std::fs::write(
        &list,
        "0.0.0.0 first.example.com second.example.com\n127.0.0.1 third.example.com\n::1 \
         fourth.example.com\n",
    )
    .unwrap();
    import(&roots, Place::Block, list.to_str().unwrap()).unwrap();

    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    assert_eq!(
        blocking.blocks().len(),
        4,
        "every name on a hosts line is a rule, and all three null addresses count"
    );
}

/// A line that is not text refuses the file, and says which line.
///
/// Reading the file as text refused it before any line was read, with a message about
/// UTF-8 rather than about the line. Found by review.
#[test]
fn a_line_that_is_not_text_names_its_line() {
    let (dir, roots) = adopted();
    let list = dir.path().join("names.txt");
    let mut body = b"good.example.com\n".to_vec();
    body.extend_from_slice(&[0xff, 0xfe, b'\n']);
    std::fs::write(&list, &body).unwrap();

    let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("not text");
    assert!(said.contains("line 2"), "{said}");
    assert!(said.contains("nothing was imported"), "{said}");
}

/// An import refuses where the file in the config root is not what the configuration holds.
///
/// The two disagree after an edit nobody applied, and after a projection that failed. This
/// command cannot tell those apart, and building on the wrong one takes away either the
/// operator's edit or the running configuration's sources. Found by review.
#[test]
fn an_import_refuses_a_config_root_that_disagrees_with_the_configuration() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    applied(&roots, "[[block]]\nname = \"ads.example.net\"\n");

    // An edit by hand, which is not a revision while the server is stopped.
    std::fs::write(&file, "[[block]]\nname = \"other.example.net\"\n").unwrap();
    let before = std::fs::read_to_string(&file).unwrap();

    let list = dir.path().join("names.txt");
    std::fs::write(&list, "third.example.net\n").unwrap();
    let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("the two disagree");
    assert!(said.contains("is not what revision"), "{said}");
    assert!(said.contains("config apply"), "{said}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);

    // Applying the edit makes them agree, and then the import lands.
    applied(&roots, &before);
    import(&roots, Place::Block, list.to_str().unwrap()).unwrap();
    assert_eq!(
        settings::blocking::Blocking::read(&file)
            .unwrap()
            .blocks()
            .len(),
        2
    );
}

/// An input longer than one configuration file is refused before it is held in memory.
#[test]
fn an_import_of_too_much_is_refused() {
    let (dir, roots) = adopted();
    let list = dir.path().join("names.txt");
    let one = "n.example.com\n";
    let over = one.repeat((settings::MAX_FILE_BYTES as usize / one.len()) + 2);
    assert!(over.len() as u64 > settings::MAX_FILE_BYTES);
    std::fs::write(&list, &over).unwrap();

    let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("too much");
    assert!(
        said.contains(&settings::MAX_FILE_BYTES.to_string()),
        "{said}"
    );
    assert!(said.contains("Nothing was imported"), "{said}");
}

/// An import of a file with one bad line writes nothing, and says which line.
///
/// All or nothing. Half an allow list is worse than none, because the operator believes
/// the file landed.
#[test]
fn an_import_of_a_file_with_one_bad_line_writes_nothing() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    applied(&roots, "[[block]]\nname = \"ads.example.net\"\n");
    let before = std::fs::read_to_string(&file).unwrap();

    let list = dir.path().join("names.txt");
    std::fs::write(
        &list,
        "good.example.com\nthis is not a name\nalso.good.example\n",
    )
    .unwrap();
    let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("one bad line");
    assert!(said.contains("line 2"), "{said}");
    assert!(said.contains("nothing was imported"), "{said}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);

    // A rule in a syntax this build does not read is the same answer, and it names the line
    // rather than counting it as one this build accepted. An element rule is one of those: the
    // Adblock reader reads `||name^` and nothing about a page.
    std::fs::write(&list, "good.example.com\nexample.com##.ad-banner\n").unwrap();
    let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("an ABP rule");
    assert!(said.contains("line 2"), "{said}");
    assert!(said.contains("does not read"), "{said}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);

    // A `$badfilter` line cancels a rule in the list it came from, and an import has no list to
    // cancel in.
    std::fs::write(&list, "good.example.com\n||ads.example.com^$badfilter\n").unwrap();
    let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("a cancellation");
    assert!(said.contains("line 2"), "{said}");
    assert!(said.contains("cancels a rule"), "{said}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);

    // And a file of nothing but comments is not an import either.
    std::fs::write(&list, "# nothing here\n\n").unwrap();
    let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("no names");
    assert!(said.contains("holds no names"), "{said}");
}

/// An import that would pass the entry bound writes nothing, and names both numbers.
#[test]
fn an_import_past_the_entry_bound_writes_nothing() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    let list = dir.path().join("names.txt");

    let names: String = (0..settings::blocking::MAX_ENTRIES)
        .map(|at| format!("n{at}.example.com\n"))
        .collect();
    std::fs::write(&list, &names).unwrap();
    import(&roots, Place::Block, list.to_str().unwrap()).unwrap();
    assert_eq!(
        settings::blocking::Blocking::read(&file)
            .unwrap()
            .blocks()
            .len(),
        settings::blocking::MAX_ENTRIES
    );

    let before = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&list, "one.more.example.com\n").unwrap();
    let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("one too many");
    assert!(
        said.contains(&(settings::blocking::MAX_ENTRIES + 1).to_string()),
        "{said}"
    );
    assert!(
        said.contains(&settings::blocking::MAX_ENTRIES.to_string()),
        "{said}"
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
}

/// An import into a config root with no `blocking.toml` creates it.
///
/// Blocking is optional, so an import is often the first thing that writes this file.
/// A `ReplaceFile` payload refuses a file the configuration does not hold, so the first
/// version of this command failed on a fresh installation. Found by running it.
#[test]
fn an_import_creates_the_file_where_there_is_none() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);

    // A configuration with no `blocking.toml` at all, which is what deleting it means
    // and what an installation from before the file existed looks like. Through the
    // write path, so the generation and the config root agree about it being gone.
    let manager = open(&roots).unwrap();
    submit_payload(
        &manager,
        Payload::DeleteFile {
            path: PathBuf::from(settings::blocking::FILE),
        },
        None,
    )
    .unwrap();
    drop(manager);
    assert!(!file.exists(), "the delete left the file behind");

    let list = dir.path().join("names.txt");
    std::fs::write(&list, "first.example.com\nsecond.example.com\n").unwrap();
    import(&roots, Place::Block, list.to_str().unwrap()).unwrap();

    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    assert_eq!(blocking.blocks().len(), 2);
}

/// A blocker regex list imports, with each of the five mappings.
///
/// One file holding all of them, because what the table of the pattern rules promises is the
/// set rather than any one line.
#[test]
fn a_blocker_regex_list_imports() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    applied(
        &roots,
        "# the answer this house gives\nmode = \"address\"\nblock_v4 = \
         \"10.0.0.1\"\n\n[[allow]]\nname = \"clicks.example.com\"\n",
    );

    let list = dir.path().join("regex.list");
    std::fs::write(
        &list,
        "# from the old server\n^ads\\.\n^track\\.;querytype=AAAA\n\
         ^beacon\\.;reply=NXDOMAIN\n^pixel\\.;reply=NODATA\n^banner\\.;reply=IP\n\
         ^(?!www\\.)shop\\.example\\.com$\n",
    )
    .unwrap();

    // The last line uses a lookahead, which this engine has none of, so the file is
    // refused and the line names itself.
    let said = import(&roots, Place::Regex, list.to_str().unwrap())
        .expect_err("a pattern this engine cannot compile");
    assert!(said.contains("line 7"), "{said}");
    assert!(said.contains("nothing was imported"), "{said}");

    std::fs::write(
        &list,
        "# from the old server\n^ads\\.\n^track\\.;querytype=AAAA\n\
         ^beacon\\.;reply=NXDOMAIN\n^pixel\\.;reply=NODATA\n^banner\\.;reply=IP\n\
         ^many\\.;querytype=A,aaaa;invert\n",
    )
    .unwrap();
    import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();

    // The rest of the file survives, the same as a name import.
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("# the answer this house gives"), "{text}");
    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    assert_eq!(blocking.allows().len(), 1, "the entry is still there");

    let rules = blocking.patterns();
    assert_eq!(rules.len(), 6);
    assert_eq!(rules[0].pattern, "^ads\\.");
    assert_eq!(rules[0].action, blocklist::Action::Block);
    assert_eq!(
        rules[0].qtype, None,
        "a line with no modifier is every type"
    );
    assert_eq!(rules[0].mode, None, "and the group's answer");
    assert!(!rules[0].invert);

    assert_eq!(rules[1].qtype, Some(vec![blocklist::RecordType::AAAA]));
    assert_eq!(rules[2].mode, Some(tadoru_core::Blocked::NxDomain));
    assert_eq!(rules[3].mode, Some(tadoru_core::Blocked::NoData));

    // `reply=IP` names no address, so the address is the one the file already answers
    // with. A rule with `mode = "address"` and no address of its own is refused by the
    // configuration check, so the mode alone cannot be written.
    assert_eq!(
        rules[4].mode,
        Some(tadoru_core::Blocked::V4(std::net::Ipv4Addr::new(
            10, 0, 0, 1
        )))
    );

    assert_eq!(
        rules[5].qtype,
        Some(vec![blocklist::RecordType::A, blocklist::RecordType::AAAA]),
        "a comma separated list, in any case"
    );
    assert!(rules[5].invert, "and `;invert` is the sixth mapping");

    // Twice is once, which is what `already` counts. A rule is the same rule when every
    // field a rule acts on is the same, whatever the file wrote in what order.
    import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();
    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    assert_eq!(blocking.patterns().len(), 6, "a second run added nothing");
}

/// A negated query type is refused rather than approximated.
///
/// `;querytype=!A` means every type except A, and no field here writes that. Reading it as
/// "A" inverts the rule, which blocks what the operator allowed.
#[test]
fn a_negated_query_type_is_refused() {
    let (dir, roots) = adopted();
    let list = dir.path().join("regex.list");
    std::fs::write(&list, "^ads\\.\n^track\\.;querytype=!A\n").unwrap();

    let said = import(&roots, Place::Regex, list.to_str().unwrap())
        .expect_err("a type no field here holds");
    assert!(said.contains("line 2"), "{said}");
    assert!(said.contains("except A"), "{said}");
    assert!(said.contains("nothing was imported"), "{said}");

    let file = roots.config.path.join(settings::blocking::FILE);
    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    assert!(blocking.patterns().is_empty(), "the first line landed");
}

/// A `reply=` value this server has no mode for is refused.
#[test]
fn an_unknown_reply_is_refused() {
    let (dir, roots) = adopted();
    let list = dir.path().join("regex.list");
    std::fs::write(&list, "^ads\\.;reply=REFUSED\n").unwrap();

    let said = import(&roots, Place::Regex, list.to_str().unwrap())
        .expect_err("an answer this server does not give");
    assert!(said.contains("reply=REFUSED"), "{said}");
    assert!(said.contains("NXDOMAIN"), "{said}");

    // And a modifier that is not one of the three named.
    std::fs::write(&list, "^ads\\.;querytype=A;wildcard\n").unwrap();
    let said = import(&roots, Place::Regex, list.to_str().unwrap())
        .expect_err("a modifier this does not read");
    assert!(said.contains("wildcard"), "{said}");
}

/// `reply=IP` with no address in the file names the fix instead of writing a refused rule.
#[test]
fn a_reply_of_ip_without_an_address_says_what_to_write() {
    let (dir, roots) = adopted();
    applied(&roots, "[[block]]\nname = \"ads.example.com\"\n");

    let list = dir.path().join("regex.list");
    std::fs::write(&list, "^ads\\.;reply=IP\n").unwrap();
    let said = import(&roots, Place::Regex, list.to_str().unwrap())
        .expect_err("no address to answer with");
    assert!(said.contains("block_v4"), "{said}");
    assert!(said.contains("Nothing was imported"), "{said}");
    assert!(
        said.contains("line 1"),
        "every other refusal names its line, and so does this one: {said}"
    );
}

/// A query type this build does not name is refused with the form that takes it.
///
/// `AFSDB` is a real type and `OTHER` is a blocker class, and one message covers both
/// because the line cannot say which it meant.
#[test]
fn a_query_type_this_build_does_not_name_says_the_number_form() {
    let (dir, roots) = adopted();
    let list = dir.path().join("regex.list");
    std::fs::write(&list, "^ads\\.;querytype=AFSDB\n").unwrap();

    let said = import(&roots, Place::Regex, list.to_str().unwrap())
        .expect_err("a type this build does not name");
    assert!(said.contains("line 1"), "{said}");
    assert!(said.contains("TYPE18"), "{said}");
    assert!(said.contains("OTHER"), "{said}");
}

/// A rule the file holds for one group is not the rule an import writes.
///
/// An imported rule names no group, so it covers the house. Counting the narrow rule as this
/// one leaves every other group uncovered and says nothing changed.
#[test]
fn a_rule_for_one_group_is_not_the_imported_rule() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    applied(
        &roots,
        "[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"default\"]\n",
    );

    let list = dir.path().join("regex.list");
    std::fs::write(&list, "^ads\\.\n").unwrap();
    import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();

    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    assert_eq!(
        blocking.patterns().len(),
        2,
        "the narrow rule stayed and the house rule landed"
    );
}

/// The same address written two ways is one address, so the rule is already there.
#[test]
fn an_address_written_another_way_is_not_a_second_rule() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    applied(
        &roots,
        "mode = \"address\"\nblock_v6 = \"0:0:0:0:0:0:0:1\"\n\n[[regex]]\npattern = \
         \"^ads\\\\.\"\nmode = \"address\"\nblock_v6 = \"::1\"\n",
    );

    let list = dir.path().join("regex.list");
    std::fs::write(&list, "^ads\\.;reply=IP\n").unwrap();
    import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();

    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    assert_eq!(blocking.patterns().len(), 1, "one address, one rule");
}

/// A `regex` key that is not a list of rules is refused rather than written over.
///
/// The configuration refuses such a file anyway. Replacing it passes the check and takes away
/// what somebody typed, which is the one outcome worse than a refusal. `list_import::with_rules` rather
/// than `import`, because such a file never becomes a revision to import against.
#[test]
fn a_regex_key_that_is_not_a_list_is_refused() {
    let rule = Pattern {
        at: 1,
        rule: blocklist::RegexRule::new(0, String::from("^ads\\."), blocklist::Action::Block),
        address: false,
    };
    let said = list_import::with_rules("regex = \"keep me\"\n", &[rule])
        .expect_err("a key to keep")
        .said_of_rules();
    assert!(said.contains("regex"), "{said}");
    assert!(said.contains("Nothing was imported"), "{said}");
}

/// A line the file holds twice is one rule, and the repeat does not reach the bound.
#[test]
fn a_repeated_line_is_one_rule() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);

    let mut body = String::new();
    for at in 0..blocklist::pattern::MAX_PATTERNS {
        body.push_str(&format!("^ads{at}\\.\n"));
    }
    body.push_str("^ads0\\.\n");
    let list = dir.path().join("regex.list");
    std::fs::write(&list, &body).unwrap();

    import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();
    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    assert_eq!(
        blocking.patterns().len(),
        blocklist::pattern::MAX_PATTERNS,
        "the repeat added nothing and refused nothing"
    );
}

/// A regex list writes into the shape the file already uses, as a name list does.
#[test]
fn a_regex_list_keeps_rules_that_were_written_inline() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    applied(
        &roots,
        "regex = [{ pattern = \"^ads\\\\.\", qtype = [\"aaaa\"] }]\n",
    );

    let list = dir.path().join("regex.list");
    // The first line is the inline rule written another way: `action` left out is
    // `block`, and `aaaa` is `AAAA`. So it is already there.
    std::fs::write(&list, "^ads\\.;querytype=AAAA\n^track\\.\n").unwrap();
    import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();

    let text = std::fs::read_to_string(&file).unwrap();
    assert!(
        text.contains("regex = ["),
        "the inline shape survived: {text}"
    );
    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    let patterns: Vec<&str> = blocking
        .patterns()
        .iter()
        .map(|rule| rule.pattern.as_str())
        .collect();
    assert_eq!(patterns, vec!["^ads\\.", "^track\\."]);
}

/// An import past the pattern bound writes nothing.
#[test]
fn a_regex_import_past_the_pattern_bound_writes_nothing() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);

    let mut body = String::new();
    for at in 0..blocklist::pattern::MAX_PATTERNS + 1 {
        body.push_str(&format!("^ads{at}\\.\n"));
    }
    let list = dir.path().join("regex.list");
    std::fs::write(&list, &body).unwrap();

    let said = import(&roots, Place::Regex, list.to_str().unwrap()).expect_err("one rule too many");
    assert!(
        said.contains(&(blocklist::pattern::MAX_PATTERNS + 1).to_string()),
        "{said}"
    );
    let blocking = settings::blocking::Blocking::read(&file).unwrap();
    assert!(blocking.patterns().is_empty());
}

/// An export reads back in, which is the round trip an operator relies on.
#[test]
fn an_export_reads_back_in() {
    let (dir, roots) = adopted();
    let file = roots.config.path.join(settings::blocking::FILE);
    applied(
        &roots,
        "[[allow]]\nname = \"b.example.com\"\nnote = \"a reason\"\n\n[[allow]]\nname = \
         \"a.example.net\"\n\n[[block]]\nname = \"c.example.org\"\n",
    );

    // What `export` writes, without capturing standard output: the same text the command
    // prints, built the same way.
    let exported = exported(&roots, Which::Allow).unwrap();
    assert_eq!(
        exported, "a.example.net\n# a reason\nb.example.com\n",
        "sorted, one name per line, with a note as a comment above it"
    );

    // Into an empty configuration, and the names compare equal. The note is a comment,
    // so it does not come back, which `manual/server/blocking.md` says.
    let (_other, empty) = adopted();
    let list = dir.path().join("exported.txt");
    std::fs::write(&list, &exported).unwrap();
    import(&empty, Place::Allow, list.to_str().unwrap()).unwrap();

    let there = settings::blocking::Blocking::read(&file).unwrap();
    let back =
        settings::blocking::Blocking::read(&empty.config.path.join(settings::blocking::FILE))
            .unwrap();
    let names = |blocking: &settings::blocking::Blocking| -> Vec<String> {
        let mut names: Vec<String> = blocking
            .allows()
            .iter()
            .map(|entry| blocklist::text_of(entry.name().encoded()))
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(&there), names(&back));
    assert!(
        back.allows().iter().all(|entry| entry.note().is_none()),
        "a note is a comment on the way out and stays one on the way in"
    );
    assert!(back.blocks().is_empty(), "the block list was not exported");
}
