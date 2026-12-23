use super::*;

const S: &str = "tadoru-sentinel-t48e";

/// The texts of a wrong shape of a setting of transfers over TLS, as whole files, each with the
/// place that its refusal names.
fn wrong_files() -> Vec<(&'static str, String, &'static str)> {
    let zone = |rest: &str| format!("name = \"home.arpa\"\nkind = \"secondary\"\n{rest}");
    let good_rule = "[[group.transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\n";
    let group = |second: &str| {
        format!(
            "name = \"catalog.example\"\nkind = \"secondary_catalog\"\n[[group]]\nname = \"a\"\n\
             {good_rule}[[group]]\nname = \"b\"\n{second}"
        )
    };
    vec![
        (
            "zones/home/zone.toml",
            zone(&format!("primary_pins = \"{S}\"\n")),
            "primary_pins",
        ),
        (
            "zones/home/zone.toml",
            zone("primary_pins = [\"a\", 1]\n"),
            "primary_pins[1]",
        ),
        (
            "zones/home/zone.toml",
            zone(&format!("primary_client_certificate = \"{S}\"\n")),
            "primary_client_certificate",
        ),
        (
            "zones/home/zone.toml",
            zone(&format!("transfer = \"{S}\"\n")),
            "transfer",
        ),
        (
            "zones/home/zone.toml",
            zone(&format!("transfer.allow = [\"{S}\"]\n")),
            "transfer.allow[0]",
        ),
        (
            "zones/home/zone.toml",
            zone(&format!("[[transfer.allow]]\n{S} = 1\n")),
            "transfer.allow[0]",
        ),
        (
            "zones/home/zone.toml",
            group(&format!(
                "[group.transfer.allow]\nclient_certificate = [\"{S}\"]\n"
            )),
            "group[1].transfer.allow",
        ),
        (
            "zones/home/zone.toml",
            group(&format!(
                "{good_rule}[[group.transfer.allow]]\n[group.transfer.allow.client_certificate]\n\
                 {S} = 1\n"
            )),
            "group[1].transfer.allow[1].client_certificate",
        ),
        (
            "server.toml",
            format!("[[zones.transfer.allow]]\nclient_certificate = \"{S}\"\n"),
            "zones.transfer.allow[0].client_certificate",
        ),
        (
            "server.toml",
            format!("[zones.transfer.allow]\nclient_certificate = [\"{S}\"]\n"),
            "zones.transfer.allow",
        ),
        (
            "server.toml",
            format!(
                "[[zones.transfer.allow]]\nclient_certificate = [\"a\"]\n[[zones.transfer.allow]]\n\
                 [zones.transfer.allow.client_certificate]\n{S} = 1\n"
            ),
            "zones.transfer.allow[1].client_certificate",
        ),
    ]
}

/// Each whole file of a wrong shape of a setting of transfers over TLS is refused by the check of
/// one file with the fixed words at its place, and no part of the value. Controls: a value of
/// another key has the fixed words of a decode, which repeat no part of it either, and
/// `[[member]]` of a wrong type names no setting. Break: a reader of `zones/` with its own
/// `toml::from_str` and no `unparsable`, or a walk of the first table of an array of tables
/// alone.
#[test]
fn a_whole_file_gives_fixed_words_for_xot() {
    for (file, text, setting) in wrong_files() {
        let error = settings::check_file(Path::new(file), &text).expect_err(&text);
        assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
        assert_eq!(error.problem, settings::xot_input::WORDS, "{text}");
        assert!(!error.to_string().contains(S), "{error}");
    }
    for (file, text, setting) in [
        (
            "server.toml",
            format!("max_retries = \"{S}\"\n"),
            Some("max_retries"),
        ),
        (
            "zones/home/zone.toml",
            format!("name = \"home.arpa\"\ndefault_ttl = \"{S}\"\n"),
            Some("default_ttl"),
        ),
        (
            "zones/home/zone.toml",
            format!("name = \"home.arpa\"\n[[member]]\nname = \"{S}\"\n"),
            None,
        ),
    ] {
        let error = settings::check_file(Path::new(file), &text).expect_err(&text);
        assert_eq!(error.setting.as_deref(), setting, "{text}");
        assert_ne!(error.problem, settings::xot_input::WORDS, "{text}");
        assert!(
            error.problem.ends_with(settings::xot_input::NO_PART),
            "{error}"
        );
        assert!(!error.to_string().contains(S), "{error}");
    }
}

/// A hand edit with a wrong shape of a setting of transfers over TLS is refused, and neither the
/// recorded failure nor the refusal of the pass nor a log line holds any part of it: in
/// `server.toml`, and in the `zone.toml` of a zone added by hand. Break: no fixed words in
/// `unparsable`.
#[test]
fn a_hand_edit_records_no_xot_text() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let zone = config(&dir).join("zones").join("home");
    let edits: [(PathBuf, String); 3] = [
        (
            config(&dir).join("server.toml"),
            format!("[[zones.transfer.allow]]\nclient_certificate = \"{S}\"\n"),
        ),
        (
            zone.join("zone.toml"),
            format!("name = \"home.arpa\"\nprimary_pins = \"{S}\"\n"),
        ),
        (
            zone.join("zone.toml"),
            format!(
                "name = \"catalog.example\"\nkind = \"secondary_catalog\"\n[member]\n\
                 [[member.transfer.allow]]\nclient_certificate = \"{S}\"\n"
            ),
        ),
    ];
    let mut now = 200;
    for (path, text) in edits {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
        if path.ends_with("zone.toml") {
            std::fs::write(zone.join("records.zone"), zone_records("home.arpa", 1)).unwrap();
        }
        let (dispatch, logs) = crate::testing::capture();
        let done = tracing::dispatcher::with_default(&dispatch, || {
            reconciler.reconcile(UnixSeconds::new(now))
        })
        .unwrap();
        now += 100;
        assert_eq!(done.refused.len(), 1, "{done:?}");
        assert!(!format!("{done:?}").contains(S), "{done:?}");
        let failure = manager.last_failure().unwrap().expect("a failure");
        let problem = failure.problem.unwrap_or_default();
        assert!(problem.contains(settings::xot_input::WORDS), "{problem}");
        assert!(!problem.contains(S), "{problem}");
        assert!(!failure.summary.contains(S), "{}", failure.summary);
        assert!(!logs().contains(S), "{}", logs());
        // The file as it runs, so the next pass judges the next edit alone.
        match path.ends_with("server.toml") {
            true => std::fs::write(&path, "# the beginning\n").unwrap(),
            false => std::fs::remove_dir_all(&zone).unwrap(),
        }
    }
}

/// A hand edit of a rule of transfers whose `from` holds an entry that is no network, or whose
/// `key` holds a name that does not read, is refused at the place of the entry, and neither the
/// recorded failure nor the refusal of the pass nor a log line holds it: in `server.toml` and in
/// the `zone.toml` of a zone added by hand. Break: the words of the reader of client lists.
#[test]
fn a_hand_edit_of_a_rule_records_no_entry() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let zone = config(&dir).join("zones").join("home");
    let edits: [(PathBuf, String, &str); 3] = [
        (
            config(&dir).join("server.toml"),
            format!("[[zones.transfer.allow]]\nfrom = [\"{S}\"]\n"),
            "zones.transfer.allow[0].from[0]",
        ),
        (
            config(&dir).join("server.toml"),
            format!("[[zones.transfer.allow]]\nkey = [\"{S}..x\"]\n"),
            "zones.transfer.allow[0].key[0]",
        ),
        (
            zone.join("zone.toml"),
            format!("name = \"home.arpa\"\n[[transfer.allow]]\nfrom = [\"10.0.0.0/8\", \"{S}\"]\n"),
            "transfer.allow[0].from[1]",
        ),
    ];
    let mut now = 200;
    for (path, text, place) in edits {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
        if path.ends_with("zone.toml") {
            std::fs::write(zone.join("records.zone"), zone_records("home.arpa", 1)).unwrap();
        }
        let (dispatch, logs) = crate::testing::capture();
        let done = tracing::dispatcher::with_default(&dispatch, || {
            reconciler.reconcile(UnixSeconds::new(now))
        })
        .unwrap();
        now += 100;
        assert_eq!(done.refused.len(), 1, "{done:?}");
        assert!(!format!("{done:?}").contains(S), "{done:?}");
        let failure = manager.last_failure().unwrap().expect("a failure");
        let problem = failure.problem.unwrap_or_default();
        assert!(problem.contains(place), "{problem}");
        assert!(!problem.contains(S), "{problem}");
        assert!(!failure.summary.contains(S), "{}", failure.summary);
        assert!(!logs().contains(S), "{}", logs());
        match path.ends_with("server.toml") {
            true => std::fs::write(&path, "# the beginning\n").unwrap(),
            false => std::fs::remove_dir_all(&zone).unwrap(),
        }
    }
}
