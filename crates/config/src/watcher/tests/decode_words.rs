use super::*;

const S: &str = "tadoru-sentinel-dw";

/// A hand edit with a value of the wrong type of each kind of setting, in each file whose settings
/// this build reads, is refused at the place of the setting, and neither the recorded failure, its
/// summary, the refusal of the pass nor a log line holds any part of the value: a number, a list,
/// a flag, a table and an array of tables, a date, and a number past its range. A whole number
/// past what 64 bits hold names no setting, alone, below a value of the wrong type and beside a
/// value of transfers over TLS of a wrong shape, and repeats no value either. Break: the words
/// of serde in `unparsable` (every case fails), or a read into `toml::Table` that tells a syntax
/// error from a decode (the cases past 64 bits fail).
#[test]
fn a_hand_edit_records_no_value_of_a_wrong_type() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let zone = config(&dir).join("zones").join("home");
    let s = format!("\"{S}\"");
    let past = "18446744073709551615";
    let edits: Vec<(PathBuf, String, Option<&str>)> = vec![
        (
            config(&dir).join("server.toml"),
            format!("max_retries = {s}\n"),
            Some("max_retries"),
        ),
        (
            config(&dir).join("server.toml"),
            format!("max_retries = {past}\n"),
            None,
        ),
        (
            config(&dir).join("server.toml"),
            format!("max_retries = {s}\nretention_days = {past}\n"),
            None,
        ),
        (
            config(&dir).join("server.toml"),
            format!(
                "retention_days = {past}\n[[zones.transfer.allow]]\nclient_certificate = {s}\n"
            ),
            None,
        ),
        (
            config(&dir).join("server.toml"),
            format!("[zones]\ndefault_ttl = [{s}]\n"),
            Some("zones.default_ttl"),
        ),
        (
            config(&dir).join("server.toml"),
            format!("forward = {s}\n"),
            Some("forward"),
        ),
        (
            config(&dir).join("server.toml"),
            format!("[[negative_trust_anchor]]\nsuffix = \"a.example\"\nuntil = [{s}]\n"),
            Some("negative_trust_anchor[0].until"),
        ),
        (
            config(&dir).join("server.toml"),
            String::from("edns_answer_payload = 4242424242424\n"),
            Some("edns_answer_payload"),
        ),
        (
            config(&dir).join("blocking.toml"),
            format!("enabled = {s}\n"),
            Some("enabled"),
        ),
        (
            config(&dir).join("clients.toml"),
            format!("client = {s}\n"),
            Some("client"),
        ),
        (
            zone.join("zone.toml"),
            format!("name = \"home.arpa\"\ndefault_ttl = {s}\n"),
            Some("default_ttl"),
        ),
    ];
    let mut now = 200;
    for (path, text, place) in edits {
        let before = std::fs::read_to_string(&path).ok();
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
        assert_eq!(done.refused.len(), 1, "{text}: {done:?}");
        assert!(!format!("{done:?}").contains(S), "{done:?}");
        let failure = manager.last_failure().unwrap().expect("a failure");
        let problem = failure.problem.unwrap_or_default();
        match place {
            Some(place) => assert!(problem.contains(&format!("setting {place},")), "{problem}"),
            None => assert!(!problem.contains("setting "), "{problem}"),
        }
        assert!(problem.ends_with(settings::xot_input::NO_PART), "{problem}");
        assert!(!problem.contains(S), "{problem}");
        assert!(!problem.contains("4242424242"), "{problem}");
        assert!(!problem.contains("1844674407370955161"), "{problem}");
        assert!(!failure.summary.contains(S), "{}", failure.summary);
        assert!(!logs().contains(S), "{}", logs());
        // The file as it runs, so the next pass judges the next edit alone.
        match before {
            Some(before) => std::fs::write(&path, before).unwrap(),
            None if path.ends_with("zone.toml") => std::fs::remove_dir_all(&zone).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
    }
}
