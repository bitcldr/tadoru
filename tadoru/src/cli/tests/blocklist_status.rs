//! Tests of `tadoru blocklist status` and of the words it prints.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::cli::config_command::{rolled_back_offline, submit_payload};
use crate::cli::tests::{adopted, submitted};
use crate::cli::*;
use config::{Decided, Source};
use tadoru_core::UnixSeconds;

/// A time an operator reads, against times somebody can check by hand.
///
/// The formatter is here rather than from a date crate, so it is held to known answers: the
/// epoch, a leap day, the end of a leap year, and a number no clock produces.
#[test]
fn a_time_is_printed_as_a_date_somebody_can_read() {
    assert_eq!(
        super::chrono_ish(0).as_deref(),
        Some("1970-01-01 00:00:00 UTC")
    );
    // 2026-09-16 20:21:37 UTC, which is what a live run printed.
    assert_eq!(
        super::chrono_ish(1_789_590_097).as_deref(),
        Some("2026-09-16 20:21:37 UTC")
    );
    // The 29th of February 2024, which only a leap year has.
    assert_eq!(
        super::chrono_ish(1_709_164_800).as_deref(),
        Some("2024-02-29 00:00:00 UTC")
    );
    // The last second of a leap year, where the month walk runs to the end.
    assert_eq!(
        super::chrono_ish(1_735_689_599).as_deref(),
        Some("2024-12-31 23:59:59 UTC")
    );
    // And the first second of the year after it.
    assert_eq!(
        super::chrono_ish(1_735_689_600).as_deref(),
        Some("2025-01-01 00:00:00 UTC")
    );
    // A time before the epoch is not one this server wrote, so it says the number instead.
    assert_eq!(super::chrono_ish(-1), None);
    assert!(super::when(-1).contains("-1 seconds since the epoch"));
    // And a time past what a year can hold. The walk is a year per step, so this is the bound
    // that keeps it from counting to `i64::MAX`. Found by review.
    assert_eq!(super::chrono_ish(i64::MAX), None);
    assert_eq!(
        super::chrono_ish(253_402_300_799).as_deref(),
        Some("9999-12-31 23:59:59 UTC")
    );
}

/// Bytes are printed with a decimal, because the whole number understates by up to half a unit.
#[test]
fn bytes_are_printed_with_enough_of_them() {
    assert_eq!(super::bytes_as_words(512), "512 bytes");
    assert_eq!(super::bytes_as_words(2048), "2.0 KiB");
    // The case review found: this is nearly two mebibytes, and the first version said one.
    assert_eq!(super::bytes_as_words(2_097_151), "2.0 MiB");
    assert_eq!(super::bytes_as_words(1_572_864), "1.5 MiB");
}

/// `tadoru blocklist status` with the server stopped counts the block rules of a block source,
/// as before a source had an action, and prints the action on a line of its own. The body holds
/// two block rules and one allow rule, so a count of every rule shows, and a floor of two that
/// counted the allow rule would refuse it. Break: count every rule of the artifact, pass
/// `Action::Allow` to the gate, or leave the action out of the row or of the lines.
#[test]
fn the_status_of_a_stopped_server_counts_the_rules_of_the_action() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[source]]\nid = \"mixed\"\npath = \"blocklists/mixed.txt\"\nmin_rules = 2\n",
    );
    // In a revision, because a start serves a stored set of the list file of the revision alone.
    listed(
        &roots,
        "blocklists/mixed.txt",
        "ads.example.com\ntrack.example.com\n@@||ok.ads.example.com^\n",
    );
    let id = blocklist::SourceId::new("mixed").unwrap();
    pass_over_offline(&roots, &id, None).unwrap();

    let rows = status_offline(&roots).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, "ok");
    assert_eq!(rows[0].action.as_deref(), Some("block"));
    assert_eq!(rows[0].rules, Some(2));
    let lines = source_block(&rows[0]);
    assert!(
        lines.starts_with(
            "mixed  ok\n  from     blocklists/mixed.txt\n  action   block\n  serving  2 rules, "
        ),
        "{lines}"
    );
}

/// `tadoru blocklist status` with the server stopped counts the allow rules of an allow source,
/// named so by the key of the file, and prints `allow`. Every rule of the body allows its name,
/// so the body of two plain names and one `@@` line is three allow rules and passes a floor of
/// three. Break: read the body as block, count block rules, or hold the gate to block rules.
#[test]
fn the_status_of_a_stopped_server_counts_the_rules_of_an_allow_source() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[source]]\nid = \"fixes\"\npath = \"blocklists/fixes.txt\"\naction = \"allow\"\n\
         min_rules = 3\n",
    );
    listed(
        &roots,
        "blocklists/fixes.txt",
        "ads.example.com\ntrack.example.com\n@@||ok.ads.example.com^\n",
    );
    let id = blocklist::SourceId::new("fixes").unwrap();
    pass_over_offline(&roots, &id, None).unwrap();

    let rows = status_offline(&roots).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, "ok");
    assert_eq!(rows[0].action.as_deref(), Some("allow"));
    assert_eq!(rows[0].rules, Some(3));
    let lines = source_block(&rows[0]);
    assert!(
        lines.starts_with(
            "fixes  ok\n  from     blocklists/fixes.txt\n  action   allow\n  serving  3 rules, "
        ),
        "{lines}"
    );
}

/// A list file as a revision, made or replaced, and the revision. Its projection writes the file
/// into the checkout, where the pass of today reads it.
fn listed(roots: &Roots, name: &str, text: &str) -> u64 {
    let manager = open(roots).unwrap();
    let path = PathBuf::from(name);
    let content = String::from(text);
    let payload = match running_bytes(&manager, name).unwrap() {
        Some(_) => Payload::ReplaceFile { path, content },
        None => Payload::CreateFile { path, content },
    };
    submit_payload(&manager, payload, None).unwrap()
}

/// The ids of the sources whose stored set a start would serve, by the steps of a start: the
/// adoption of a first boot, the reconcile of the config root, `verified_current`, and
/// `blocklist_sources::load`. The reconcile takes an edit made while the server was stopped as
/// a revision, as a start does, and a start goes on where it fails, so this does too.
fn a_start_serves(roots: &Roots) -> Vec<String> {
    let manager = std::sync::Arc::new(open(roots).unwrap());
    manager.adopt(UnixSeconds::new(unix_time())).unwrap();
    if let Err(error) = config::watcher::Reconciler::new(std::sync::Arc::clone(&manager))
        .reconcile_at_start(UnixSeconds::new(unix_time()))
    {
        eprintln!("the reconcile failed, and the start goes on: {error}");
    }
    let revision = manager.verified_current().unwrap().unwrap();
    drop(manager);
    load_serves(roots, revision.value())
}

/// The state and the rules of the one row of the status with the server stopped.
fn one_row(roots: &Roots) -> (String, Option<u64>) {
    let rows = status_offline(roots).unwrap();
    assert_eq!(rows.len(), 1);
    (rows[0].state.clone(), rows[0].rules)
}

/// Four names, of which each list below keeps three, so the continuity gate passes each pass.
fn four(last: &str) -> String {
    format!("a.example.com\nb.example.com\nc.example.com\n{last}.example.com\n")
}

/// `tadoru blocklist status` with the server stopped says `ok` for a list file only where the
/// running revision serves its stored set, and with no hand edit
/// a start serves the same. After the revision of an upload with no pass, and after a rollback
/// to an older file with a newer stored set, it says `empty` and shows no rules. With no edit,
/// it says no line. Break: leave out the look at the file in `offline_rows`.
#[test]
fn the_status_of_a_stopped_server_says_what_the_running_revision_serves() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
    );
    let id = blocklist::SourceId::new("ours").unwrap();
    let serving = || (String::from("ok"), Some(4));
    let nothing = || (String::from("empty"), None);
    let quiet = |roots: &Roots| {
        let (_, said) = offline_rows(roots).unwrap();
        assert!(said.is_empty(), "{said:?}");
    };

    let first = listed(&roots, "blocklists/ours.txt", &four("d"));
    pass_over_offline(&roots, &id, None).unwrap();
    assert_eq!(one_row(&roots), serving());
    quiet(&roots);
    assert_eq!(a_start_serves(&roots), ["ours"]);

    // The upload, and a stop before its pass.
    listed(&roots, "blocklists/ours.txt", &four("e"));
    assert_eq!(
        one_row(&roots),
        nothing(),
        "the set of the file before the upload"
    );
    quiet(&roots);
    assert!(a_start_serves(&roots).is_empty());

    // Its pass, then a rollback to the first file.
    pass_over_offline(&roots, &id, None).unwrap();
    assert_eq!(one_row(&roots), serving());
    rolled_back_offline(&roots, first).unwrap();
    assert_eq!(one_row(&roots), nothing(), "the newer set after a rollback");
    quiet(&roots);
    assert!(a_start_serves(&roots).is_empty());
}

/// A hand edit made while the server is stopped is not judged by the status. The row stays what
/// the running revision serves, and a line says that the edit waits for the next start: an edit
/// of the list file, a deletion of it, and an edit of `blocking.toml` that raises `min_rules`
/// past the stored set, which the start then judges. The bytes of the revision back in the
/// checkout are no edit. Break: say no line, judge the row against the checkout, or compare the
/// wrong file.
#[test]
fn the_status_says_that_a_hand_edit_waits_for_the_next_start() {
    let (_dir, roots) = adopted();
    let source = "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n";
    submitted(&roots, settings::blocking::FILE, source);
    let revision = listed(&roots, "blocklists/ours.txt", &four("d"));
    let id = blocklist::SourceId::new("ours").unwrap();
    pass_over_offline(&roots, &id, None).unwrap();
    let checkout = roots.config.path.join("blocklists/ours.txt");
    let list_line = format!(
        "tadoru blocklist: ours: a hand edit of blocklists/ours.txt is waiting, and the next \
         start judges it. Its row is what revision {revision} serves"
    );
    let said = |roots: &Roots| {
        let (rows, said) = offline_rows(roots).unwrap();
        assert_eq!(rows.len(), 1);
        ((rows[0].state.clone(), rows[0].rules), said)
    };
    let serving = (String::from("ok"), Some(4));

    // An edit of the list file, and the bytes of the revision back.
    std::fs::write(&checkout, four("e")).unwrap();
    assert_eq!(said(&roots), (serving.clone(), vec![list_line.clone()]));
    std::fs::write(&checkout, four("d")).unwrap();
    assert_eq!(said(&roots), (serving.clone(), Vec::new()));

    // A deletion of it.
    std::fs::remove_file(&checkout).unwrap();
    assert_eq!(said(&roots), (serving.clone(), vec![list_line.clone()]));
    std::fs::write(&checkout, four("d")).unwrap();

    // An edit of `blocking.toml` that raises the floor past the four rules of the stored set.
    std::fs::write(
        roots.config.path.join(settings::blocking::FILE),
        format!("{source}min_rules = 5\n"),
    )
    .unwrap();
    assert_eq!(
        said(&roots),
        (
            serving,
            vec![format!(
                "tadoru blocklist: a hand edit of blocking.toml is waiting, and the next start \
                 judges it. The lists below are what revision {revision} serves"
            )]
        )
    );
    // The start judges it: the floor refuses the stored set.
    assert!(a_start_serves(&roots).is_empty());
}

/// With no generation, nothing runs, so the status with the server stopped claims no stored set
/// of a list file, whatever the checkout holds, and a line says that the config root waits for
/// the first start. The first start then adopts the checkout
/// and serves the set of its file. A pass with the server stopped has no revision to read the
/// list file from yet, so it is refused. Break: judge against the checkout, say
/// no line, or read the checkout in the pass.
#[test]
fn the_status_before_the_first_start_says_that_the_config_root_waits() {
    let rooted = |dir: &std::path::Path| {
        let decided = |name: &str| Decided {
            path: dir.join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        // A start that stopped before it adopted made the lock of the state root and the state
        // file.
        drop(crate::cli::tests::owned(&roots.state.path));
        state::testing::state_file(&roots.state.path).unwrap();
        std::fs::create_dir_all(roots.config.path.join("blocklists")).unwrap();
        std::fs::write(roots.config.path.join("blocklists/ours.txt"), four("d")).unwrap();
        std::fs::write(
            roots.config.path.join(settings::blocking::FILE),
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        )
        .unwrap();
        roots
    };
    let dir = tempfile::tempdir().unwrap();
    let roots = rooted(dir.path());
    let id = blocklist::SourceId::new("ours").unwrap();
    let refused = pass_over_offline(&roots, &id, None).unwrap_err();
    assert!(refused.contains("no revision runs yet"), "{refused}");
    assert!(blocklist_sources::stored(&roots.state.path, &id).is_none());
    // The stored set of the same file, from another state root after its first start.
    let other = tempfile::tempdir().unwrap();
    let started = rooted(other.path());
    ConfigManager::open(&started)
        .unwrap()
        .adopt(UnixSeconds::new(100))
        .unwrap();
    pass_over_offline(&started, &id, None).unwrap();
    let (from, to) = (
        started.state.path.join(blocklist_sources::DIRECTORY),
        roots.state.path.join(blocklist_sources::DIRECTORY),
    );
    std::fs::create_dir_all(&to).unwrap();
    for file in std::fs::read_dir(&from).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), to.join(file.file_name())).unwrap();
    }
    assert!(blocklist_sources::stored(&roots.state.path, &id).is_some());

    let (rows, said) = offline_rows(&roots).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].state.as_str(), rows[0].rules), ("empty", None));
    assert_eq!(
        said,
        [
            "tadoru blocklist: no revision runs yet. The files of the config root wait for the \
             first start, which judges them, so a list with a path serves nothing that is \
             stored until then"
        ]
    );
    assert_eq!(a_start_serves(&roots), ["ours"]);
}

/// A refresh with the server stopped and a hand edit in the checkout reads the file of the
/// running revision, and says that the edit waits, as the status does. Break: drop the lines,
/// or read the checkout.
#[test]
fn a_refresh_of_a_stopped_server_says_that_a_hand_edit_waits() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
    );
    listed(&roots, "blocklists/ours.txt", &four("d"));
    let id = blocklist::SourceId::new("ours").unwrap();
    assert_eq!(
        pass_over_offline(&roots, &id, None).unwrap(),
        Vec::<String>::new()
    );

    std::fs::write(roots.config.path.join("blocklists/ours.txt"), four("e")).unwrap();
    let said = pass_over_offline(&roots, &id, None).unwrap();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with(
            "tadoru blocklist: ours: a hand edit of blocklists/ours.txt is \
                             waiting, and the next start judges it."
        ),
        "{said:?}"
    );
    assert_eq!(
        one_row(&roots).0,
        "ok",
        "the pass did not read the file of the revision"
    );
    let stored = blocklist_sources::stored_with_body(&roots.state.path, &id).unwrap();
    assert_eq!(stored.body, Some(four("d").into_bytes()));
}

/// What `blocklist_sources::load` serves under `revision`, with no reconcile and no check of the
/// generation first: the ids of the sources.
fn load_serves(roots: &Roots, revision: u64) -> Vec<String> {
    let manager = std::sync::Arc::new(open(roots).unwrap());
    let blocking = manager
        .snapshot_of(Revision::new(revision))
        .unwrap()
        .blocking;
    let held = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty()));
    let loaded = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(blocklist_sources::load(
            &manager,
            tadoru_core::Revision::new(revision),
            &blocking,
            &held,
        ));
    loaded.keys().map(|id| String::from(id.as_str())).collect()
}

/// A list file of the generation replaced after the check of the revision, with the stored set
/// of the file that the revision recorded. The status and `load` judge it by one rule. With the
/// stored body in memory, the recorded manifest proves it, so both serve it. Without the body,
/// the file of the generation does not read, so neither serves it, and the status says why. A
/// hand edit of the checkout beside the damage still prints its line, and the checkout of the
/// recorded bytes prints none. Break: judge the status by the read alone, drop the line of the
/// damage, or compare the checkout with the damaged file.
#[test]
fn the_status_and_a_start_judge_a_damaged_list_file_alike() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
    );
    let revision = listed(&roots, "blocklists/ours.txt", &four("d"));
    let id = blocklist::SourceId::new("ours").unwrap();
    pass_over_offline(&roots, &id, None).unwrap();
    let (rows, said) = offline_rows(&roots).unwrap();
    assert_eq!(rows[0].state, "ok");
    assert!(said.is_empty(), "{said:?}");

    // The check of the revision, then another inode in place of its file, so no linked copy
    // changes.
    let manager = open(&roots).unwrap();
    assert_eq!(
        manager.verified_current().unwrap(),
        Some(Revision::new(revision))
    );
    let file = manager
        .generations()
        .directory(Revision::new(revision))
        .join("blocklists/ours.txt");
    drop(manager);
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, four("e")).unwrap();

    // The stored body in memory: the manifest proves it, for both.
    let (rows, said) = offline_rows(&roots).unwrap();
    assert_eq!((rows[0].state.as_str(), rows[0].rules), ("ok", Some(4)));
    assert!(said.is_empty(), "{said:?}");
    assert_eq!(load_serves(&roots, revision), ["ours"]);

    // Without it: the file of the generation does not read, for both.
    std::fs::remove_file(
        roots
            .state
            .path
            .join(blocklist_sources::DIRECTORY)
            .join("ours.body"),
    )
    .unwrap();
    let damage = |said: &str| {
        said.starts_with(&format!(
            "tadoru blocklist: the file blocklists/ours.txt of revision {revision} does not \
             read: "
        )) && said.ends_with("So ours serves nothing of what is stored for it until the file reads")
    };
    let (rows, said) = offline_rows(&roots).unwrap();
    assert_eq!((rows[0].state.as_str(), rows[0].rules), ("empty", None));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(damage(&said[0]), "{said:?}");
    assert!(load_serves(&roots, revision).is_empty());

    // A hand edit of the checkout beside the damage.
    std::fs::write(roots.config.path.join("blocklists/ours.txt"), four("f")).unwrap();
    let (_, said) = offline_rows(&roots).unwrap();
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(
        said[0],
        format!(
            "tadoru blocklist: ours: a hand edit of blocklists/ours.txt is waiting, and the \
             next start judges it. Its row is what revision {revision} serves"
        )
    );
    assert!(damage(&said[1]), "{said:?}");
}

/// A link in the checkout in place of a list file, or of its directory, is a hand edit that
/// waits for the next start, and no fault of the running revision. The status still reads the
/// `blocking.toml` of the revision, gives the row of the revision, and prints the line of the
/// waiting edit. Break: check the paths of the revision against the checkout, or take a link as
/// no edit.
#[test]
fn the_status_takes_a_link_in_the_checkout_as_a_waiting_edit() {
    let (dir, roots) = adopted();
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
    );
    let revision = listed(&roots, "blocklists/ours.txt", &four("d"));
    let id = blocklist::SourceId::new("ours").unwrap();
    pass_over_offline(&roots, &id, None).unwrap();
    let line = format!(
        "tadoru blocklist: ours: a hand edit of blocklists/ours.txt is waiting, and the next \
         start judges it. Its row is what revision {revision} serves"
    );
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("ours.txt"), four("d")).unwrap();
    let directory = roots.config.path.join("blocklists");
    let checkout = directory.join("ours.txt");

    // The file itself.
    std::fs::remove_file(&checkout).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("ours.txt"), &checkout).unwrap();
    let (rows, said) = offline_rows(&roots).unwrap();
    assert_eq!((rows[0].state.as_str(), rows[0].rules), ("ok", Some(4)));
    assert_eq!(said, std::slice::from_ref(&line));
    std::fs::remove_file(&checkout).unwrap();
    std::fs::write(&checkout, four("d")).unwrap();
    assert!(offline_rows(&roots).unwrap().1.is_empty());

    // Its directory.
    std::fs::rename(&directory, dir.path().join("moved")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &directory).unwrap();
    let (rows, said) = offline_rows(&roots).unwrap();
    assert_eq!((rows[0].state.as_str(), rows[0].rules), ("ok", Some(4)));
    assert_eq!(said, [line]);
}

/// A row of the running server carries its action into the lines, and a row without one, from
/// a server of before, prints no action line. Break: read the action from another field, or
/// print the line where the row has none.
#[test]
fn a_row_of_the_server_carries_its_action() {
    let row = serde_json::json!({
        "id": "fixes",
        "origin": "https://lists.example.com/a",
        "action": "allow",
        "state": "ok",
        "serving": {"rules": 5, "bytes": 10},
    });
    let reported = reported_from(&row).unwrap();
    assert_eq!(reported.action.as_deref(), Some("allow"));
    assert_eq!(reported.rules, Some(5));
    assert!(
        source_block(&reported).contains(
            "  from     https://lists.example.com/a\n  action   allow\n  serving  5 rules, \
             10 bytes\n"
        ),
        "{}",
        source_block(&reported)
    );

    let mut older = row;
    older.as_object_mut().unwrap().remove("action");
    let reported = reported_from(&older).unwrap();
    assert_eq!(reported.action, None);
    assert!(
        source_block(&reported)
            .contains("  from     https://lists.example.com/a\n  serving  5 rules, 10 bytes\n"),
        "{}",
        source_block(&reported)
    );
}
