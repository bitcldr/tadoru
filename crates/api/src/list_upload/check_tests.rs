//! The tests of the check of a list for an upload. Each expected number is worked out by hand in
//! the plan of task 16 (`/tmp/tadoru-review/upload-check/plan.md`, 3.1), from `line.rs`,
//! `header.rs` and `gate.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use blocklist::gate::Refusal;
use blocklist::{Action, Compiled, Compiler, Sources};
use config::blocking::{Blocking, Source};

use super::hooks;

/// The blake3 of `names("a", 0..99)` and of `names("a", 0..100)`, which the blake3 crate gave.
const F8_BLAKE3: &str = "9654ea8ced00e545926e961405f60214c4f3fcdc04d1439a6a6e28829337fb65";
const F8C_BLAKE3: &str = "5ef5c28d3013bf5bf166d0c0723c7789c3eaa1a0c55e2c99e386770425c5204d";
use super::*;

/// `{prefix}{n}.example.com`, one a line, for each `n` of `range`.
fn names(prefix: &str, range: std::ops::Range<u32>) -> String {
    range
        .map(|at| format!("{prefix}{at}.example.com\n"))
        .collect()
}

/// `blocking.toml` with the keys `file` of the file, and one source `id` that reads
/// `blocklists/{id}.txt`, with the keys `source`.
fn toml_of(id: &str, file: &str, source: &str) -> String {
    format!("{file}[[source]]\nid = \"{id}\"\npath = \"blocklists/{id}.txt\"\n{source}")
}

/// The file of `text`, read as the check of a revision reads it.
fn parsed(text: &str) -> Blocking {
    Blocking::from_text(text, Path::new("/config/blocking.toml")).unwrap()
}

/// The one source of `blocking`.
fn only(blocking: &Blocking) -> &Source {
    blocking.sources().first().unwrap()
}

/// The sets that serve `body` as the list of the source of `text`, as a pass publishes them.
fn held_of(text: &str, body: &str) -> Arc<Sources> {
    let blocking = parsed(text);
    let source = only(&blocking);
    let mut compiler = Compiler::new(source.reading());
    compiler.read_body(body.as_bytes()).unwrap();
    let (rules, counts) = compiler.finish();
    Arc::new(Sources::empty().with(Arc::new(Compiled {
        id: source.id().clone(),
        rules,
        scope: source.scope(),
        counts,
        inputs: source.inputs(),
    })))
}

/// The continuity gate against `held`, with a state root that holds no set.
fn against(held: Arc<Sources>) -> Continuity {
    Continuity::Against {
        held,
        state_root: PathBuf::from("/nonexistent/tadoru-check-tests"),
    }
}

/// The verdict on `body` as the list of the source of `text`, against `held`.
async fn judge(text: &str, continuity: Continuity, body: &str) -> Verdict {
    let blocking = parsed(text);
    let source = only(&blocking);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    check(
        source,
        blocking.limits_for(source),
        continuity,
        Arc::new(String::from(body)),
        None,
        deadline,
    )
    .await
    .unwrap()
}

/// The refusal of a verdict, or a panic that names the verdict.
fn refused(verdict: Verdict) -> Refused {
    match verdict {
        Verdict::Unfit(refused) => refused,
        Verdict::Fit(checked) => panic!("fit: {checked:?}"),
    }
}

/// The counts of a fit verdict, or a panic that names the verdict.
fn fit(verdict: Verdict) -> Checked {
    match verdict {
        Verdict::Fit(checked) => checked,
        Verdict::Unfit(refused) => panic!("unfit: {refused:?}"),
    }
}

/// One fixture of the plan: the keys of the file and of the source, the list that serves in
/// revision 1 where one does, and the body of the upload.
struct Fixture {
    id: &'static str,
    file: &'static str,
    source: &'static str,
    current: Option<String>,
    body: String,
}

/// `n` lines that are no name: two fields, which a line of one name cannot hold.
fn bad(n: u32) -> String {
    (0..n).map(|at| format!("bad line{at}\n")).collect()
}

/// The fixtures of the plan, F1 to F16.
fn fixtures() -> Vec<Fixture> {
    let fixture = |id, file, source, current: Option<String>, body: String| Fixture {
        id,
        file,
        source,
        current,
        body,
    };
    let two_hundred = || Some(names("a", 0..200));
    let long_line = format!("{}\n", "a".repeat(1025));
    let long_name = format!("{}\n", "a".repeat(254));
    vec![
        fixture("F1", "", "", None, String::new()),
        fixture("F2", "", "", None, String::from("\n\n\n# one\n# two\n")),
        fixture("F3", "", "", None, names("a", 0..80) + &bad(21)),
        fixture("F3c", "", "", None, names("a", 0..80) + &bad(20)),
        fixture(
            "F4",
            "",
            "",
            None,
            String::from("# Entries: 1000\n") + &names("a", 0..940) + &names("a", 0..60),
        ),
        fixture(
            "F4b",
            "",
            "",
            None,
            String::from("# Entries: 1000\n") + &names("a", 0..940),
        ),
        fixture(
            "F4c",
            "",
            "",
            None,
            String::from("# Entries: 1000\n") + &names("a", 0..950),
        ),
        fixture(
            "F5",
            "",
            "",
            None,
            String::from(
                "0.0.0.0 a0.example.com a1.example.com a2.example.com\n0.0.0.0 a3.example.com\n",
            ),
        ),
        fixture(
            "F6",
            "",
            "",
            None,
            (0..10)
                .map(|at| format!("@@||a{at}.example.com^\n"))
                .collect(),
        ),
        fixture(
            "F7",
            "",
            "",
            None,
            String::from("||a0.example.com^\n||a1.example.com^\n||a1.example.com^$badfilter\n"),
        ),
        fixture(
            "F7b",
            "",
            "",
            None,
            String::from("||a0.example.com^$badfilter\n||a0.example.com^\n"),
        ),
        fixture("F8", "", "", two_hundred(), names("a", 0..99)),
        fixture("F8c", "", "", two_hundred(), names("a", 0..100)),
        fixture("F9", "", "", two_hundred(), names("b", 0..200)),
        fixture(
            "F10",
            "",
            "subtree = false\n",
            two_hundred(),
            (0..200)
                .map(|at| format!("*.a{at}.example.com\n"))
                .collect(),
        ),
        fixture("F11", "", "", None, bad(21)),
        fixture(
            "F12",
            "max_compiled_bytes = 1024\n",
            "",
            None,
            String::from("# Entries: 400\n") + &names("a", 0..100),
        ),
        fixture(
            "F12c",
            "max_compiled_bytes = 1024\n",
            "",
            None,
            String::from("# Entries: 400\n") + &names("a", 0..20),
        ),
        fixture(
            "F16",
            "",
            "",
            two_hundred(),
            String::from("# Entries: 400\n") + &names("a", 0..10),
        ),
        fixture(
            "F13",
            "",
            "",
            None,
            names("a", 0..20) + &long_line + &long_name + "a\0b.example.com\n",
        ),
        fixture(
            "F14",
            "",
            "",
            None,
            names("a", 0..20) + "/ads[0-9]/\nexample.com##.banner\n|https://a.example/x\n",
        ),
        fixture(
            "F15",
            "max_source_bytes = 2048\n",
            "",
            None,
            "a".repeat(2048) + "\n",
        ),
    ]
}

/// The fixture `id`.
fn fixture(id: &str) -> Fixture {
    fixtures().into_iter().find(|each| each.id == id).unwrap()
}

/// The verdict on fixture `id` for a block source, against its current list.
async fn verdict_of(id: &str) -> Verdict {
    let fixture = fixture(id);
    let text = toml_of("a", fixture.file, fixture.source);
    let held = match &fixture.current {
        Some(current) => held_of(&text, current),
        None => Arc::new(Sources::empty()),
    };
    judge(&text, against(held), &fixture.body).await
}

/// Each row of "A malformed file" that the check answers, with its numbers.
#[tokio::test]
async fn each_malformed_list_is_refused_with_the_numbers_of_its_gate() {
    let too_few = Refusal::TooFew {
        rules: 0,
        floor: 1,
        action: Action::Block,
    };
    let f1 = refused(verdict_of("F1").await);
    assert_eq!(f1.why, too_few);
    assert_eq!(f1.counts.unwrap().lines, 0);
    let f2 = refused(verdict_of("F2").await);
    assert_eq!(f2.why, too_few);
    assert_eq!(f2.counts.unwrap().ignored, 5);
    let f3 = refused(verdict_of("F3").await);
    assert_eq!(
        f3.why,
        Refusal::NotAList {
            invalid: 21,
            candidates: 101,
            limit: 20,
        }
    );
    // Refused before the sort: the numbers of the sort are not known, and not 0.
    let f3_counts = f3.counts.unwrap();
    assert_eq!(
        (f3_counts.lines, f3_counts.candidates, f3_counts.invalid),
        (101, 101, 21)
    );
    assert_eq!(f3_counts.sorted, None);
    let f3c = fit(verdict_of("F3c").await).counts;
    assert_eq!((f3c.invalid, f3c.candidates), (20, 100));
    let f4 = fit(verdict_of("F4").await).counts;
    assert_eq!((f4.candidates, f4.rules, f4.duplicates), (1000, 940, 60));
    assert_eq!(
        refused(verdict_of("F4b").await).why,
        Refusal::Drifted {
            declared: 1000,
            rules: 940,
            short: 6,
            limit: 5,
        }
    );
    fit(verdict_of("F4c").await);
    let f5 = fit(verdict_of("F5").await).counts;
    assert_eq!((f5.lines, f5.candidates, f5.rules), (2, 4, 4));
    assert_eq!(refused(verdict_of("F6").await).why, too_few);
    let f7 = fit(verdict_of("F7").await).counts;
    assert_eq!((f7.rules, f7.cancelled), (1, 1));
    let f7b = refused(verdict_of("F7b").await);
    assert_eq!(f7b.why, too_few);
    assert_eq!(
        f7b.counts.unwrap().sorted,
        Some(Sorted {
            rules: 0,
            duplicates: 0,
            cancelled: 1,
            cancels_unmatched: 0,
        })
    );
    let f8 = refused(verdict_of("F8").await);
    assert_eq!(
        f8.why,
        Refusal::Shrank {
            rules: 99,
            before: 200,
            retained: 99,
            kept: 49,
            share: 50,
        }
    );
    // The blake3 of the 99 names, from the blake3 crate alone.
    assert_eq!(f8.checksum.unwrap().to_string(), F8_BLAKE3);
    assert_eq!(
        fit(verdict_of("F8c").await).checksum.to_string(),
        F8C_BLAKE3
    );
    assert!(matches!(
        refused(verdict_of("F9").await).why,
        Refusal::Shrank {
            rules: 200,
            before: 200,
            retained: 0,
            kept: 0,
            share: 50,
        }
    ));
    assert!(matches!(
        refused(verdict_of("F10").await).why,
        Refusal::Shrank { retained: 0, .. }
    ));
    assert!(matches!(
        refused(verdict_of("F11").await).why,
        Refusal::NotAList {
            invalid: 21,
            candidates: 21,
            ..
        }
    ));
    assert!(matches!(
        refused(verdict_of("F12").await).why,
        Refusal::TooBig { limit: 1024, .. }
    ));
    assert_eq!(
        refused(verdict_of("F12c").await).why,
        Refusal::Drifted {
            declared: 400,
            rules: 20,
            short: 95,
            limit: 5,
        }
    );
    assert!(matches!(
        refused(verdict_of("F16").await).why,
        Refusal::Drifted { declared: 400, .. }
    ));
    let f13 = fit(verdict_of("F13").await).counts;
    assert_eq!((f13.invalid, f13.rules), (3, 20));
    let f14 = fit(verdict_of("F14").await).counts;
    assert_eq!(f14.unsupported, 3);
    assert_eq!(
        (f14.unread.regex, f14.unread.cosmetic, f14.unread.url),
        (1, 1, 1)
    );
    let f15 = refused(verdict_of("F15").await);
    assert_eq!(
        f15.why,
        Refusal::TooLarge {
            bytes: 2049,
            limit: 2048,
        }
    );
    assert_eq!((f15.counts, f15.checksum), (None, None));
}

/// An allow source counts its allow rules for the floor, so the ten exceptions that a block source
/// refuses are ten rules of an allow source.
#[tokio::test]
async fn an_allow_source_counts_its_allow_rules() {
    let fixture = fixture("F6");
    let text = toml_of("a", "", "action = \"allow\"\n");
    let checked = fit(judge(&text, Continuity::Skipped, &fixture.body).await);
    assert_eq!(checked.counts.rules, 10);
}

/// A revision of `blocking.toml` as `text` and of `blocklists/{id}.txt` as `body`.
fn revise(manager: &config::ConfigManager, command: &str, id: &str, text: &str, body: &str) {
    let running = manager.generations().current().unwrap().unwrap();
    let file = |path: PathBuf, content: String| match manager.file_of(running, &path).unwrap() {
        Some(_) => config::Payload::ReplaceFile { path, content },
        None => config::Payload::CreateFile { path, content },
    };
    let payloads = vec![
        file(PathBuf::from("blocking.toml"), String::from(text)),
        file(
            PathBuf::from(format!("blocklists/{id}.txt")),
            String::from(body),
        ),
    ];
    let command = config::Command {
        id: config::CommandId::new(command).unwrap(),
        origin: tadoru_core::ChangeOrigin::Filesystem,
        revision: None,
        payload: config::Payload::Batch(payloads),
    };
    manager.submit(command, 200).unwrap();
}

/// A running server whose blocklists a real `Refresher` keeps.
struct Running {
    _dir: tempfile::TempDir,
    state: crate::ApiState,
    manager: Arc<config::ConfigManager>,
    held: Arc<arc_swap::ArcSwap<Sources>>,
    records: Arc<arc_swap::ArcSwap<blocklist::record::Records>>,
    refresher: Arc<blocklist_sources::Refresher>,
}

fn running() -> Running {
    let (_dir, state, manager, _token) = crate::testing::served();
    let held = Arc::new(arc_swap::ArcSwap::from_pointee(Sources::empty()));
    let records = Arc::new(arc_swap::ArcSwap::from_pointee(
        blocklist::record::Records::new(),
    ));
    let refresher = Arc::new(blocklist_sources::Refresher::new(
        Arc::clone(&state.live),
        Arc::clone(&state.config),
        None,
        Arc::clone(&held),
        Arc::clone(&records),
        Arc::new(blocklist_sources::Passing::new()),
        blocklist_sources::Password::default(),
    ));
    Running {
        _dir,
        state,
        manager,
        held,
        records,
        refresher,
    }
}

/// A second refresher over the server of `running`, with nothing published and no records, as a
/// start that serves no stored set has.
fn running_on(running: &Running) -> Running {
    let held = Arc::new(arc_swap::ArcSwap::from_pointee(Sources::empty()));
    let records = Arc::new(arc_swap::ArcSwap::from_pointee(
        blocklist::record::Records::new(),
    ));
    let refresher = Arc::new(blocklist_sources::Refresher::new(
        Arc::clone(&running.state.live),
        Arc::clone(&running.state.config),
        None,
        Arc::clone(&held),
        Arc::clone(&records),
        Arc::new(blocklist_sources::Passing::new()),
        blocklist_sources::Password::default(),
    ));
    Running {
        _dir: tempfile::tempdir().unwrap(),
        state: running.state.clone(),
        manager: Arc::clone(&running.manager),
        held,
        records,
        refresher,
    }
}

/// What the pass of a real refresher does with `fixture` as revision 2, after revision 1 served its
/// current list, and what the check says about the same body against the same sets. Each fixture
/// has a source of its own, named after it, so one server runs them all.
async fn check_and_pass(running: &Running, fixture: &Fixture, action: &str) {
    let Running {
        state,
        manager,
        held,
        records,
        refresher,
        ..
    } = running;
    let name = fixture.id.to_lowercase();
    let word = if action.is_empty() { "block" } else { "allow" };
    let id = blocklist::SourceId::new(&name).unwrap();
    let text = toml_of(&name, fixture.file, &format!("{}{action}", fixture.source));
    let case = format!("{} {word}", fixture.id);
    if let Some(current) = &fixture.current {
        revise(manager, &format!("{name}-{word}-1"), &name, &text, current);
        refresher.one(&id, None).await;
        let source = state.live.snapshot().blocking.sources()[0].clone();
        let key = blocklist::SourceKey::new(id.clone(), source.inputs());
        assert!(held.load().get(&key).is_some(), "{case}: revision 1 serves");
        assert_eq!(
            records.load().get(&id).unwrap().state,
            blocklist::record::State::Read,
            "{case}"
        );
    }
    revise(
        manager,
        &format!("{name}-{word}-2"),
        &name,
        &text,
        &fixture.body,
    );
    let snapshot = state.live.snapshot();
    let source = &snapshot.blocking.sources()[0];
    let serving = held.load_full();
    let state_root = manager.roots().state.path.clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let verdict = check(
        source,
        snapshot.blocking.limits_for(source),
        Continuity::Against {
            held: serving,
            state_root: state_root.clone(),
        },
        Arc::new(fixture.body.clone()),
        None,
        deadline,
    )
    .await
    .unwrap();
    refresher.one(&id, None).await;
    let record = records.load().get(&id).unwrap().clone();
    let key = blocklist::SourceKey::new(id.clone(), source.inputs());
    match verdict {
        Verdict::Fit(checked) => {
            assert_eq!(
                record.state,
                blocklist::record::State::Read,
                "{case}: {record:?}"
            );
            let published = held.load().get(&key).cloned().unwrap();
            assert_eq!(published.counts, checked.counts, "{case}");
            let stored = blocklist_sources::stored(&state_root, &id).unwrap();
            assert_eq!(stored.record.body, checked.checksum, "{case}");
        }
        Verdict::Unfit(refused) => {
            assert_eq!(
                record.state,
                blocklist::record::State::Refused,
                "{case}: {record:?}"
            );
            assert_eq!(record.problem.as_ref(), Some(&refused.why), "{case}");
            assert_eq!(
                record.problem.map(|why| why.to_string()),
                Some(refused.why.to_string()),
                "{case}"
            );
            assert_eq!(record.refused, refused.checksum, "{case}");
        }
    }
}

/// The check and the pass agree on each fixture, for a block source and for an allow source: where
/// the pass publishes, the check lets the body through with the counts of the pass, and where the
/// pass refuses, the check refuses with the same gate, the same words and the same checksum.
#[tokio::test]
async fn the_check_and_the_pass_agree_on_each_fixture() {
    let running = running();
    for fixture in fixtures() {
        for action in ["", "action = \"allow\"\n"] {
            check_and_pass(&running, &fixture, action).await;
        }
    }
}

/// With the continuity gate skipped, every other gate still refuses. That it skips the
/// continuity gate is `a_set_on_disk_that_nothing_serves_is_the_baseline_of_both`.
#[tokio::test]
async fn a_skipped_continuity_keeps_every_other_gate() {
    for id in ["F1", "F3", "F4b", "F12", "F15"] {
        let fixture = fixture(id);
        let text = toml_of("a", fixture.file, fixture.source);
        let skipped = refused(judge(&text, Continuity::Skipped, &fixture.body).await);
        assert_eq!(skipped.why, refused(verdict_of(id).await).why, "{id}");
    }
}

/// An explicit share and drift change the verdict, each against its control.
#[tokio::test]
async fn an_explicit_share_and_drift_hold_the_list() {
    let current = names("a", 0..200);
    let kept = names("a", 0..170);
    let ninety = toml_of("a", "min_share_percent = 90\n", "");
    let default = toml_of("a", "", "");
    assert!(matches!(
        refused(judge(&ninety, against(held_of(&ninety, &current)), &kept).await).why,
        Refusal::Shrank {
            kept: 85,
            share: 90,
            ..
        }
    ));
    fit(judge(&default, against(held_of(&default, &current)), &kept).await);
    let short = String::from("# Entries: 100\n") + &names("a", 0..99);
    let exact = toml_of("a", "max_count_drift_percent = 0\n", "");
    assert!(matches!(
        refused(judge(&exact, Continuity::Skipped, &short).await).why,
        Refusal::Drifted { limit: 0, .. }
    ));
    fit(judge(&default, Continuity::Skipped, &short).await);
    let none = toml_of("a", "min_share_percent = 0\n", "");
    let two = names("a", 0..2);
    fit(judge(&none, against(held_of(&none, &current)), &two).await);
    refused(judge(&default, against(held_of(&default, &current)), &two).await);
}

/// A list that turns a block source into an allow source meets no current set: the block set
/// serves under the key of the block source, and the new revision names another (review
/// AB-A-005). The control keeps the source a block source.
#[tokio::test]
async fn a_change_of_action_meets_no_current_set() {
    let block = toml_of("a", "", "");
    let allow = toml_of("a", "", "action = \"allow\"\n");
    let held = held_of(&block, &names("a", 0..200));
    let small = names("a", 0..10);
    fit(judge(&allow, against(Arc::clone(&held)), &small).await);
    assert!(matches!(
        refused(judge(&block, against(held), &small).await).why,
        Refusal::Shrank { before: 200, .. }
    ));
}

/// Wait for the next step that the thread of a hold reports, `None` at its end.
fn next(heard: &std::sync::mpsc::Receiver<Option<Step>>) -> Option<Step> {
    heard.recv_timeout(Duration::from_secs(30)).unwrap()
}

/// A check of source `id` with a body of 200 names and the charge of 1 MiB of `budgets`, spawned.
fn spawned(
    id: &str,
    budgets: &Arc<crate::guard::Budgets>,
    deadline: tokio::time::Instant,
) -> tokio::task::JoinHandle<Result<Verdict, Problem>> {
    let text = toml_of(id, "", "");
    let charge = crate::guard::Charge::for_test(budgets, 1 << 20).unwrap();
    tokio::spawn(async move {
        let blocking = parsed(&text);
        let source = only(&blocking);
        check(
            source,
            blocking.limits_for(source),
            Continuity::Skipped,
            Arc::new(names("a", 0..200)),
            Some(charge),
            deadline,
        )
        .await
    })
}

/// Whether `budgets` holds no charge.
fn whole(budgets: &crate::guard::Budgets) -> bool {
    budgets.large_free()
        && budgets.left() == (crate::guard::OPEN_BUDGET, crate::guard::PROTECTED_BUDGET)
}

/// Whether `budgets` holds the place and 1 MiB.
fn charged(budgets: &crate::guard::Budgets) -> bool {
    !budgets.large_free()
        && budgets.left()
            == (
                crate::guard::OPEN_BUDGET,
                crate::guard::PROTECTED_BUDGET - (1 << 20),
            )
}

/// Past its deadline, a running check answers `503 out-of-time`. Its thread keeps the place and
/// the bytes of its charge until it ends, and stops at its next step: it does not sort.
#[tokio::test]
async fn a_check_past_its_deadline_keeps_its_charge_until_its_thread_ends() {
    let budgets = Arc::new(crate::guard::Budgets::default());
    let (heard, release) = hooks::hold("held-a", Some(Step::Read));
    let check = spawned(
        "held-a",
        &budgets,
        tokio::time::Instant::now() + Duration::from_secs(30),
    );
    tokio::task::yield_now().await;
    assert_eq!(next(&heard), Some(Step::Entered));
    assert_eq!(next(&heard), Some(Step::Read));
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    let answer = check.await.unwrap().unwrap_err();
    assert_eq!(answer.kind, "/problems/out-of-time");
    assert!(charged(&budgets), "the thread holds the charge");
    release.send(()).unwrap();
    assert_eq!(next(&heard), None, "the thread left before the sort");
    assert!(whole(&budgets));
}

/// A caller that goes away is a deadline with no answer: the thread keeps its charge until it ends,
/// and stops at its next step.
#[tokio::test]
async fn a_check_whose_caller_goes_away_keeps_its_charge_until_its_thread_ends() {
    let budgets = Arc::new(crate::guard::Budgets::default());
    let (heard, release) = hooks::hold("dropped-a", Some(Step::Read));
    let check = spawned(
        "dropped-a",
        &budgets,
        tokio::time::Instant::now() + Duration::from_secs(30),
    );
    tokio::task::yield_now().await;
    assert_eq!(next(&heard), Some(Step::Entered));
    assert_eq!(next(&heard), Some(Step::Read));
    check.abort();
    assert!(check.await.unwrap_err().is_cancelled());
    assert!(charged(&budgets), "the thread holds the charge");
    release.send(()).unwrap();
    assert_eq!(next(&heard), None, "the thread left before the sort");
    assert!(whole(&budgets));
}

/// A thread that starts after its caller gave up does no work: it reads nothing.
#[tokio::test]
async fn a_check_that_starts_after_its_caller_gave_up_reads_nothing() {
    let budgets = Arc::new(crate::guard::Budgets::default());
    let (heard, release) = hooks::hold("late-a", Some(Step::Entered));
    let check = spawned(
        "late-a",
        &budgets,
        tokio::time::Instant::now() + Duration::from_secs(30),
    );
    tokio::task::yield_now().await;
    assert_eq!(next(&heard), Some(Step::Entered));
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    assert_eq!(
        check.await.unwrap().unwrap_err().kind,
        "/problems/out-of-time"
    );
    assert!(charged(&budgets));
    release.send(()).unwrap();
    assert_eq!(next(&heard), None, "the thread read nothing");
    assert!(whole(&budgets));
}

/// A deadline that passed already spawns no thread. The control spawns one.
#[tokio::test]
async fn a_check_past_its_deadline_before_it_starts_spawns_nothing() {
    let past = toml_of("past-a", "", "");
    let blocking = parsed(&past);
    let source = only(&blocking);
    let answer = check(
        source,
        blocking.limits_for(source),
        Continuity::Skipped,
        Arc::new(names("a", 0..200)),
        None,
        tokio::time::Instant::now(),
    )
    .await
    .unwrap_err();
    assert_eq!(answer.kind, "/problems/out-of-time");
    assert!(!hooks::was_spawned("past-a"));

    let ahead = toml_of("ahead-a", "", "");
    let blocking = parsed(&ahead);
    let source = only(&blocking);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let limits = blocking.limits_for(source);
    let text = Arc::new(names("a", 0..200));
    fit(
        check(source, limits, Continuity::Skipped, text, None, deadline)
            .await
            .unwrap(),
    );
    assert!(hooks::was_spawned("ahead-a"));
}

/// A thread that runs after the deadline stops before the read, also where its waiter has not yet
/// woken to its timeout, so the flag of the waiter is not set (Codex r2 of the plan, UC-P-005).
#[tokio::test]
async fn a_check_that_runs_after_its_deadline_reads_nothing_before_its_waiter_wakes() {
    use std::future::Future as _;
    let budgets = Arc::new(crate::guard::Budgets::default());
    let (heard, release) = hooks::hold("expired-a", Some(Step::Entered));
    let text = toml_of("expired-a", "", "");
    let blocking = parsed(&text);
    let source = only(&blocking);
    let charge = crate::guard::Charge::for_test(&budgets, 1 << 20).unwrap();
    let mut waiting = Box::pin(check(
        source,
        blocking.limits_for(source),
        Continuity::Skipped,
        Arc::new(names("a", 0..200)),
        Some(charge),
        tokio::time::Instant::now() + Duration::from_secs(30),
    ));
    // One poll, which spawns the thread, and no other: the waiter never sees its timeout.
    std::future::poll_fn(|context| {
        let _ = waiting.as_mut().poll(context);
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(next(&heard), Some(Step::Entered));
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    assert!(charged(&budgets));
    release.send(()).unwrap();
    assert_eq!(next(&heard), None, "the thread read nothing");
    assert!(whole(&budgets));
    drop(waiting);
}

/// A refusal of a cheap gate comes before the sort: the thread reads the body and stops.
#[tokio::test]
async fn the_cheap_gates_run_before_the_sort() {
    let (heard, _release) = hooks::hold("cheap-a", None);
    let text = toml_of("cheap-a", "", "");
    let body = fixture("F3").body;
    let verdict = judge(&text, Continuity::Skipped, &body).await;
    assert!(matches!(refused(verdict).why, Refusal::NotAList { .. }));
    assert_eq!(next(&heard), Some(Step::Entered));
    assert_eq!(next(&heard), Some(Step::Read));
    assert_eq!(next(&heard), None, "no sort");
}

/// A check of source `id` with 200 names, polled once so that its thread starts, and not again.
async fn polled_once(
    id: &str,
    budgets: &Arc<crate::guard::Budgets>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Verdict, Problem>>>> {
    let text = toml_of(id, "", "");
    let charge = crate::guard::Charge::for_test(budgets, 1 << 20).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut waiting: std::pin::Pin<Box<dyn std::future::Future<Output = _>>> =
        Box::pin(async move {
            let blocking = parsed(&text);
            let source = only(&blocking);
            check(
                source,
                blocking.limits_for(source),
                Continuity::Skipped,
                Arc::new(names("a", 0..200)),
                Some(charge),
                deadline,
            )
            .await
        });
    std::future::poll_fn(|context| {
        let _ = waiting.as_mut().poll(context);
        std::task::Poll::Ready(())
    })
    .await;
    waiting
}

/// The last gate can cross the deadline while the waiter sleeps. The thread reads the clock after
/// it, and gives no verdict, so the waiter answers `503 out-of-time` (review UC-16-001).
#[tokio::test]
async fn a_last_gate_that_crosses_the_deadline_gives_no_verdict() {
    let budgets = Arc::new(crate::guard::Budgets::default());
    let (heard, release) = hooks::hold("judged-a", Some(Step::Judged));
    let waiting = polled_once("judged-a", &budgets).await;
    for step in [
        Step::Entered,
        Step::Read,
        Step::Sorted,
        Step::Baseline,
        Step::Judged,
    ] {
        assert_eq!(next(&heard), Some(step));
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    release.send(()).unwrap();
    assert_eq!(next(&heard), None, "no verdict after the deadline");
    assert_eq!(waiting.await.unwrap_err().kind, "/problems/out-of-time");
    assert!(whole(&budgets));
}

/// A verdict that the thread made before the deadline, and that its waiter takes after it, is
/// `503 out-of-time` too: the join can win over the expired timer, and the answer reads the clock
/// (review UC-16-001). Whether the join or the timer comes first here depends on the thread, so
/// `the_answer_of_a_thread_that_did_not_judge` holds the rule of the answer itself.
#[tokio::test]
async fn a_verdict_taken_past_the_deadline_answers_out_of_time() {
    let budgets = Arc::new(crate::guard::Budgets::default());
    let (heard, release) = hooks::hold("done-a", Some(Step::Done));
    let waiting = polled_once("done-a", &budgets).await;
    for step in [
        Step::Entered,
        Step::Read,
        Step::Sorted,
        Step::Baseline,
        Step::Judged,
        Step::Done,
    ] {
        assert_eq!(next(&heard), Some(step));
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    release.send(()).unwrap();
    assert_eq!(next(&heard), None);
    assert_eq!(waiting.await.unwrap_err().kind, "/problems/out-of-time");
    assert!(whole(&budgets));
}

/// A thread that panics answers `500 internal`, and gives its charge back as it unwinds.
#[tokio::test]
async fn a_check_that_panics_answers_500_and_gives_its_charge_back() {
    let budgets = Arc::new(crate::guard::Budgets::default());
    hooks::panic_at("panic-a");
    let check = spawned(
        "panic-a",
        &budgets,
        tokio::time::Instant::now() + Duration::from_secs(30),
    );
    let answer = check.await.unwrap().unwrap_err();
    assert_eq!(answer.kind, "/problems/internal");
    assert_eq!(answer.status, 500);
    assert!(whole(&budgets));
}

/// The answer of a thread that the runtime cancelled is `503 unavailable`, of one that panicked
/// `500 internal`, and of a compile that failed `500 internal`.
#[tokio::test]
async fn the_answer_of_a_thread_that_did_not_judge() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let pending = tokio::spawn(std::future::pending::<()>());
    pending.abort();
    let cancelled = pending.await.unwrap_err();
    assert!(cancelled.is_cancelled());
    assert_eq!(
        answered(Err(cancelled), deadline).unwrap_err().kind,
        "/problems/unavailable"
    );
    let panicked = tokio::spawn(async { panic!("a test task panics with secret-7f3a") })
        .await
        .unwrap_err();
    assert!(panicked.is_panic());
    let task = panicked.id();
    let answer = answered(Err(panicked), deadline).unwrap_err();
    assert_eq!(answer.kind, "/problems/internal");
    // The task and the word, never the payload of the panic (decision 469).
    assert_eq!(
        answer.detail,
        format!("this build could not read the list: task {task} panicked")
    );
    // A verdict is an answer before the deadline, and out-of-time at it: the join can win over a
    // timer that expired, so the answer reads the clock (review UC-16-001).
    let verdict = || {
        Ok(Some(Ok(Verdict::Fit(Checked {
            counts: blocklist::Counts::default(),
            checksum: blocklist::Checksum::new([0; 32]),
        }))))
    };
    assert!(answered(verdict(), deadline).is_ok());
    assert_eq!(
        answered(verdict(), tokio::time::Instant::now())
            .unwrap_err()
            .kind,
        "/problems/out-of-time"
    );
    let failed = Err(BlocklistError::TooManyBytes { bytes: 2, limit: 1 });
    let answer = answered(Ok(Some(failed)), deadline).unwrap_err();
    assert_eq!(answer.kind, "/problems/internal");
    assert!(
        answer.detail.contains("compiles to 2 bytes"),
        "{}",
        answer.detail
    );
}

/// After a start that serves no set for a source, the pass compares a list with the set on disk
/// where it was compiled under the same inputs, and the check does the same (review UC-16-002). A
/// start serves no stored set where, say, `max_compiled_bytes` went down while the server was
/// stopped. A fresh refresher with nothing published stands for that start. The check with the
/// continuity gate skipped lets the same list through, and another `subtree` is other inputs, so
/// the set on disk is no baseline for it.
#[tokio::test]
async fn a_set_on_disk_that_nothing_serves_is_the_baseline_of_both() {
    let first = running();
    let id = blocklist::SourceId::new("disk").unwrap();
    let text = toml_of("disk", "", "");
    revise(&first.manager, "disk-1", "disk", &text, &names("a", 0..200));
    first.refresher.one(&id, None).await;
    assert_eq!(
        first.records.load().get(&id).unwrap().state,
        blocklist::record::State::Read
    );
    let started = running_on(&first);
    let state_root = first.manager.roots().state.path.clone();
    let check_now = |text: &str, continuity: Continuity, body: String| {
        let blocking = parsed(text);
        async move {
            let source = only(&blocking);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            check(
                source,
                blocking.limits_for(source),
                continuity,
                Arc::new(body),
                None,
                deadline,
            )
            .await
            .unwrap()
        }
    };
    let small = names("a", 0..99);
    revise(&first.manager, "disk-2", "disk", &text, &small);
    let on_disk = Continuity::Against {
        held: Arc::new(Sources::empty()),
        state_root: state_root.clone(),
    };
    let checked = refused(check_now(&text, on_disk.clone(), small.clone()).await);
    assert!(
        matches!(checked.why, Refusal::Shrank { before: 200, .. }),
        "{checked:?}"
    );
    fit(check_now(&text, Continuity::Skipped, small.clone()).await);
    started.refresher.one(&id, None).await;
    let record = started.records.load().get(&id).unwrap().clone();
    assert_eq!(record.problem, Some(checked.why), "{record:?}");
    assert_eq!(record.refused, checked.checksum);

    let exact = toml_of("disk", "", "subtree = false\n");
    revise(&first.manager, "disk-3", "disk", &exact, &small);
    fit(check_now(&exact, on_disk, small).await);
    started.refresher.one(&id, None).await;
    assert_eq!(
        started.records.load().get(&id).unwrap().state,
        blocklist::record::State::Read
    );
}

/// The read of a set on disk is bounded by bytes and not by time. Where the deadline passes during
/// it, the thread gives no verdict, and the gates of the compiled set never start (review
/// UC-16-005).
#[tokio::test]
async fn a_deadline_that_passes_while_the_set_on_disk_is_read_gives_no_verdict() {
    let first = running();
    let id = blocklist::SourceId::new("loading").unwrap();
    let text = toml_of("loading", "", "");
    revise(
        &first.manager,
        "loading-1",
        "loading",
        &text,
        &names("a", 0..200),
    );
    first.refresher.one(&id, None).await;
    let state_root = first.manager.roots().state.path.clone();
    let budgets = Arc::new(crate::guard::Budgets::default());
    let charge = crate::guard::Charge::for_test(&budgets, 1 << 20).unwrap();
    let (heard, release) = hooks::hold("loading", Some(Step::Baseline));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut waiting: std::pin::Pin<Box<dyn std::future::Future<Output = _>>> =
        Box::pin(async move {
            let blocking = parsed(&text);
            let source = only(&blocking);
            check(
                source,
                blocking.limits_for(source),
                Continuity::Against {
                    held: Arc::new(Sources::empty()),
                    state_root,
                },
                Arc::new(names("a", 0..99)),
                Some(charge),
                deadline,
            )
            .await
        });
    std::future::poll_fn(|context| {
        let _ = waiting.as_mut().poll(context);
        std::task::Poll::Ready(())
    })
    .await;
    for step in [Step::Entered, Step::Read, Step::Sorted, Step::Baseline] {
        assert_eq!(next(&heard), Some(step));
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    release.send(()).unwrap();
    assert_eq!(next(&heard), None, "the gates never started");
    assert_eq!(waiting.await.unwrap_err().kind, "/problems/out-of-time");
    assert!(whole(&budgets));
}
