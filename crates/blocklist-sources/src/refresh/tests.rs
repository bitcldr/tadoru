#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// What a test runs after a pass read the artifact of a source, and before the admission of its
/// fetch, by the id of the source, so tests that run beside it never meet it.
type AfterTheArtifact = (blocklist::SourceId, Box<dyn FnOnce() + Send>);
static AFTER_THE_ARTIFACT: std::sync::Mutex<Vec<AfterTheArtifact>> =
    std::sync::Mutex::new(Vec::new());

/// Run the hook of `id`, where a test set one.
pub(super) fn after_the_artifact(id: &blocklist::SourceId) {
    let hook = {
        let mut hooks = AFTER_THE_ARTIFACT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hooks
            .iter()
            .position(|(held, _)| held == id)
            .map(|at| hooks.remove(at).1)
    };
    if let Some(hook) = hook {
        hook();
    }
}

/// A config manager over `roots`, whose first revision is the config root as it is now. The state
/// file is made first, as a start makes it, because the manager opens no root without one.
fn adopted(roots: &Roots) -> Arc<config::ConfigManager> {
    config::prepare(roots).expect("the roots are prepared");
    state::testing::state_file(&roots.state.path).expect("the state file is made");
    let manager = config::ConfigManager::open(roots).expect("the manager opens");
    manager
        .adopt(UnixSeconds::new(100))
        .expect("the adoption")
        .expect("a first revision");
    Arc::new(manager)
}

/// A config manager over `roots` that publishes each revision to the live configuration beside
/// it, as a running server's does, with its first revision the config root as it is now.
fn running(roots: &Roots) -> (Arc<Live>, Arc<config::ConfigManager>) {
    config::prepare(roots).expect("the roots are prepared");
    state::testing::state_file(&roots.state.path).expect("the state file is made");
    let live = Arc::new(Live::starting());
    let manager = config::ConfigManager::open(roots)
        .expect("the manager opens")
        .with_live(Arc::clone(&live));
    manager
        .adopt(UnixSeconds::new(100))
        .expect("the adoption")
        .expect("a first revision");
    (live, Arc::new(manager))
}

/// One command through the write path, and the revision it made with its `blocking.toml`.
fn submitted(
    manager: &config::ConfigManager,
    payload: config::Payload,
) -> (u64, settings::blocking::Blocking) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let at = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let command = config::Command {
        id: config::CommandId::new(format!("test-{at}")).expect("an id"),
        origin: config::ChangeOrigin::Filesystem,
        authority: config::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    };
    let revision = manager
        .submit(command, UnixSeconds::new(200))
        .expect("the revision")
        .revision;
    let blocking = manager
        .snapshot_of(revision)
        .expect("the snapshot of the revision")
        .blocking;
    (revision.value(), blocking)
}

/// Each file with its text in one new revision, made or replaced, and the revision with its
/// `blocking.toml`. The projection writes the files into the checkout too.
fn revised(
    manager: &config::ConfigManager,
    files: &[(&str, &str)],
) -> (u64, settings::blocking::Blocking) {
    let current = manager
        .generations()
        .current()
        .expect("the pointer reads")
        .expect("a revision runs");
    let payloads = files
        .iter()
        .map(|(path, text)| {
            let path = std::path::PathBuf::from(path);
            let content = String::from(*text);
            match manager.file_of(current, &path).expect("the file reads") {
                Some(_) => config::Payload::ReplaceFile { path, content },
                None => config::Payload::CreateFile { path, content },
            }
        })
        .collect();
    submitted(manager, config::Payload::Batch(payloads))
}

/// The revision that runs.
fn current(manager: &config::ConfigManager) -> u64 {
    (manager
        .generations()
        .current()
        .expect("the pointer reads")
        .expect("a revision runs"))
    .value()
}

/// [`pass_over`] under the revision that runs, whose list file reads.
async fn pass_now(
    manager: &Arc<config::ConfigManager>,
    fetcher: Option<&Fetcher>,
    source: &Source,
    serving: Option<&Rules>,
    limits: gate::Limits,
) -> (Outcome, Option<Compiled>) {
    let revision = PassRevision {
        manager,
        number: current(manager),
    };
    pass_over(
        fetcher,
        &Way::direct(),
        source,
        revision,
        serving,
        limits,
        None,
        None,
    )
    .await
    .expect("the list file of the revision reads")
}

/// A source whose publisher answers with outside text cannot be reached, and the line that
/// says so shows a URL by its scheme and its host alone and names no word of the publisher, in
/// the text form and the JSON form. Each case has its own sentinels: a
/// redirect to `ftp` with a user, a password, a path and a query; a redirect to `https` with
/// a user and a password; an encoding of its own name; and a loop of redirects to a path and a
/// query. The line is there, so the capture reads it. Breaks: the URL of the redirect quoted
/// whole; the word of the encoding quoted.
#[tokio::test]
async fn a_publisher_that_cannot_be_followed_is_logged_with_no_text_of_it() {
    use crate::fetch::tests::{Canned, Origin};
    let looped = || {
        (0..crate::fetch::MAX_REDIRECTS + 2)
            .map(|_| Canned::status(302).with("location", "/hunter2-f?t=hunter2-g"))
            .collect::<Vec<_>>()
    };
    let cases: Vec<(Vec<Canned>, &str)> = vec![
        (
            vec![Canned::status(302).with(
                "location",
                "ftp://user:hunter2-a@example.test/hunter2-b?t=hunter2-c",
            )],
            "ftp://example.test is not https",
        ),
        (
            vec![Canned::status(302).with("location", "https://user:hunter2-d@example.test/x")],
            "https://example.test carries a user or a password",
        ),
        (
            vec![Canned::ok(b"ads.example\n").with("content-encoding", "hunter2-e")],
            "an encoding other than gzip",
        ),
        (looped(), "and the last one named https://localhost:"),
    ];
    for (answers, said) in cases {
        let origin = Origin::start(answers).await;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("blocking.toml"),
            format!("[[source]]\nid = \"ours\"\nurl = {:?}\n", origin.url("/l")),
        )
        .unwrap();
        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        let blocking = settings::blocking::Blocking::read(&root.join("blocking.toml"))
            .expect("a checked file");
        let source = blocking.sources().first().expect("the source").clone();
        let manager = adopted(&roots);
        let fetcher = origin.fetcher();
        let (outcome, _) = pass_now(
            &manager,
            Some(&fetcher),
            &source,
            None,
            gate::Limits::published(),
        )
        .await;
        let Outcome::Unreachable(kind, why) = &outcome else {
            panic!("{said}: {outcome:?}");
        };
        assert!(why.contains(said), "{why}");
        // The line holds the kind and no text of the failure: an operator reads the log.
        for json in [false, true] {
            let logged =
                crate::store::tests::logged_as(json, || say(&source, &outcome, &Warned::default()));
            assert!(logged.contains("could not be reached"), "{json}: {logged}");
            assert!(logged.contains(kind.coarse()), "{json}: {logged}");
            assert!(!logged.contains(said), "{json}: {logged}");
            assert!(!logged.contains("hunter2"), "{json}: {logged}");
        }
    }
}

/// A body far short of the count its own header declares is refused, with both numbers.
///
/// The sampled fixture is that shape already: a published header over a sample of the body
/// (`../blocklist/tests/lists/README.md`). So this gate meets a real file rather than one a
/// test made up, and the shape is the one a download cut short by a proxy has.
#[tokio::test]
async fn a_body_short_of_what_its_header_declares_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../blocklist/tests/lists/oisd-domainswild2.txt");
    std::fs::copy(&published, root.join("blocklists/ours.txt")).unwrap();
    std::fs::write(
        root.join("blocking.toml"),
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
    )
    .unwrap();

    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(root.clone()),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    let blocking =
        settings::blocking::Blocking::read(&root.join("blocking.toml")).expect("a checked file");
    let source = blocking.sources().first().expect("the source").clone();

    // A good body first, so this proves the refusal keeps what was there rather than starting
    // from nothing. Found by review of a test that began with an empty state root.
    let good: String = (0..500).map(|at| format!("n{at}.example.com\n")).collect();
    std::fs::write(root.join("blocklists/ours.txt"), &good).unwrap();
    let manager = adopted(&roots);
    let (first, held_now) =
        pass_now(&manager, None, &source, None, gate::Limits::published()).await;
    assert!(matches!(first, Outcome::Read { .. }), "{first:?}");
    let serving = held_now.expect("a compiled set").rules;
    let paths = store::Paths::of(&roots.state.path, source.id());
    let artifact_before = std::fs::read(&paths.artifact).expect("the artifact");

    // Then the sample, whose header declares the whole published file's count, in a revision.
    let sample = std::fs::read_to_string(&published).expect("the fixture");
    revised(&manager, &[("blocklists/ours.txt", &sample)]);
    let (outcome, compiled) = pass_now(
        &manager,
        None,
        &source,
        Some(&serving),
        gate::Limits::published(),
    )
    .await;
    let Outcome::Refused { why, body, .. } = &outcome else {
        panic!("a sample of a published body was not refused: {outcome:?}");
    };
    // The refusal names the body it refused, which is what a record carries so the same one is
    // recognized next time.
    assert!(body.is_some(), "a refused body was not named");
    // The gate's own value, so the numbers are there to read rather than words to parse.
    assert!(
        matches!(
            why,
            gate::Refusal::Drifted {
                declared: 56_071,
                limit: 5,
                ..
            }
        ),
        "{why:?}"
    );
    assert!(why.to_string().contains("percent short"), "{why}");
    assert!(compiled.is_none(), "a refused body became a set anyway");

    // What was on disk before is still there, byte for byte, so the source keeps what it had.
    assert_eq!(
        std::fs::read(&paths.artifact).expect("the artifact"),
        artifact_before,
        "a refused body replaced the artifact"
    );
    assert_eq!(
        std::fs::read(&paths.body).expect("the body"),
        good.into_bytes(),
        "a refused body replaced the body beside it"
    );
}

/// What a publisher declares about their own file lands in the record.
///
/// The title and the version are what an operator reads in a report, and the expiry is what
/// shortens this source's interval. All three come off the header of a real file.
#[tokio::test]
async fn what_the_header_declares_lands_in_the_record() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../blocklist/tests/lists/hagezi-pro-onlydomains.txt");
    let whole = std::fs::read_to_string(&published).expect("the fixture");
    // Without the count line, for the reason the test above gives.
    let body: Vec<u8> = whole
        .lines()
        .filter(|line| !line.starts_with("# Number of entries:"))
        .flat_map(|line| [line.as_bytes(), b"\n"].concat())
        .collect();
    std::fs::write(root.join("blocklists/ours.txt"), &body).unwrap();
    std::fs::write(
        root.join("blocking.toml"),
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
    )
    .unwrap();

    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(root.clone()),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    let blocking =
        settings::blocking::Blocking::read(&root.join("blocking.toml")).expect("a checked file");
    let source = blocking.sources().first().expect("the source").clone();

    let manager = adopted(&roots);
    let (outcome, _) = pass_now(&manager, None, &source, None, gate::Limits::published()).await;
    assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");

    let found = store::held(&roots.state.path, source.id()).expect("a pair");
    assert_eq!(
        found.artifact.record.title.as_deref(),
        Some("HaGeZi's Multi PRO - extended protection (recommended)")
    );
    assert_eq!(
        found.artifact.record.listver.as_deref(),
        Some("2026.0915.0823.41")
    );
    assert_eq!(
        found.artifact.record.expires,
        Some(8 * 60),
        "eight hours, as the header writes it"
    );
    assert_eq!(
        found.artifact.record.declared, None,
        "the line was taken out"
    );
}

/// A path source is read with the same bound a fetch has.
#[test]
fn a_file_source_is_read_and_bounded() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ours.txt"), "ads.example.com\n").unwrap();
    assert_eq!(
        read_source(dir.path(), std::path::Path::new("ours.txt"), 1024).unwrap(),
        b"ads.example.com\n".to_vec()
    );

    std::fs::write(dir.path().join("big.txt"), vec![b'a'; 2048]).unwrap();
    let said =
        read_source(dir.path(), std::path::Path::new("big.txt"), 1024).expect_err("past the bound");
    assert!(
        matches!(said, Problem::TooLarge { limit: 1024, .. }),
        "{said:?}"
    );

    assert!(read_source(dir.path(), std::path::Path::new("nowhere.txt"), 1024).is_err());
}

/// A published list, read from a file inside the config root, through the whole pass.
///
/// Not `read_source` on its own: the configuration is a `blocking.toml` this test writes,
/// the source is the one `config` checked out of it, and `pass` is what the refresh loop
/// calls per source. So the outcome, the gates and the compiled set are the ones a running
/// server would get. The body is one of the four published files the reader is held to
/// (`../blocklist/tests/lists/README.md`), so the numbers the gates see are a real list's.
/// Found by review of a test that called the read and stopped there.
#[tokio::test]
async fn a_published_list_read_from_disk_passes_the_whole_pass() {
    let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../blocklist/tests/lists/oisd-domainswild2.txt");
    // The fixture's header declares the whole published file's count over a sample of its body
    // (`../blocklist/tests/lists/README.md`), so the declared count gate refuses it as it
    // stands. That is the gate working, and it has its own test below. Here the count line goes,
    // so what this measures is the rest of the pass.
    let whole = std::fs::read_to_string(&published).expect("the fixture");
    let body: Vec<u8> = whole
        .lines()
        .filter(|line| !line.starts_with("# Entries:"))
        .flat_map(|line| [line.as_bytes(), b"\n"].concat())
        .collect();

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    std::fs::write(root.join("blocklists/ours.txt"), &body).unwrap();
    std::fs::write(
        root.join("blocking.toml"),
        "[[source]]\nid = \"oisd-small\"\npath = \"blocklists/ours.txt\"\n",
    )
    .unwrap();

    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(root.clone()),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    let blocking =
        settings::blocking::Blocking::read(&root.join("blocking.toml")).expect("a checked file");
    let source = blocking.sources().first().expect("the source");

    let manager = adopted(&roots);
    let (outcome, compiled) =
        pass_now(&manager, None, source, None, gate::Limits::published()).await;
    let Outcome::Read { counts, .. } = &outcome else {
        panic!("a published list did not read: {outcome:?}");
    };
    assert_eq!(counts.invalid, 0, "a published body holds no invalid line");
    assert_eq!(counts.unsupported, 0);
    assert!(counts.rules > 1000, "{} rules", counts.rules);

    // And the set it compiled blocks a name the file names, under the id the configuration
    // gave it.
    let compiled = compiled.expect("a compiled set");
    assert_eq!(compiled.id.as_str(), "oisd-small");
    let first = String::from_utf8(
        body.split(|byte| *byte == b'\n')
            .find(|line| !line.is_empty() && !line.starts_with(b"#"))
            .expect("a name in the body")
            .to_vec(),
    )
    .expect("text");
    let key = blocklist::Key::new(first.split('.').map(str::as_bytes)).expect("a key");
    assert!(
        matches!(compiled.decide(&key), blocklist::Decision::Blocked(_)),
        "the compiled set does not block {first}"
    );
}

/// A pass writes the pair, and a start after it serves that content with no fetch.
///
/// This is the whole point of the artifact: an upgrade or a restart blocks from the first
/// millisecond rather than after a fetch of every source. The source here is a file, so the
/// test needs no network, and the second half deletes the file to prove the content came off
/// the disk rather than out of the config root again.
#[tokio::test]
async fn a_pass_writes_the_pair_and_a_start_serves_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    let names: String = (0..200).map(|at| format!("n{at}.example.com\n")).collect();
    std::fs::write(root.join("blocklists/ours.txt"), &names).unwrap();
    std::fs::write(
        root.join("blocking.toml"),
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
    )
    .unwrap();

    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(root.clone()),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    let blocking =
        settings::blocking::Blocking::read(&root.join("blocking.toml")).expect("a checked file");
    let source = blocking.sources().first().expect("the source").clone();

    // The revision that runs holds the file, as the config root of a first boot does.
    let manager = adopted(&roots);
    let blocking = manager
        .snapshot_of(Revision::new(1))
        .expect("the first revision")
        .blocking;

    // The pass, which reads the file of the revision and writes the pair.
    let (outcome, compiled) =
        pass_now(&manager, None, &source, None, gate::Limits::published()).await;
    assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
    let compiled = compiled.expect("a compiled set");

    let paths = store::Paths::of(&roots.state.path, source.id());
    assert!(paths.body.exists(), "the body was not written");
    assert!(paths.artifact.exists(), "the artifact was not written");

    // The file in the config root goes, the way it would if somebody moved it. What is on
    // disk in the state root is what a start serves, held to the file of the revision.
    std::fs::remove_file(root.join("blocklists/ours.txt")).unwrap();
    let found = store::held(&roots.state.path, source.id()).expect("a matched pair");
    assert_eq!(found.body, Some(names.into_bytes()));
    assert_eq!(found.artifact.inputs, source.inputs());
    assert_eq!(found.artifact.rules, compiled.rules);
    assert_eq!(found.artifact.record.url, "blocklists/ours.txt");
    assert_eq!(
        found.artifact.record.local, None,
        "a list file of a revision records no size and time: the revision and the checksum \
             say which file it is"
    );
    assert!(found.artifact.record.fetched > 0);

    // And that pair is what a start publishes, under the id the configuration names. A start
    // does this before it binds a listener, so the sources come from the generation rather
    // than from anything published yet.
    let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    load(&manager, Revision::new(1), &blocking, &sources).await;

    let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
    let serving = sources.load();
    let set = serving.get(&key).expect("the set the revision names");
    assert_eq!(set.counts.rules, 200);
    assert!(matches!(
        set.decide(&blocklist::Key::new([b"n7".as_slice(), b"example", b"com"]).unwrap()),
        blocklist::Decision::Blocked(_)
    ));
}

/// A block source is held to its block rules, and its set takes the scope of the source, in a
/// pass and in the load of a start, as before a source had an action. The body holds two block
/// rules and three `@@` rules under `exceptions = "global"`, so a floor of three refuses it and
/// a floor of two passes it, and a floor that counted the allow rules would pass both. Break:
/// pass `Action::Allow` to the gate of the pass or of the load, or compile with
/// `Exceptions::Source` in place of the scope.
#[tokio::test]
async fn a_block_source_is_held_to_its_block_rules_with_its_scope() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    std::fs::write(
        root.join("blocklists/ours.txt"),
        "a.example.com\nb.example.com\n@@||ok.a.example.com^\n@@||ok.b.example.com^\n\
             @@||c.example.org^\n",
    )
    .unwrap();
    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(root.clone()),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    // Each `blocking.toml` is a revision, which holds the list file of the config root.
    let manager = adopted(&roots);
    let file = |floor: u32| {
        revised(
            &manager,
            &[(
                "blocking.toml",
                &format!(
                    "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n\
                         exceptions = \"global\"\nmin_rules = {floor}\n"
                ),
            )],
        )
    };

    let (_, strict) = file(3);
    let source = strict.sources()[0].clone();
    let (outcome, compiled) =
        pass_now(&manager, None, &source, None, strict.limits_for(&source)).await;
    let Outcome::Refused { why, .. } = &outcome else {
        panic!("two block rules passed a floor of three: {outcome:?}");
    };
    assert_eq!(
        why,
        &gate::Refusal::TooFew {
            rules: 2,
            floor: 3,
            action: blocklist::Action::Block,
        }
    );
    assert!(compiled.is_none());

    let (loosened, loose) = file(2);
    let source = loose.sources()[0].clone();
    let (outcome, compiled) =
        pass_now(&manager, None, &source, None, loose.limits_for(&source)).await;
    assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
    let compiled = compiled.expect("a compiled set");
    assert_eq!(compiled.scope, blocklist::Exceptions::Global);
    assert_eq!(compiled.rules.len(), 5, "the set holds its allow rules too");

    // A start loads the stored set with the same scope, and holds it to the same floor.
    let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
    let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    load(&manager, Revision::new(loosened), &loose, &sources).await;
    assert_eq!(
        sources.load().get(&key).map(|set| set.scope),
        Some(blocklist::Exceptions::Global)
    );
    let (tightened, strict) = file(3);
    let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    load(&manager, Revision::new(tightened), &strict, &sources).await;
    assert!(
        sources.load().is_empty(),
        "a stored set of two block rules loaded under a floor of three"
    );
}

/// An allow source compiles every rule of its body as allow, with the global scope, and is held
/// to the floor of its allow rules, in a pass and in the load of a start. The body holds two
/// plain names, a `||name^` line and an `@@` line, so a floor of five refuses it with the words
/// of the action and a floor of four passes it. A start then loads the stored set with the
/// global scope, under the key of the allow source. A change of the action back to block gives
/// the source another key, and leaves the stored set unloaded. Break: compile with the block
/// reading, take `exceptions` in place of the scope, hold the gate of the pass or of the load
/// to block rules, or leave the action out of the fingerprint.
#[tokio::test]
async fn an_allow_source_is_held_to_its_allow_rules_with_the_global_scope() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    std::fs::write(
        root.join("blocklists/fixes.txt"),
        "a.example.com\nb.example.com\n||c.example.org^\n@@||ok.example.net^\n",
    )
    .unwrap();
    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(root.clone()),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    // Each `blocking.toml` is a revision, which holds the list file of the config root.
    let manager = adopted(&roots);
    let file = |action: &str, floor: u32| {
        revised(
            &manager,
            &[(
                "blocking.toml",
                &format!(
                    "[[source]]\nid = \"fixes\"\npath = \"blocklists/fixes.txt\"\n\
                         {action}min_rules = {floor}\n"
                ),
            )],
        )
    };
    let allow = "action = \"allow\"\n";

    let (_, strict) = file(allow, 5);
    let source = strict.sources()[0].clone();
    let (outcome, compiled) =
        pass_now(&manager, None, &source, None, strict.limits_for(&source)).await;
    let Outcome::Refused { why, .. } = &outcome else {
        panic!("four allow rules passed a floor of five: {outcome:?}");
    };
    assert_eq!(
        why,
        &gate::Refusal::TooFew {
            rules: 4,
            floor: 5,
            action: blocklist::Action::Allow,
        }
    );
    assert!(why.to_string().contains("allow rules"), "{why}");
    assert!(compiled.is_none());

    let (loosened, loose) = file(allow, 4);
    let source = loose.sources()[0].clone();
    let (outcome, compiled) =
        pass_now(&manager, None, &source, None, loose.limits_for(&source)).await;
    assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
    let compiled = compiled.expect("a compiled set");
    assert_eq!(compiled.scope, blocklist::Exceptions::Global);
    assert_eq!(compiled.rules.rules_of(blocklist::Action::Allow), 4);
    assert_eq!(compiled.rules.rules_of(blocklist::Action::Block), 0);
    for name in [
        &[b"a".as_slice(), b"example", b"com"][..],
        &[b"x", b"c", b"example", b"org"],
    ] {
        let key = blocklist::Key::new(name.iter().copied()).unwrap();
        assert!(
            matches!(compiled.decide(&key), blocklist::Decision::Allowed(_)),
            "{name:?}"
        );
    }

    // A restart: the stored set loads with the global scope, under the key of the allow source.
    let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
    let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    load(&manager, Revision::new(loosened), &loose, &sources).await;
    let serving = sources.load();
    let set = serving
        .get(&key)
        .expect("the stored set of the allow source");
    assert_eq!(set.scope, blocklist::Exceptions::Global);
    assert_eq!(set.rules.rules_of(blocklist::Action::Allow), 4);
    let (tightened, strict) = file(allow, 5);
    let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    load(&manager, Revision::new(tightened), &strict, &sources).await;
    assert!(
        sources.load().is_empty(),
        "a stored set of four allow rules loaded under a floor of five"
    );

    // The same source turned back to block: the stored set was compiled as allow, so it does
    // not load, and the pass reads the file again.
    let (blocked, block) = file("", 1);
    assert_ne!(
        block.sources()[0].inputs(),
        source.inputs(),
        "a block source has the key of the allow source of before"
    );
    let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    load(&manager, Revision::new(blocked), &block, &sources).await;
    assert!(
        sources.load().is_empty(),
        "a set compiled as allow loaded for a block source"
    );
}

/// A block source keeps its stored set across the upgrade that brought the key `action`. The
/// pass writes the fingerprint of the build before the key into the artifact, the literal that
/// `config` holds for the default settings, and a start serves that artifact. Break: hash the
/// action of a block source into its fingerprint.
#[tokio::test]
async fn a_block_source_keeps_its_stored_set_across_the_upgrade() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    std::fs::write(root.join("blocklists/ours.txt"), "a.example.com\n").unwrap();
    std::fs::write(
        root.join("blocking.toml"),
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
    )
    .unwrap();
    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(root.clone()),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    let manager = adopted(&roots);
    let blocking = manager
        .snapshot_of(Revision::new(1))
        .expect("the first revision")
        .blocking;
    let source = blocking.sources()[0].clone();
    let (outcome, _) = pass_now(&manager, None, &source, None, blocking.limits_for(&source)).await;
    assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");

    let before = "ab1bd3845f76b4618ec9f6954415095917c2cb0c65040a76b78073360121be26";
    let found = store::held(&roots.state.path, source.id()).expect("a matched pair");
    assert_eq!(found.artifact.inputs.to_string(), before);

    let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    load(&manager, Revision::new(1), &blocking, &sources).await;
    let key = blocklist::SourceKey::new(
        source.id().clone(),
        blocklist::Checksum::parse(before).expect("a checksum"),
    );
    assert!(
        sources.load().get(&key).is_some(),
        "the stored set of a block source did not load under the fingerprint of before"
    );
}

/// The roots of a test in `dir`, with a list file and a `blocking.toml` that names it in the
/// config root, which a first revision then holds.
fn listed(dir: &std::path::Path, list: &str) -> Roots {
    let root = dir.join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    std::fs::write(root.join("blocklists/ours.txt"), list).unwrap();
    std::fs::write(
        root.join("blocking.toml"),
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
    )
    .unwrap();
    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    Roots {
        config: decided(root),
        state: decided(dir.join("state")),
        runtime: decided(dir.join("run")),
    }
}

/// `body` against the file `blocklists/ours.txt` of `revision`, as a start reads it.
fn against(
    manager: &config::ConfigManager,
    revision: Revision,
    body: &blocklist::Checksum,
) -> Result<(), NotTheFile> {
    let path = std::path::Path::new("blocklists/ours.txt");
    judged(revision_file(manager, revision, path), revision, path, body)
}

/// What a start under `revision` serves, as the ids of the sources.
async fn served(
    manager: &Arc<config::ConfigManager>,
    revision: u64,
    blocking: &settings::blocking::Blocking,
) -> Vec<String> {
    let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    let loaded = load(manager, Revision::new(revision), blocking, &sources).await;
    let serving = sources.load();
    assert_eq!(
        loaded.len(),
        blocking
            .sources()
            .iter()
            .filter(|source| serving
                .get(&blocklist::SourceKey::new(
                    source.id().clone(),
                    source.inputs()
                ))
                .is_some())
            .count(),
        "the times of the sets that loaded are not the sets that serve"
    );
    loaded.keys().map(|id| String::from(id.as_str())).collect()
}

/// A pass over the one source of `blocking`, which reads the list file of the revision that
/// runs.
async fn passed(
    manager: &Arc<config::ConfigManager>,
    blocking: &settings::blocking::Blocking,
) -> Outcome {
    let source = blocking.sources()[0].clone();
    let limits = blocking.limits_for(&source);
    pass_now(manager, None, &source, None, limits).await.0
}

/// The pair that a build that read the list file of the checkout wrote for the one source of
/// `blocking` from `body`, a hand edit of the checkout that no revision took.
async fn stored_from_checkout(
    manager: &Arc<config::ConfigManager>,
    blocking: &settings::blocking::Blocking,
    body: &str,
) -> Outcome {
    let source = &blocking.sources()[0];
    let arrived = Arrived::File {
        bytes: body.as_bytes().to_vec(),
    };
    let limits = blocking.limits_for(source);
    let roots = manager.roots();
    let named = named_origin(source);
    read_and_publish(source, roots, arrived, named, None, limits, None, false)
        .await
        .0
}

/// A start serves the stored set of a list file only where it was compiled from the file of the
/// running revision. Three ways to a stored set of another file: a crash
/// between the revision of an upload and its pass, a rollback to an older file after a pass
/// over a newer one, and a pass over a hand edit of the checkout that no revision took. None
/// serves, and the stored set of the file of the revision does. A revision that holds no file at
/// the path serves nothing either. Break: leave out the read of the file in `load`, compare the
/// checksum of the file of the checkout, or answer `Ok` where the revision holds no file.
#[tokio::test]
async fn a_start_serves_no_stored_set_of_another_list_file() {
    let dir = tempfile::tempdir().unwrap();
    // Each file keeps three names of four, so the continuity gate passes each pass.
    let names =
        |last: &str| format!("a.example.com\nb.example.com\nc.example.com\n{last}.example.com\n");
    let roots = listed(dir.path(), &names("d"));
    let manager = adopted(&roots);
    let first = manager
        .snapshot_of(Revision::new(1))
        .expect("the first revision")
        .blocking;
    assert!(matches!(
        passed(&manager, &first).await,
        Outcome::Read { .. }
    ));
    assert_eq!(served(&manager, 1, &first).await, ["ours"]);

    // The upload: a revision with another file, and a stop before its pass.
    let (uploaded, upload) = revised(&manager, &[("blocklists/ours.txt", &names("e"))]);
    assert_eq!(
        served(&manager, uploaded, &upload).await,
        Vec::<String>::new(),
        "the stored set of the file before the upload served"
    );

    // The pass of the upload, then a rollback to the first file: the stored set is newer.
    let outcome = passed(&manager, &upload).await;
    assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
    assert_eq!(served(&manager, uploaded, &upload).await, ["ours"]);
    let (rolled, back) = submitted(
        &manager,
        config::Payload::Rollback {
            to: Revision::new(1),
        },
    );
    assert_eq!(
        served(&manager, rolled, &back).await,
        Vec::<String>::new(),
        "the newer stored set served after a rollback to an older file"
    );

    // The stored set of a hand edit of the checkout that no revision took, as a build that read
    // the list file of the checkout wrote it.
    std::fs::write(roots.config.path.join("blocklists/ours.txt"), names("f")).unwrap();
    let outcome = stored_from_checkout(&manager, &back, &names("f")).await;
    assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
    assert_eq!(
        served(&manager, rolled, &back).await,
        Vec::<String>::new(),
        "the stored set of a hand edit that no revision took served"
    );
    let stored = store::held(&roots.state.path, back.sources()[0].id()).expect("the set");
    assert!(matches!(
        against(&manager, Revision::new(rolled), &stored.artifact.record.body),
        Err(NotTheFile::Other { revision, .. }) if revision == rolled
    ));

    // A pass, with the hand edit still in the checkout: it reads the file of the revision, and
    // that serves.
    assert!(matches!(
        passed(&manager, &back).await,
        Outcome::Read { .. }
    ));
    assert_eq!(served(&manager, rolled, &back).await, ["ours"]);

    // A revision that holds no file at the path of the source.
    let (gone, without) = submitted(
        &manager,
        config::Payload::DeleteFile {
            path: std::path::PathBuf::from("blocklists/ours.txt"),
        },
    );
    assert_eq!(served(&manager, gone, &without).await, Vec::<String>::new());
    assert!(matches!(
        against(&manager, Revision::new(gone), &stored.artifact.record.body),
        Err(NotTheFile::Absent { revision, .. }) if revision == gone
    ));
}

/// The stored body of `id` taken away, so a start has no body in memory and reads the file of
/// the revision.
fn without_body(roots: &Roots, id: &str) {
    let id = blocklist::SourceId::new(id).expect("an id");
    std::fs::remove_file(store::Paths::of(&roots.state.path, &id).body).expect("the body");
}

/// A list file of the revision that does not read as the manifest recorded it: `revision_file`
/// says why, and a start with no stored body in memory serves nothing for the source. Break:
/// take a refused read of `file_of` as the file, or serve where the read failed.
#[tokio::test]
async fn a_start_serves_nothing_from_a_damaged_list_file_of_the_revision() {
    let dir = tempfile::tempdir().unwrap();
    let roots = listed(dir.path(), "a.example.com\n");
    let manager = adopted(&roots);
    let blocking = manager
        .snapshot_of(Revision::new(1))
        .expect("the first revision")
        .blocking;
    assert!(matches!(
        passed(&manager, &blocking).await,
        Outcome::Read { .. }
    ));
    without_body(&roots, "ours");
    assert_eq!(served(&manager, 1, &blocking).await, ["ours"]);

    // Another inode in place of the file, so a file that another generation links stays as it
    // was.
    let file = manager
        .generations()
        .directory(Revision::new(1))
        .join("blocklists/ours.txt");
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, "b.example.com\n").unwrap();
    let stored = store::held(&roots.state.path, blocking.sources()[0].id()).expect("the set");
    assert!(matches!(
        against(&manager, Revision::new(1), &stored.artifact.record.body),
        Err(NotTheFile::Unreadable { revision, .. }) if revision == 1
    ));
    assert_eq!(served(&manager, 1, &blocking).await, Vec::<String>::new());
}

/// A list file of the generation replaced after `verified_current` and before `snapshot_of`:
/// the snapshot then reads the new file, and its `list_digest` describes it. A stored set of
/// the new file serves neither with its stored body in memory, which the manifest of the
/// revision judges, nor without it, which the read of `file_of` judges. Break: compare the
/// stored body with `list_digest` of the snapshot.
#[tokio::test]
async fn a_list_file_replaced_after_the_check_of_the_revision_does_not_serve() {
    let dir = tempfile::tempdir().unwrap();
    let four =
        |last: &str| format!("a.example.com\nb.example.com\nc.example.com\n{last}.example.com\n");
    let roots = listed(dir.path(), &four("d"));
    let manager = adopted(&roots);
    let first = manager
        .snapshot_of(Revision::new(1))
        .expect("the first revision")
        .blocking;
    assert!(matches!(
        passed(&manager, &first).await,
        Outcome::Read { .. }
    ));
    // A pass over a hand edit of the checkout by a build that read the list file of the
    // checkout, so the stored set is of the other file.
    let outcome = stored_from_checkout(&manager, &first, &four("e")).await;
    assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");

    assert_eq!(
        manager.verified_current().expect("the check"),
        Some(Revision::new(1))
    );
    let file = manager
        .generations()
        .directory(Revision::new(1))
        .join("blocklists/ours.txt");
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, four("e")).unwrap();
    let later = manager
        .snapshot_of(Revision::new(1))
        .expect("the snapshot")
        .blocking;
    assert_ne!(
        later.sources()[0].list_digest(),
        first.sources()[0].list_digest(),
        "the snapshot did not read the replaced file"
    );
    assert_eq!(served(&manager, 1, &later).await, Vec::<String>::new());
    without_body(&roots, "ours");
    assert_eq!(served(&manager, 1, &later).await, Vec::<String>::new());
}

/// A list file with a byte that is not UTF-8, taken as bytes: the stored set of the
/// same bytes serves, by the digest with the stored body in memory and by the read of the file
/// without it, and a revision with other bytes serves neither. Break: compare a lossy text of
/// the file, or the digest of another file.
#[tokio::test]
async fn a_list_file_that_is_not_text_serves_only_with_its_own_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let roots = listed(dir.path(), "");
    let list = |last: u8| {
        // Many names to the one line that is not text, so the share of invalid lines passes.
        let mut bytes: Vec<u8> = (0..40)
            .flat_map(|at| format!("n{at}.example.com\n").into_bytes())
            .collect();
        bytes.extend_from_slice(&[b'd', last, b'.', b'e', b'x', b'\n']);
        bytes
    };
    std::fs::write(roots.config.path.join("blocklists/ours.txt"), list(0xe9)).unwrap();
    let manager = adopted(&roots);
    let first = manager
        .snapshot_of(Revision::new(1))
        .expect("the first revision")
        .blocking;
    assert!(first.sources()[0].list_digest().is_some());
    let outcome = passed(&manager, &first).await;
    assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
    assert_eq!(served(&manager, 1, &first).await, ["ours"]);

    let (other, changed) = submitted(
        &manager,
        config::Payload::ReplaceBytes {
            path: std::path::PathBuf::from("blocklists/ours.txt"),
            content: list(0xe8),
        },
    );
    assert_ne!(
        changed.sources()[0].list_digest(),
        first.sources()[0].list_digest()
    );
    assert_eq!(
        served(&manager, other, &changed).await,
        Vec::<String>::new()
    );

    without_body(&roots, "ours");
    assert_eq!(served(&manager, 1, &first).await, ["ours"]);
    assert_eq!(
        served(&manager, other, &changed).await,
        Vec::<String>::new()
    );
}

/// Two sources that read one list file, with stored sets of two bodies of it: only the set of
/// the file of the revision serves, with the stored bodies in memory and without them, where the
/// start reads the file once for both. Break: keep what the first source
/// judged for the path in place of the file, or compare the body of the first source.
#[tokio::test]
async fn sources_that_share_a_list_file_are_judged_each_against_it() {
    let dir = tempfile::tempdir().unwrap();
    let names =
        |last: &str| format!("a.example.com\nb.example.com\nc.example.com\n{last}.example.com\n");
    let roots = listed(dir.path(), &names("d"));
    std::fs::write(
        roots.config.path.join("blocking.toml"),
        "[[source]]\nid = \"one\"\npath = \"blocklists/ours.txt\"\n\n\
             [[source]]\nid = \"two\"\npath = \"./blocklists/ours.txt\"\n",
    )
    .unwrap();
    let manager = adopted(&roots);
    let first = manager
        .snapshot_of(Revision::new(1))
        .expect("the first revision")
        .blocking;
    let pass_of = |blocking: &settings::blocking::Blocking, id: &str| {
        let source = blocking
            .sources()
            .iter()
            .find(|source| source.id().as_str() == id)
            .expect("the source")
            .clone();
        let limits = blocking.limits_for(&source);
        let manager = Arc::clone(&manager);
        async move { pass_now(&manager, None, &source, None, limits).await.0 }
    };
    assert!(matches!(pass_of(&first, "one").await, Outcome::Read { .. }));
    assert!(matches!(pass_of(&first, "two").await, Outcome::Read { .. }));
    assert_eq!(served(&manager, 1, &first).await, ["one", "two"]);

    // A new file, and a pass over the second source alone.
    let (newer, second) = revised(&manager, &[("blocklists/ours.txt", &names("e"))]);
    assert!(matches!(
        pass_of(&second, "two").await,
        Outcome::Read { .. }
    ));
    assert_eq!(served(&manager, newer, &second).await, ["two"]);
    assert_eq!(served(&manager, 1, &first).await, ["one"]);

    without_body(&roots, "one");
    without_body(&roots, "two");
    assert_eq!(served(&manager, newer, &second).await, ["two"]);
    assert_eq!(served(&manager, 1, &first).await, ["one"]);
}

/// The same bytes are not the same set. A stored set of the file of the
/// revision does not serve under another `action`, `subtree` or `format`, which change the
/// compile, nor under a `min_rules` that it does not reach, which changes its judgment. The
/// pass then compiles the file again, or refuses it. A change of `refresh_hours` alone keeps the
/// set. Break: serve a set whose body is the file of the revision whatever its inputs, or skip
/// the gates of a stored set.
#[tokio::test]
async fn a_stored_set_of_the_same_bytes_under_other_settings_does_not_serve() {
    let dir = tempfile::tempdir().unwrap();
    let roots = listed(
        dir.path(),
        "||a.example.com^\n||b.example.com^\n||c.example.com^\n",
    );
    let manager = adopted(&roots);
    let first = manager
        .snapshot_of(Revision::new(1))
        .expect("the first revision")
        .blocking;
    assert!(matches!(
        passed(&manager, &first).await,
        Outcome::Read { .. }
    ));
    let base = "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n";

    let (kept, interval) = revised(
        &manager,
        &[("blocking.toml", &format!("{base}refresh_hours = 12\n"))],
    );
    assert_eq!(served(&manager, kept, &interval).await, ["ours"]);

    let mut changed = Vec::new();
    for key in [
        "action = \"allow\"",
        "subtree = false",
        "format = \"abp\"",
        "min_rules = 4",
    ] {
        let (revision, blocking) =
            revised(&manager, &[("blocking.toml", &format!("{base}{key}\n"))]);
        assert_eq!(
            served(&manager, revision, &blocking).await,
            Vec::<String>::new(),
            "the stored set of the same bytes served under {key}"
        );
        changed.push((key, blocking));
    }
    for (key, blocking) in &changed {
        let outcome = passed(&manager, blocking).await;
        match *key {
            "min_rules = 4" => assert!(
                matches!(
                    outcome,
                    Outcome::Refused {
                        why: gate::Refusal::TooFew {
                            rules: 3,
                            floor: 4,
                            ..
                        },
                        ..
                    }
                ),
                "{outcome:?}"
            ),
            _ => assert!(
                matches!(outcome, Outcome::Read { .. }),
                "{key}: {outcome:?}"
            ),
        }
    }
}

/// A 304 publishes the stored set of a block source with the scope of the source, and holds it
/// to the floor of its block rules, as the load of a start does. The body holds two block rules
/// and three `@@` rules under `exceptions = "global"`, so a floor of three refuses the stored
/// set and a floor of two keeps it. Break: compile the stored set of a 304 with
/// `Exceptions::Source`, or pass `Action::Allow` to its gate.
#[tokio::test]
async fn a_304_keeps_the_scope_and_the_floor_of_a_block_source() {
    use crate::fetch::tests::{Canned, Origin};

    let body = b"a.example.com\nb.example.com\n@@||ok.a.example.com^\n@@||ok.b.example.com^\n\
                     @@||c.example.org^\n";
    let origin = Origin::start(vec![
        Canned::ok(body).with("ETag", "\"v1\""),
        Canned::status(304),
        Canned::status(304),
    ])
    .await;
    let fetcher = origin.fetcher();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(&root).unwrap();
    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(root.clone()),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    let file = |floor: u32| {
        std::fs::write(
            root.join("blocking.toml"),
            format!(
                "{}exceptions = \"global\"\nmin_rules = {floor}\n",
                url_source("ours", &origin, "/list.txt")
            ),
        )
        .unwrap();
        settings::blocking::Blocking::read(&root.join("blocking.toml")).expect("a checked file")
    };

    let loose = file(2);
    let manager = adopted(&roots);
    let source = loose.sources()[0].clone();
    let pass = |limits| pass_now(&manager, Some(&fetcher), &source, None, limits);
    let (outcome, _) = pass(loose.limits_for(&source)).await;
    assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");

    let (outcome, compiled) = pass(loose.limits_for(&source)).await;
    assert!(matches!(outcome, Outcome::Unchanged { .. }), "{outcome:?}");
    let compiled = compiled.expect("the stored set");
    assert_eq!(compiled.scope, blocklist::Exceptions::Global);
    assert_eq!(compiled.rules.len(), 5, "the set holds its allow rules too");

    // The floor is a number of the source, so the limits come from the source of the new file.
    let strict = file(3);
    let (outcome, compiled) = pass(strict.limits_for(&strict.sources()[0])).await;
    let Outcome::Refused { why, .. } = &outcome else {
        panic!("two block rules passed a floor of three on a 304: {outcome:?}");
    };
    assert_eq!(
        why,
        &gate::Refusal::TooFew {
            rules: 2,
            floor: 3,
            action: blocklist::Action::Block,
        }
    );
    assert!(compiled.is_none());
}

/// A link that arrived after the revision was made is refused as the file is read, at the
/// last step of the path and at a directory on the way. The first version of this test
/// made no link at all, so it passed against code that could not catch one. Found by
/// review.
#[cfg(unix)]
#[test]
fn a_link_that_arrived_later_is_refused_as_it_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), "somebody.else\n").unwrap();

    // A link where the file should be.
    std::os::unix::fs::symlink(outside.path().join("secret.txt"), root.join("ours.txt")).unwrap();
    let said = read_source(root, std::path::Path::new("ours.txt"), 1024)
        .expect_err("a link is not a source file");
    assert!(said.to_string().contains("symbolic link"), "{said}");

    // And a link at a directory on the way, with a real file behind it.
    std::os::unix::fs::symlink(outside.path(), root.join("lists")).unwrap();
    let said = read_source(root, std::path::Path::new("lists/secret.txt"), 1024)
        .expect_err("a link on the way out is not a way out");
    assert!(said.to_string().contains("symbolic link"), "{said}");

    // A real file inside the root still reads.
    std::fs::create_dir(root.join("real")).unwrap();
    std::fs::write(root.join("real/ours.txt"), "ads.example.com\n").unwrap();
    assert_eq!(
        read_source(root, std::path::Path::new("real/ours.txt"), 1024).unwrap(),
        b"ads.example.com\n".to_vec()
    );
}

/// A named pipe is not a source file, and asking for one does not wait for a writer.
///
/// The final step is opened with `O_NONBLOCK` for this: without it, `open` on a pipe with
/// no writer waits, and the refresh task waits with it. The check that follows is what
/// refuses it. Found by review, which asked what happens with a FIFO.
#[cfg(unix)]
#[test]
fn a_named_pipe_is_not_a_source() {
    let dir = tempfile::tempdir().unwrap();
    // `mkfifo` the command, because rustix does not offer `mkfifoat` on Apple platforms
    // and this test runs on both.
    let made = std::process::Command::new("mkfifo")
        .arg(dir.path().join("pipe.txt"))
        .status()
        .expect("mkfifo runs on every Unix");
    assert!(made.success(), "mkfifo said {made}");

    let said = read_source(dir.path(), std::path::Path::new("pipe.txt"), 1024)
        .expect_err("a pipe is not a file of names");
    assert!(said.to_string().contains("not a regular file"), "{said}");
}

/// A path that names the directory it is already in reads the file.
///
/// `config` accepts `./ours.txt`, so this has to as well. Refusing it made a revision that
/// commits and then loads nothing. Found by review.
#[test]
fn a_path_that_names_this_directory_is_read() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ours.txt"), "ads.example.com\n").unwrap();
    assert_eq!(
        read_source(dir.path(), std::path::Path::new("./ours.txt"), 1024).unwrap(),
        b"ads.example.com\n".to_vec()
    );

    std::fs::create_dir(dir.path().join("lists")).unwrap();
    std::fs::write(dir.path().join("lists/theirs.txt"), "more.example.net\n").unwrap();
    assert_eq!(
        read_source(dir.path(), std::path::Path::new("lists/./theirs.txt"), 1024).unwrap(),
        b"more.example.net\n".to_vec()
    );
}

/// A hard link to a file outside the root is read, which is the limit this walk has.
///
/// Stated as a test rather than only as a comment, because a reader who believes the walk
/// stops everything is a reader who puts the config root somewhere shared. A hard link is
/// the file itself under a second name, so no walk of the path can tell.
#[cfg(unix)]
#[test]
fn a_hard_link_into_the_root_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("outside.txt");
    std::fs::write(&target, "ads.example.com\n").unwrap();
    std::fs::hard_link(&target, dir.path().join("ours.txt")).unwrap();

    assert_eq!(
        read_source(dir.path(), std::path::Path::new("ours.txt"), 1024).unwrap(),
        b"ads.example.com\n".to_vec(),
        "a hard link is the file, and the walk cannot see a second name for it"
    );
}

/// The interval a source is read at, and the order the three numbers decide it in.
#[test]
fn the_interval_follows_the_source_then_the_file_then_the_publisher() {
    let file = |hours: u32, floor: u32| {
        let raw = settings::raw::Blocking {
            refresh_hours: Some(hours),
            min_refresh_minutes: Some(floor),
            ..settings::raw::Blocking::default()
        };
        settings::blocking::Blocking::validate(raw, std::path::Path::new("blocking.toml"))
            .expect("a checked file")
    };
    let source = |refresh: Option<u32>| {
        let raw = settings::raw::Blocking {
            source: Some(vec![settings::raw::Source {
                id: Some(String::from("ours")),
                url: Some(String::from("https://lists.example.com/l.txt")),
                refresh_hours: refresh,
                ..settings::raw::Source::default()
            }]),
            ..settings::raw::Blocking::default()
        };
        settings::blocking::Blocking::validate(raw, std::path::Path::new("blocking.toml"))
            .expect("a checked file")
            .sources()
            .first()
            .expect("the source")
            .clone()
    };

    let day = file(24, 60);
    let plain = source(None);

    // Nothing declared: the file's own number.
    assert_eq!(
        interval_for(&plain, &day, None),
        Duration::from_secs(24 * 60 * 60)
    );

    // A publisher asking for less shortens it.
    assert_eq!(
        interval_for(&plain, &day, Some(8 * 60)),
        Duration::from_secs(8 * 60 * 60),
        "eight hours, as HaGeZi declares"
    );

    // A publisher asking for more changes nothing. The file is what this machine can afford.
    assert_eq!(
        interval_for(&plain, &day, Some(72 * 60)),
        Duration::from_secs(24 * 60 * 60)
    );

    // And never below the floor: a list declaring five minutes is read hourly.
    assert_eq!(
        interval_for(&plain, &day, Some(5)),
        Duration::from_secs(60 * 60),
        "the floor, which is what this machine can afford"
    );

    // A number on the source wins over both.
    let named = source(Some(3));
    assert_eq!(
        interval_for(&named, &day, Some(5)),
        Duration::from_secs(3 * 60 * 60),
        "an operator naming a number for one list"
    );
    assert_eq!(
        interval_for(&named, &day, None),
        Duration::from_secs(3 * 60 * 60)
    );
}

/// The files of a source that left the configuration go, and the others stay.
///
/// What is on disk decides, so a source removed while the server was stopped is noticed by the
/// first pass after it. The first version asked this process's own memory and left those files
/// for ever. Found by running it.
#[test]
fn the_files_of_a_source_that_left_go() {
    let dir = tempfile::tempdir().unwrap();
    let write = |id: &str| {
        let id = blocklist::SourceId::new(id).unwrap();
        let paths = store::Paths::of(dir.path(), &id);
        std::fs::create_dir_all(paths.body.parent().unwrap()).unwrap();
        std::fs::write(&paths.body, b"ads.example.com\n").unwrap();
        std::fs::write(&paths.artifact, b"not really an artifact").unwrap();
        paths
    };
    let kept = write("kept");
    let left = write("left");
    // A file this server did not write, in the same directory.
    let stray = dir.path().join(store::DIRECTORY).join("notes.txt");
    std::fs::write(&stray, b"somebody's note").unwrap();

    let named = vec![blocklist::SourceId::new("kept").unwrap()];
    let gone = store::forget_unnamed(dir.path(), &named);
    assert_eq!(gone.len(), 1, "{gone:?}");
    assert_eq!(gone[0].as_str(), "left");
    assert!(!left.body.exists());
    assert!(!left.artifact.exists());
    assert!(kept.body.exists(), "the source the configuration names");
    assert!(kept.artifact.exists());
    assert!(
        stray.exists(),
        "a file this server did not write is not this function's business"
    );

    // Again, with nothing left over. A file that is already gone is not an error.
    assert!(store::forget_unnamed(dir.path(), &named).is_empty());
}

/// A link where the directory of blocklist files belongs stops the deletion.
///
/// Deleting by path walks that path again for every file, so a link swapped in points the
/// deletion at somebody else's directory. The open is `O_NOFOLLOW`, so there is nothing to
/// point. Found by review.
#[cfg(unix)]
#[test]
fn a_link_where_the_directory_belongs_deletes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    // Somebody else's directory, with a file named as one of ours.
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let theirs = elsewhere.join("left.bin");
    std::fs::write(&theirs, b"not ours").unwrap();
    std::os::unix::fs::symlink(&elsewhere, state.join(store::DIRECTORY)).unwrap();

    let gone = store::forget_unnamed(&state, &[]);
    assert!(gone.is_empty(), "{gone:?}");
    assert!(
        theirs.exists(),
        "a link is not a directory this server made"
    );
}

/// A source whose files did not all go is not reported as forgotten.
///
/// The next pass tries again. Reporting it as gone would log a deletion that did not happen,
/// and the file would still be there for the pass after it to find. Found by review.
#[cfg(unix)]
#[test]
fn a_deletion_that_did_not_work_is_not_reported() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let id = blocklist::SourceId::new("left").unwrap();
    let paths = store::Paths::of(dir.path(), &id);
    let directory = paths.body.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(&paths.body, b"ads.example.com\n").unwrap();
    std::fs::write(&paths.artifact, b"not really an artifact").unwrap();
    // A directory nothing can be removed from.
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();

    let gone = store::forget_unnamed(dir.path(), &[]);
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(gone.is_empty(), "{gone:?}");
    assert!(
        paths.body.exists(),
        "nothing was deleted, so nothing is gone"
    );
    assert!(paths.artifact.exists());
}

/// A deadline belongs to the settings it was set under.
///
/// A URL edit, or a change to a setting the compiled bytes depend on, makes the source due now.
/// Waiting a day to read the address somebody just fixed is what review found here.
#[test]
fn a_deadline_is_only_good_for_the_source_it_was_set_for() {
    let of = |url: &str, subtree: bool| {
        let raw = settings::raw::Blocking {
            source: Some(vec![settings::raw::Source {
                id: Some(String::from("ours")),
                url: Some(String::from(url)),
                subtree: Some(subtree),
                ..settings::raw::Source::default()
            }]),
            ..settings::raw::Blocking::default()
        };
        settings::blocking::Blocking::validate(raw, std::path::Path::new("blocking.toml"))
            .expect("a checked file")
            .sources()
            .first()
            .expect("the source")
            .clone()
    };

    let before = of("https://lists.example.com/one.txt", true);
    let deadline = NextRead {
        at: tokio::time::Instant::now() + Duration::from_secs(3600),
        inputs: before.inputs(),
        origin: before.origin().clone(),
        limits: gate::Limits::published(),
        private: before.private(),
        list_digest: before.list_digest(),
        unread_in: None,
    };
    let same = gate::Limits::published();
    assert!(deadline.stands_for(&before, same));
    assert!(
        !deadline.stands_for(&of("https://lists.example.com/two.txt", true), same),
        "a URL somebody fixed is read now rather than tomorrow"
    );
    assert!(
        !deadline.stands_for(&of("https://lists.example.com/one.txt", false), same),
        "a compile setting that changed empties the source until it is read again"
    );
    // So does a change of the action, which the fingerprint holds for an allow source.
    let allow = settings::blocking::Blocking::validate(
        settings::raw::Blocking {
            source: Some(vec![settings::raw::Source {
                id: Some(String::from("ours")),
                url: Some(String::from("https://lists.example.com/one.txt")),
                action: Some(String::from("allow")),
                ..settings::raw::Source::default()
            }]),
            ..settings::raw::Blocking::default()
        },
        std::path::Path::new("blocking.toml"),
    )
    .expect("a checked file");
    assert!(
        !deadline.stands_for(&allow.sources()[0], same),
        "a source turned to allow waits for its old deadline"
    );
    // A threshold an operator just changed is read now as well. They are fixing a refusal they
    // read a minute ago, and a day is not an answer to that. Found by review.
    assert!(
        !deadline.stands_for(
            &before,
            gate::Limits {
                rules: 40,
                ..gate::Limits::published()
            }
        ),
        "a floor somebody lowered is tried now"
    );
}

/// A refresh somebody asks for, and an accept of the body the continuity gate refused.
///
/// A `path` source, so the whole pass runs with no origin to answer: what this measures is the
/// refusals a caller meets and the publish an accept makes, which is what the two routes are.
#[tokio::test]
async fn a_refresh_somebody_asks_for_reads_one_source() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    let names = |count: usize| -> Vec<u8> {
        (0..count)
            .flat_map(|at| format!("ads{at}.example.com\n").into_bytes())
            .collect()
    };
    let list = root.join("blocklists/ours.txt");
    std::fs::write(&list, names(200)).unwrap();
    std::fs::write(
        root.join("blocking.toml"),
        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
    )
    .unwrap();

    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(root.clone()),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    let (live, manager) = running(&roots);
    let id = live.snapshot().blocking.sources()[0].id().clone();
    let held = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    let reported = Arc::new(ArcSwap::from_pointee(record::Records::new()));
    let passing = Arc::new(Passing::new());
    let refresher = Arc::new(Refresher::new(
        Arc::clone(&live),
        Arc::clone(&manager),
        None,
        Arc::clone(&held),
        Arc::clone(&reported),
        Arc::clone(&passing),
        Password::default(),
    ));

    // A source nobody configured.
    let unknown = blocklist::SourceId::new("nothing").unwrap();
    assert!(matches!(
        refresher.one(&unknown, None).await,
        Refreshed::Unknown
    ));

    // The first read publishes what the file holds.
    let ran = refresher.one(&id, None).await;
    let Refreshed::Ran(attempt) = ran else {
        panic!("the first pass did not run: {ran:?}");
    };
    assert_eq!(attempt.state, record::State::Read);
    assert_eq!(held.load().len(), 1, "the set is serving");

    // Nothing was refused, so there is nothing to accept.
    let body = blocklist::Checksum::new([1u8; 32]);
    assert!(matches!(
        refresher.one(&id, Some(body)).await,
        Refreshed::NothingRefused
    ));

    // A body that keeps a quarter of the names is refused by the continuity gate.
    let quarter = String::from_utf8(names(50)).unwrap();
    revised(&manager, &[("blocklists/ours.txt", &quarter)]);
    let ran = refresher.one(&id, None).await;
    let Refreshed::Ran(attempt) = ran else {
        panic!("the second pass did not run: {ran:?}");
    };
    assert_eq!(attempt.state, record::State::Refused);
    assert!(
        matches!(attempt.problem, Some(gate::Refusal::Shrank { .. })),
        "{:?}",
        attempt.problem
    );
    let refused = attempt.refused.expect("the body it refused");

    // A checksum that is not the refused body is refused, and the answer names the one it holds.
    let ran = refresher
        .one(&id, Some(blocklist::Checksum::new([2u8; 32])))
        .await;
    let Refreshed::NotThatBody { refused: holding } = ran else {
        panic!("a body nobody looked at was accepted: {ran:?}");
    };
    assert_eq!(*holding, refused);

    // And the body the record names is published, with the continuity gate passed and nothing
    // else turned off.
    let ran = refresher.one(&id, Some(refused)).await;
    let Refreshed::Ran(attempt) = ran else {
        panic!("the accept did not run: {ran:?}");
    };
    assert_eq!(attempt.state, record::State::Read);
    let serving = held.load();
    let compiled = serving.sets().next().expect("the set");
    assert_eq!(compiled.rules.block_rules(), 50, "the accepted body");
    drop(serving);

    // And a second accept has nothing to accept: the record holds no refused body now.
    assert!(matches!(
        refresher.one(&id, Some(refused)).await,
        Refreshed::NothingRefused
    ));

    // While a pass is held, a refresh is refused rather than queued.
    let sweeping = passing.hold().await.expect("the pass");
    assert!(matches!(refresher.one(&id, None).await, Refreshed::Busy));
    drop(sweeping);
}

/// One pass at a time: a second one is refused rather than run beside the first.
///
/// A refresh somebody asks for during a sweep gets the refusal, and the honest reason is that a
/// pass is running and it is doing what they asked.
#[tokio::test]
async fn a_second_pass_is_refused_while_one_runs() {
    let passing = Arc::new(Passing::new());
    let sweeping = passing.hold().await.expect("the pass");
    assert!(
        passing.try_hold().is_none(),
        "two passes over the sources at once"
    );

    drop(sweeping);
    let asked = passing.try_hold().expect("the pass, now that it is free");
    assert!(
        passing.try_hold().is_none(),
        "and the one who took it holds it"
    );
    drop(asked);
}

/// The jitter is inside the tenth it promises.
#[test]
fn the_interval_carries_jitter_and_no_more() {
    for waiting in [INTERVAL, RETRY] {
        let waited = next(waiting);
        assert!(waited >= waiting, "{waited:?}");
        assert!(waited <= waiting + waiting / JITTER, "{waited:?}");
    }
}

/// A config root, a state root and a refresher over them, for the tests of a run of every source.
struct Bench {
    _dir: tempfile::TempDir,
    manager: Arc<config::ConfigManager>,
    live: Arc<Live>,
    held: Arc<ArcSwap<Sources>>,
    reported: Arc<ArcSwap<record::Records>>,
    passing: Arc<Passing>,
    refresher: Arc<Refresher>,
}

/// A body of `count` names that start with `prefix`, enough for every gate of a new source.
fn names(prefix: &str, count: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|at| format!("{prefix}{at}.example.com\n").into_bytes())
        .collect()
}

/// The text of a source that reads `blocklists/<id>.txt`.
fn path_source(id: &str) -> String {
    format!("[[source]]\nid = \"{id}\"\npath = \"blocklists/{id}.txt\"\n")
}

/// The text of a source that reads `path` of `origin`.
fn url_source(id: &str, origin: &crate::fetch::tests::Origin, path: &str) -> String {
    format!(
        "[[source]]\nid = \"{id}\"\nurl = \"{}\"\n",
        origin.url(path)
    )
}

impl Bench {
    fn new(text: &str, fetcher: Option<Fetcher>) -> Self {
        Self::with_node(text, fetcher, "", Password::default())
    }

    /// A bench whose `node.toml` is `node`, so its fetches leave by the routes of its proxy
    /// settings, with `password`.
    fn with_node(text: &str, fetcher: Option<Fetcher>, node: &str, password: Password) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        std::fs::write(root.join("blocking.toml"), text).unwrap();
        std::fs::write(root.join("node.toml"), node).unwrap();
        let (live, manager) = running(&roots);
        let held = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        let reported = Arc::new(ArcSwap::from_pointee(record::Records::new()));
        let passing = Arc::new(Passing::new());
        let refresher = Arc::new(Refresher::new(
            Arc::clone(&live),
            Arc::clone(&manager),
            fetcher,
            Arc::clone(&held),
            Arc::clone(&reported),
            Arc::clone(&passing),
            password,
        ));
        Self {
            _dir: dir,
            manager,
            live,
            held,
            reported,
            passing,
            refresher,
        }
    }

    /// A revision with `body` as the list file of `id`.
    fn list(&self, id: &str, body: &[u8]) {
        let body = String::from_utf8(body.to_vec()).unwrap();
        revised(&self.manager, &[(&format!("blocklists/{id}.txt"), &body)]);
    }

    /// A revision with `text` as its `blocking.toml`.
    fn publish(&self, text: &str) {
        revised(&self.manager, &[("blocking.toml", text)]);
    }

    fn id(id: &str) -> blocklist::SourceId {
        blocklist::SourceId::new(id).unwrap()
    }

    /// The record of `id`, once a pass wrote one, within ten seconds.
    async fn recorded(&self, id: &str) -> record::Attempt {
        let id = Self::id(id);
        let found = async {
            loop {
                if let Some(attempt) = self.reported.load().get(&id) {
                    return attempt.clone();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), found)
            .await
            .expect("no pass recorded the source")
    }

    /// Whether the set that serves `id` blocks `name`.
    fn blocks(&self, id: &str, name: &str) -> bool {
        let key = blocklist::Key::new(name.split('.').map(str::as_bytes)).expect("a key");
        self.held.load().sets().any(|set| {
            set.id == Self::id(id) && matches!(set.decide(&key), blocklist::Decision::Blocked(_))
        })
    }

    /// When the timer reads `id` next, as a route of the running revision asks for it.
    fn next_at(&self, id: &str) -> Option<i64> {
        let snapshot = self.live.snapshot();
        let source = snapshot
            .blocking
            .sources()
            .iter()
            .find(|source| source.id().as_str() == id)?;
        let reads = self.refresher.next_reads();
        Some(reads.next_at(source, &snapshot.blocking)?.value())
    }

    /// The monotonic deadline of `id` that the sweep last published, whatever it stands for.
    fn deadline(&self, id: &str) -> Option<tokio::time::Instant> {
        let next = self.refresher.next_reads();
        next.0.get(&Self::id(id)).map(|next| next.at)
    }

    /// Wait until `done` holds, within ten seconds.
    async fn until(&self, done: impl Fn(&Self) -> bool) {
        let waited = async {
            while !done(self) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), waited)
            .await
            .expect("waited ten seconds");
    }

    /// Wait until the timer waits in the queue of the pass `count` times in all.
    async fn queued(&self, count: usize) {
        let mut queued = self.passing.queued.subscribe();
        let _ = queued.wait_for(|seen| *seen >= count).await;
    }
}

/// The outcome of each source of a run, by id, as a short word a test can compare.
fn outcomes(ran: &RefreshedAll) -> Vec<(String, &'static str)> {
    let RefreshedAll::Ran(sources) = ran else {
        panic!("the run did not run: {ran:?}");
    };
    sources
        .iter()
        .map(|each| {
            let word = match &each.outcome {
                SourceRefreshed::Ran(_) => "ran",
                SourceRefreshed::Superseded => "superseded",
                SourceRefreshed::Removed => "removed",
            };
            (String::from(each.id.as_str()), word)
        })
        .collect()
}

fn attempt_of_run<'a>(ran: &'a RefreshedAll, id: &str) -> &'a record::Attempt {
    let RefreshedAll::Ran(sources) = ran else {
        panic!("the run did not run: {ran:?}");
    };
    match sources.iter().find(|each| each.id.as_str() == id) {
        Some(SourceRefresh {
            outcome: SourceRefreshed::Ran(attempt),
            ..
        }) => attempt,
        other => panic!("{id} did not run: {other:?}"),
    }
}

/// A run of every source holds the pass from its first source to its last.
///
/// A refresh of one source and a second run are refused while it runs, and a timer that waits
/// for it does not get in between two sources: its own fetch is held shut, so a run that let it
/// in would never answer. Two sources with the same body are named as such, as a sweep names them.
#[tokio::test]
async fn a_refresh_of_every_source_holds_the_pass_for_the_whole_run() {
    let first = Arc::new(tokio::sync::Semaphore::new(0));
    let timer = Arc::new(tokio::sync::Semaphore::new(0));
    let origin = crate::fetch::tests::Origin::start(vec![
        crate::fetch::tests::Canned::ok(&names("a", 200)).after(&first),
        crate::fetch::tests::Canned::ok(&names("a", 200)).after(&timer),
    ])
    .await;
    let text = format!(
        "{}{}{}",
        url_source("a", &origin, "/a"),
        path_source("b"),
        path_source("c")
    );
    let bench = Bench::new(&text, Some(origin.fetcher()));
    bench.list("b", &names("b", 200));
    bench.list("c", &names("b", 200));

    let refresher = Arc::clone(&bench.refresher);
    let run = tokio::spawn(async move { refresher.all().await });
    origin.arrivals(1).await;
    assert!(matches!(
        bench.refresher.one(&Bench::id("b"), None).await,
        Refreshed::Busy
    ));
    assert!(matches!(bench.refresher.all().await, RefreshedAll::Busy));
    assert!(bench.passing.try_hold().is_none());

    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    bench.queued(1).await;
    first.add_permits(1);
    let ran = tokio::time::timeout(Duration::from_secs(30), run)
        .await
        .expect("the run answered while the timer's fetch was held")
        .unwrap();
    assert_eq!(
        outcomes(&ran),
        [
            (String::from("a"), "ran"),
            (String::from("b"), "ran"),
            (String::from("c"), "ran"),
        ]
    );
    assert_eq!(attempt_of_run(&ran, "a").state, record::State::Read);
    assert_eq!(attempt_of_run(&ran, "b").duplicate_of, None);
    assert_eq!(attempt_of_run(&ran, "c").duplicate_of, Some(Bench::id("b")));
    assert_eq!(origin.requests().len(), 1, "the timer swept during the run");

    // And the timer has the pass next.
    origin.arrivals(2).await;
    timer.add_permits(1);
    drop(bench.passing.hold().await);
    sweeping.abort();
}

/// Each source of a run answers for itself: superseded, run under its new settings, removed.
///
/// The first run is held at its first source while a revision moves `a` to a new address,
/// moves `b` to a new address, drops `c` and adds `e`. The second run is held at `a` while a
/// revision drops it, which is removed rather than superseded.
#[tokio::test]
async fn each_source_of_a_run_gets_its_own_outcome() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let origin = crate::fetch::tests::Origin::start(vec![
        crate::fetch::tests::Canned::ok(&names("a", 200)).after(&gate),
        crate::fetch::tests::Canned::ok(&names("b", 200)),
        crate::fetch::tests::Canned::ok(&names("a", 200)).after(&gate),
        crate::fetch::tests::Canned::ok(&names("b", 200)),
    ])
    .await;
    let first = format!(
        "{}{}{}{}",
        url_source("a", &origin, "/a"),
        url_source("b", &origin, "/b-old"),
        path_source("c"),
        path_source("p"),
    );
    let bench = Bench::new(&first, Some(origin.fetcher()));
    bench.list("c", &names("c", 200));
    bench.list("e", &names("e", 200));
    // `p` has no file, so its pass fails, and the run goes on after it.

    let refresher = Arc::clone(&bench.refresher);
    let run = tokio::spawn(async move { refresher.all().await });
    origin.arrivals(1).await;
    let second = format!(
        "{}{}{}{}",
        url_source("a", &origin, "/a2"),
        url_source("b", &origin, "/b-new"),
        path_source("p"),
        path_source("e"),
    );
    bench.publish(&second);
    gate.add_permits(1);
    let ran = run.await.unwrap();
    assert_eq!(
        outcomes(&ran),
        [
            (String::from("a"), "superseded"),
            (String::from("b"), "ran"),
            (String::from("c"), "removed"),
            (String::from("p"), "ran"),
        ]
    );
    assert_eq!(attempt_of_run(&ran, "b").state, record::State::Read);
    assert_eq!(attempt_of_run(&ran, "p").state, record::State::Unreachable);
    let absent = attempt_of_run(&ran, "p")
        .unreachable
        .as_deref()
        .unwrap_or_default();
    assert!(
        absent.starts_with("revision ") && absent.ends_with(" holds no file at blocklists/p.txt"),
        "{absent}"
    );
    let targets: Vec<String> = origin
        .requests()
        .into_iter()
        .map(|seen| seen.target)
        .collect();
    assert_eq!(targets, ["/a", "/b-new"]);
    assert_eq!(bench.held.load().len(), 1, "only b serves");
    assert!(bench.reported.load().get(&Bench::id("a")).is_none());

    // A source that leaves during its own pass is removed, which is the control of `a` above.
    let refresher = Arc::clone(&bench.refresher);
    let run = tokio::spawn(async move { refresher.all().await });
    origin.arrivals(3).await;
    let third = format!(
        "{}{}{}",
        url_source("b", &origin, "/b-new"),
        path_source("p"),
        path_source("e"),
    );
    bench.publish(&third);
    gate.add_permits(1);
    let ran = run.await.unwrap();
    assert_eq!(
        outcomes(&ran),
        [
            (String::from("a"), "removed"),
            (String::from("b"), "ran"),
            (String::from("p"), "ran"),
            (String::from("e"), "ran"),
        ]
    );
}

/// A caller that goes away does not end the run, and the pass stays held until the run ends.
#[tokio::test]
async fn a_run_goes_on_when_its_caller_goes_away() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let origin = crate::fetch::tests::Origin::start(vec![
        crate::fetch::tests::Canned::ok(&names("a", 200)).after(&gate),
    ])
    .await;
    let text = format!("{}{}", url_source("a", &origin, "/a"), path_source("b"));
    let bench = Bench::new(&text, Some(origin.fetcher()));
    bench.list("b", &names("b", 200));

    let refresher = Arc::clone(&bench.refresher);
    let caller = tokio::spawn(async move { refresher.all().await });
    origin.arrivals(1).await;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    assert!(matches!(
        bench.refresher.one(&Bench::id("b"), None).await,
        Refreshed::Busy
    ));

    gate.add_permits(1);
    drop(bench.passing.hold().await);
    let records = bench.reported.load();
    assert!(records.get(&Bench::id("a")).is_some(), "the run read a");
    assert!(records.get(&Bench::id("b")).is_some(), "and went on to b");
    drop(records);
    assert!(matches!(
        bench.refresher.one(&Bench::id("b"), None).await,
        Refreshed::Ran(_)
    ));
}

/// A pass that panics ends the run with `Failed`, and a timer that waits for the pass gets it.
///
/// The timer is in the queue before the panic, and its fetch is how the test sees it sweep.
#[tokio::test]
async fn a_run_whose_pass_panics_answers_failed_and_frees_the_pass() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let origin = crate::fetch::tests::Origin::start(vec![
        crate::fetch::tests::Canned::ok(&names("a", 200)),
        crate::fetch::tests::Canned::ok(&names("a", 200)).after(&gate),
        crate::fetch::tests::Canned::ok(&names("a", 200)),
    ])
    .await;
    let text = format!("{}{}", url_source("a", &origin, "/a"), path_source("b"));
    let bench = Bench::new(&text, Some(origin.fetcher()));
    bench.list("b", &names("b", 200));

    // The control: the same run with no panic.
    assert_eq!(outcomes(&bench.refresher.all().await).len(), 2);

    bench.refresher.panic_at.set(Bench::id("b")).unwrap();
    let refresher = Arc::clone(&bench.refresher);
    let run = tokio::spawn(async move { refresher.all().await });
    origin.arrivals(2).await;
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    bench.queued(1).await;
    gate.add_permits(1);
    assert!(matches!(run.await.unwrap(), RefreshedAll::Failed));
    tokio::time::timeout(Duration::from_secs(30), origin.arrivals(3))
        .await
        .expect("the timer never had the pass after the panic");
    sweeping.abort();
}

/// A timer that waits for a refresh gets the pass when it ends, and sweeps the revision after it.
///
/// The timer is in the queue before the refresh ends, so a refresh asked for right after is
/// refused: the permit goes to the queue rather than to whoever asks next. And the sweep reads
/// the sources once it has the pass: it does not read `x`, which a revision dropped while it
/// waited, and it reads `y`, which that revision added.
#[tokio::test]
async fn a_timer_that_waits_for_a_run_sweeps_the_revision_after_it() {
    let first = Arc::new(tokio::sync::Semaphore::new(0));
    let timer = Arc::new(tokio::sync::Semaphore::new(0));
    let origin = crate::fetch::tests::Origin::start(vec![
        crate::fetch::tests::Canned::ok(&names("a", 200)).after(&first),
        crate::fetch::tests::Canned::ok(&names("a", 200)).after(&timer),
    ])
    .await;
    let before = format!(
        "{}{}",
        url_source("a", &origin, "/a"),
        url_source("x", &origin, "/x")
    );
    let bench = Bench::new(&before, Some(origin.fetcher()));
    bench.list("y", &names("y", 200));

    let refresher = Arc::clone(&bench.refresher);
    let run = tokio::spawn(async move { refresher.one(&Bench::id("a"), None).await });
    origin.arrivals(1).await;
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    bench.queued(1).await;
    let after = format!("{}{}", url_source("a", &origin, "/a"), path_source("y"));
    bench.publish(&after);
    first.add_permits(1);
    let ran = run.await.unwrap();
    assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
    assert!(matches!(
        bench.refresher.one(&Bench::id("a"), None).await,
        Refreshed::Busy
    ));
    assert!(matches!(bench.refresher.all().await, RefreshedAll::Busy));

    origin.arrivals(2).await;
    timer.add_permits(1);
    drop(bench.passing.hold().await);
    let targets: Vec<String> = origin
        .requests()
        .into_iter()
        .map(|seen| seen.target)
        .collect();
    assert_eq!(targets, ["/a", "/a"], "the timer read x");
    let records = bench.reported.load();
    assert!(
        records.get(&Bench::id("y")).is_some(),
        "the timer did not read y"
    );
    assert!(records.get(&Bench::id("x")).is_none());
    drop(records);
    assert_eq!(bench.held.load().len(), 2, "a and y serve");
    sweeping.abort();
}

/// An upload whose projection is late. One revision replaces the file of `a`
/// and adds `up` with its file, and the checkout keeps the old file of `a` and lacks the file of
/// `up`, as before the projection runs. The pass that the revision wakes serves the new names
/// of both, with no `unreachable`: it reads the generation, and the deadline of `a` stands for
/// its old file. Break: read the checkout, or leave `list_digest` out of the deadline.
#[tokio::test]
async fn an_upload_serves_the_file_of_its_revision_before_the_projection() {
    let bench = Bench::new(&path_source("a"), None);
    bench.list("a", &names("a", 200));
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    assert_eq!(bench.recorded("a").await.state, record::State::Read);
    assert!(!bench.blocks("a", "b7.example.com"));

    // The sweep waits while the revision lands and the checkout goes back.
    let held = bench.passing.hold().await.expect("the pass");
    let checkout = bench.manager.roots().config.path.clone();
    let text = format!("{}{}", path_source("a"), path_source("up"));
    let (newer, older) = ([names("a", 200), names("b", 20)].concat(), names("a", 200));
    revised(
        &bench.manager,
        &[
            ("blocking.toml", &text),
            ("blocklists/a.txt", std::str::from_utf8(&newer).unwrap()),
            (
                "blocklists/up.txt",
                std::str::from_utf8(&names("up", 200)).unwrap(),
            ),
        ],
    );
    std::fs::write(checkout.join("blocklists/a.txt"), &older).unwrap();
    std::fs::remove_file(checkout.join("blocklists/up.txt")).unwrap();
    drop(held);

    let up = bench.recorded("up").await;
    assert_eq!(up.state, record::State::Read, "{up:?}");
    assert!(bench.blocks("up", "up7.example.com"));
    assert_eq!(bench.recorded("a").await.state, record::State::Read);
    assert!(
        bench.blocks("a", "b7.example.com"),
        "the file of the revision did not serve"
    );
    sweeping.abort();
}

/// A hand edit of the checkout that no revision takes, as after the watcher refuses it, is not
/// served: a pass reads the file of the revision. Break: read the checkout.
#[tokio::test]
async fn a_hand_edit_that_no_revision_took_is_not_served() {
    let bench = Bench::new(&path_source("a"), None);
    bench.list("a", &names("a", 200));
    let checkout = bench.manager.roots().config.path.join("blocklists/a.txt");
    std::fs::write(&checkout, names("f", 200)).unwrap();
    let ran = bench.refresher.one(&Bench::id("a"), None).await;
    assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
    assert!(bench.blocks("a", "a7.example.com"));
    assert!(!bench.blocks("a", "f7.example.com"), "the hand edit served");
}

/// A pass held in the middle while a revision changes the list file alone:
/// it read the file of its revision, so it publishes nothing and writes no record, and its
/// caller hears that the configuration moved. The sweep holds to the same rule, which is one
/// function. Break: leave `list_digest` out of `names_as_read`.
#[tokio::test]
async fn a_pass_over_a_file_that_a_revision_replaced_publishes_nothing() {
    let bench = Bench::new(&path_source("a"), None);
    bench.list("a", &names("a", 200));
    let (entered, gate) = (
        Arc::new(tokio::sync::Semaphore::new(0)),
        Arc::new(tokio::sync::Semaphore::new(0)),
    );
    bench
        .refresher
        .wait_at(Bench::id("a"), Arc::clone(&entered), Arc::clone(&gate));
    let refresher = Arc::clone(&bench.refresher);
    let ran = tokio::spawn(async move { refresher.one(&Bench::id("a"), None).await });
    drop(entered.acquire().await.expect("the pass waits"));
    bench.list("a", &names("b", 200));
    gate.add_permits(1);
    let ran = ran.await.unwrap();
    assert!(matches!(ran, Refreshed::Superseded), "{ran:?}");
    assert!(
        bench.held.load().is_empty(),
        "the file of the revision before published"
    );
    assert!(bench.reported.load().get(&Bench::id("a")).is_none());

    // A later revision that keeps the file still names the source as the pass read it.
    let snapshot = bench.live.snapshot();
    let source = &snapshot.blocking.sources()[0];
    let limits = snapshot.blocking.limits_for(source);
    bench.publish(&format!("{}refresh_hours = 12\n", path_source("a")));
    assert!(names_as_read(&bench.live.snapshot(), source, limits));
    drop(snapshot);
}

/// A pass of the sweep held while a revision changes the list file alone: it reads the file of
/// its own revision, so it publishes nothing and writes no record, and the next sweep serves
/// the new file. Break: the guard of the sweep without `list_digest`.
#[tokio::test]
async fn a_sweep_over_a_file_that_a_revision_replaced_publishes_nothing() {
    let bench = Bench::new(&path_source("a"), None);
    bench.list("a", &names("a", 200));
    let (entered, gate) = (
        Arc::new(tokio::sync::Semaphore::new(0)),
        Arc::new(tokio::sync::Semaphore::new(0)),
    );
    let armed = (Bench::id("a"), Arc::clone(&entered), Arc::clone(&gate));
    bench.refresher.sweep_waits_at.set(armed).unwrap();
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    drop(entered.acquire().await.expect("the first sweep waits"));
    bench.list("a", &[names("a", 200), names("b", 20)].concat());
    gate.add_permits(1);

    // The next sweep at the hook: the pass of the first one is over.
    drop(entered.acquire().await.expect("the next sweep waits"));
    assert!(
        bench.held.load().is_empty(),
        "the file of the revision before published"
    );
    assert!(bench.reported.load().get(&Bench::id("a")).is_none());
    gate.add_permits(1);
    assert_eq!(bench.recorded("a").await.state, record::State::Read);
    assert!(bench.blocks("a", "b7.example.com"));
    sweeping.abort();
}

/// A list file of the revision past `max_source_bytes`, read whole: `TooLarge` with its exact
/// size, nothing served and no pair written. Break: answer `TooLargeToRead`,
/// or publish it.
#[tokio::test]
async fn a_list_file_past_the_bytes_of_its_source_is_refused_with_its_size() {
    let text = format!("{}max_source_bytes = 2048\n", path_source("a"));
    let bench = Bench::new(&text, None);
    let body = names("a", 200);
    bench.list("a", &body);
    let Refreshed::Ran(attempt) = bench.refresher.one(&Bench::id("a"), None).await else {
        panic!("the pass did not run");
    };
    assert_eq!(attempt.state, record::State::Refused);
    assert_eq!(
        attempt.problem,
        Some(gate::Refusal::TooLarge {
            bytes: body.len() as u64,
            limit: 2048,
        })
    );
    assert!(bench.held.load().is_empty());
    let state = &bench.manager.roots().state.path;
    let paths = store::Paths::of(state, &Bench::id("a"));
    assert!(
        !paths.artifact.exists() && !paths.body.exists(),
        "a pair was written"
    );
}

/// A list file of the running revision that does not read is a real error: the pass records
/// `unreachable` with it. Break: take every read error for a stale generation.
#[tokio::test]
async fn a_damaged_list_file_of_the_running_revision_is_unreachable() {
    let bench = Bench::new(&path_source("a"), None);
    bench.list("a", &names("a", 200));
    let revision = current(&bench.manager);
    let file = bench
        .manager
        .generations()
        .directory(Revision::new(revision))
        .join("blocklists/a.txt");
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, names("x", 200)).unwrap();
    let Refreshed::Ran(attempt) = bench.refresher.one(&Bench::id("a"), None).await else {
        panic!("the pass did not run");
    };
    assert_eq!(attempt.state, record::State::Unreachable);
    let why = attempt.unreachable.as_deref().unwrap_or_default();
    assert!(why.contains("does not read"), "{why}");
    assert!(bench.held.load().is_empty());
}

/// A refresh somebody asked for, held while a revision lands and the generation it read its
/// source under goes: it answers that the configuration moved, and writes no record. Break:
/// record the read error of a revision that no longer runs.
#[tokio::test]
async fn a_refresh_over_a_pruned_generation_is_superseded() {
    let bench = Bench::new(&path_source("a"), None);
    bench.list("a", &names("a", 200));
    let read = current(&bench.manager);
    let (entered, gate) = (
        Arc::new(tokio::sync::Semaphore::new(0)),
        Arc::new(tokio::sync::Semaphore::new(0)),
    );
    bench
        .refresher
        .wait_at(Bench::id("a"), Arc::clone(&entered), Arc::clone(&gate));
    let refresher = Arc::clone(&bench.refresher);
    let ran = tokio::spawn(async move { refresher.one(&Bench::id("a"), None).await });
    drop(entered.acquire().await.expect("the pass waits"));
    revised(&bench.manager, &[("other.txt", "x\n")]);
    std::fs::remove_dir_all(bench.manager.generations().directory(Revision::new(read))).unwrap();
    gate.add_permits(1);
    let ran = ran.await.unwrap();
    assert!(matches!(ran, Refreshed::Superseded), "{ran:?}");
    assert!(bench.reported.load().get(&Bench::id("a")).is_none());

    // And the next refresh reads the file of the revision that runs.
    let ran = bench.refresher.one(&Bench::id("a"), None).await;
    assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
    assert!(bench.blocks("a", "a7.example.com"));
}

/// A prune of the generation of a long sweep, with the digest of the source the same. The sweep
/// is held at `u`, a revision lands that keeps the file of `p`, and the generation of the sweep
/// goes. The pass over `p` writes no record and keeps no deadline, so the sweep of the revision
/// that runs reads `p` again at once. Break: record the read error whatever the revision, or
/// keep a deadline of the stale pass.
#[tokio::test]
async fn a_pass_over_a_pruned_generation_reads_again_under_the_revision_that_runs() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let origin = crate::fetch::tests::Origin::start(vec![
        crate::fetch::tests::Canned::ok(&names("u", 200)).after(&gate),
        crate::fetch::tests::Canned::ok(&names("u", 200)),
    ])
    .await;
    let text = format!("{}{}", url_source("u", &origin, "/u"), path_source("p"));
    let bench = Bench::new(&text, Some(origin.fetcher()));
    bench.list("p", &names("p", 200));
    let swept = current(&bench.manager);
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    origin.arrivals(1).await;

    // A revision that changes another file, and the prune of the generation of the sweep.
    let (later, blocking) = revised(&bench.manager, &[("other.txt", "x\n")]);
    assert_eq!(
        blocking.sources()[1].list_digest(),
        bench
            .manager
            .snapshot_of(Revision::new(swept))
            .unwrap()
            .blocking
            .sources()[1]
            .list_digest()
    );
    std::fs::remove_dir_all(bench.manager.generations().directory(Revision::new(swept))).unwrap();

    // Next in the queue of the pass, so the sweep after this one waits for the look below.
    let passing = Arc::clone(&bench.passing);
    let (looked, look) = (
        Arc::new(tokio::sync::Semaphore::new(0)),
        Arc::new(tokio::sync::Semaphore::new(0)),
    );
    let (seen, done) = (Arc::clone(&looked), Arc::clone(&look));
    let inspector = tokio::spawn(async move {
        let held = passing.hold().await;
        seen.add_permits(1);
        drop(done.acquire().await);
        drop(held);
    });
    bench.queued(1).await;
    gate.add_permits(1);
    drop(looked.acquire().await.expect("the look"));
    assert!(bench.reported.load().get(&Bench::id("u")).is_some());
    assert!(
        bench.reported.load().get(&Bench::id("p")).is_none(),
        "the stale pass wrote a record"
    );
    assert!(!bench.blocks("p", "p7.example.com"));
    look.add_permits(1);
    inspector.await.unwrap();

    let attempt = bench.recorded("p").await;
    assert_eq!(attempt.state, record::State::Read, "{attempt:?}");
    assert!(bench.blocks("p", "p7.example.com"));
    assert_eq!(current(&bench.manager), later);
    sweeping.abort();
}

/// A restart after a revision that changed the file, with a stored set of the old file: the old
/// set does not serve, and the first pass serves the new file. Break: serve the stored set at
/// the start, or read the old file in the pass.
#[tokio::test]
async fn a_restart_after_a_new_file_serves_the_new_file_and_not_the_stored_set() {
    let bench = Bench::new(&path_source("a"), None);
    bench.list("a", &names("a", 200));
    let ran = bench.refresher.one(&Bench::id("a"), None).await;
    assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
    assert!(!bench.blocks("a", "b7.example.com"));
    bench.list("a", &[names("a", 200), names("b", 20)].concat());

    // The restart: nothing serves, then the start loads, then the first sweep runs.
    let snapshot = bench.live.snapshot();
    let revision = snapshot.revision;
    let held = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    let loaded = load(&bench.manager, revision, &snapshot.blocking, &held).await;
    assert!(loaded.is_empty(), "the stored set of the old file served");
    assert!(held.load().is_empty());
    let restarted = Bench {
        held: Arc::clone(&held),
        reported: Arc::new(ArcSwap::from_pointee(record::Records::new())),
        ..bench
    };
    let refresher = Arc::new(Refresher::new(
        Arc::clone(&restarted.live),
        Arc::clone(&restarted.manager),
        None,
        Arc::clone(&restarted.held),
        Arc::clone(&restarted.reported),
        Arc::new(Passing::new()),
        Password::default(),
    ));
    let sweeping = tokio::spawn(keep_current(refresher, loaded));
    // The record of the pass before the restart is on disk, so the set itself says when the
    // first sweep served.
    let serving = async {
        while !restarted.blocks("a", "b7.example.com") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .expect("the first sweep did not serve the new file");
    sweeping.abort();
}

/// A deadline that is behind the clock gives no time, and one ahead of it gives the wall clock
/// now plus what is left, rounded up. Break: drop the check of the monotonic
/// clock in `NextReads::next_at`, or take the wall time from anything but the clock now.
#[test]
fn a_next_read_that_is_due_gives_no_time() {
    let blocking = settings::blocking::Blocking::validate(
        settings::raw::Blocking {
            source: Some(vec![settings::raw::Source {
                id: Some(String::from("ours")),
                url: Some(String::from("https://lists.example.com/one.txt")),
                ..settings::raw::Source::default()
            }]),
            ..settings::raw::Blocking::default()
        },
        std::path::Path::new("blocking.toml"),
    )
    .expect("a checked file");
    let source = &blocking.sources()[0];
    let at = |at: tokio::time::Instant| {
        let next = NextRead {
            at,
            inputs: source.inputs(),
            origin: source.origin().clone(),
            limits: blocking.limits_for(source),
            private: source.private(),
            list_digest: source.list_digest(),
            unread_in: None,
        };
        NextReads([(source.id().clone(), next)].into_iter().collect())
    };
    let now = tokio::time::Instant::now();
    assert_eq!(at(now).next_at(source, &blocking), None, "due now");
    let ahead = at(now + Duration::from_secs(3600));
    let before = unix_time();
    let shown = ahead.next_at(source, &blocking).expect("a time ahead");
    let after = unix_time();
    assert!(
        shown.value() > before + 3599 && shown.value() <= after + 3600,
        "{shown} from {before}..{after}"
    );
    // A fifth of a second left rounds up to the next second, never to the second now.
    let before = UnixSeconds::of(std::time::SystemTime::now());
    let soon = at(tokio::time::Instant::now() + Duration::from_millis(200));
    let shown = soon.next_at(source, &blocking).expect("a time ahead");
    assert!(shown > before, "{shown} is in the past of {before}");
    assert_eq!(NextReads::default().next_at(source, &blocking), None);
}

/// The address of a host that refuses the connection, and the socket that holds its port of
/// loopback: bound, and never listening, so each connect is refused. A listener dropped is no
/// such port: a child of another test can hold a copy of it until its `exec`, which takes the
/// connect. Keep the socket, under a name, while the source is read.
///
/// Linux refuses a connect to such a socket. Another system can drop the SYN instead, so one
/// connect here must be refused within a second, and the test fails at once where it is not.
fn refusing() -> (tokio::net::TcpSocket, String) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let address = socket.local_addr().unwrap();
    let connected = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1));
    assert!(
        connected
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionRefused),
        "a socket bound and never listening at {address} does not refuse a connect on this \
             system: {connected:?}"
    );
    (
        socket,
        format!("https://localhost:{}/list.txt", address.port()),
    )
}

/// `next_at` after the pass of `a`, while the sweep is held before `down`: the interval of the
/// record from the wall clock, a tenth longer at most by the jitter. Then `down`, whose host
/// refuses the connection, shows the half minute of the retry. Before the first pass there is
/// none. Break: publish no deadline as the sweep sets it, or give the retry
/// the interval.
#[tokio::test]
async fn the_next_read_is_the_deadline_of_the_sweep() {
    let origin = crate::fetch::tests::Origin::start(Vec::new()).await;
    let (_refusing, url) = refusing();
    let down = format!("[[source]]\nid = \"down\"\nurl = \"{url}\"\n");
    let text = format!("{}{down}", path_source("a"));
    let bench = Bench::new(&text, Some(origin.fetcher()));
    bench.list("a", &names("a", 200));
    assert_eq!(bench.next_at("a"), None, "a time before the first pass");
    let (entered, gate) = (
        Arc::new(tokio::sync::Semaphore::new(0)),
        Arc::new(tokio::sync::Semaphore::new(0)),
    );
    bench
        .refresher
        .sweep_waits_at(Bench::id("down"), Arc::clone(&entered), Arc::clone(&gate));
    let before = unix_time();
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));

    // The sweep is parked before `down`, so the only publish behind it is the one of `a`.
    drop(entered.acquire().await.expect("the sweep waits at down"));
    let after = unix_time();
    let read = bench.reported.load()[&Bench::id("a")].clone();
    assert_eq!(read.state, record::State::Read);
    let every = i64::from(read.interval_minutes.expect("an interval")) * 60;
    let at = bench
        .next_at("a")
        .expect("a next read while the sweep is parked");
    assert!(
        at >= before + every && at <= after + every + every / 10 + 1,
        "{at} for {every} s from {before}..{after}"
    );
    assert_eq!(bench.next_at("down"), None, "a time before its first pass");

    gate.add_permits(1);
    let before = unix_time();
    let unread = bench.recorded("down").await;
    let after = unix_time();
    assert_eq!(unread.state, record::State::Unreachable, "{unread:?}");
    let retry = i64::try_from(RETRY.as_secs()).unwrap();
    let again = bench.next_at("down").expect("a retry");
    assert!(
        again >= before + retry && again <= after + retry + retry / 10 + 1,
        "{again} for the retry from {before}..{after}"
    );
    sweeping.abort();
}

/// The bench of a list `list.invalid` behind a fake SOCKS5 proxy, with the `node.toml` of
/// `node` (its `{proxy}` the address of the proxy) and `password`: the origin over HTTPS, the
/// proxy, and the fixture of lookups and sockets, which knows no name.
async fn proxied_list(
    node: &str,
    password: crate::Password,
) -> (
    Bench,
    crate::fetch::tests::Origin,
    crate::fetch::tests::fakes::Proxy,
    Arc<crate::fetch::tests::fakes::Lookups>,
) {
    use crate::fetch::tests::fakes::{Act, Lookups, Proxy};
    let origin = crate::fetch::tests::Origin::start_named(
        "list.invalid",
        vec![crate::fetch::tests::Canned::ok(&names("a", 200))],
    )
    .await;
    let map = [("list.invalid", origin.address())];
    let proxy = Proxy::socks5(&map, Act::Tunnel, Some(("dns", "right"))).await;
    let fixture = Lookups::new(&[]);
    let text = format!(
        "[[source]]\nid = \"ours\"\nurl = \"{}\"\n",
        origin.url_at("list.invalid", "/l")
    );
    let node = node.replace("{proxy}", &proxy.address().to_string());
    let bench = Bench::with_node(
        &text,
        Some(origin.strict().with_net(fixture.net())),
        &node,
        password,
    );
    (bench, origin, proxy, fixture)
}

fn right() -> crate::Password {
    crate::Password::new(Some(outbound::Credential::Password(
        tadoru_core::Secret::new("right"),
    )))
}

/// A revision that goes in force while a pass reads the artifact of its source, after the
/// check of the sweep and before the fetch, stops the fetch at its admission: the pass of the
/// old revision fetches nothing, neither direct nor through a proxy, and the next pass goes
/// through the proxy that the new revision names. Break: fetch with no
/// check of the revision at the admission (the fixture is asked for the name, direct).
#[tokio::test]
async fn a_revision_during_the_read_of_the_artifact_stops_the_fetch() {
    use crate::fetch::tests::fakes::{Act, Lookups, Proxy};
    let origin = crate::fetch::tests::Origin::start_named(
        "list.invalid",
        vec![crate::fetch::tests::Canned::ok(&names("a", 200))],
    )
    .await;
    let map = [("list.invalid", origin.address())];
    let proxy = Proxy::socks5(&map, Act::Tunnel, None).await;
    let fixture = Lookups::new(&[]);
    let text = format!(
        "[[source]]\nid = \"overtaken\"\nurl = \"{}\"\n",
        origin.url_at("list.invalid", "/l")
    );
    let bench = Bench::with_node(
        &text,
        Some(origin.strict().with_net(fixture.net())),
        "",
        crate::Password::default(),
    );
    let id = Bench::id("overtaken");
    let manager = Arc::clone(&bench.manager);
    let node = format!("outbound_proxy = \"socks5://{}\"\n", proxy.address());
    AFTER_THE_ARTIFACT.lock().unwrap().push((
        id.clone(),
        Box::new(move || drop(revised(&manager, &[("node.toml", &node)]))),
    ));
    assert!(matches!(
        bench.refresher.one(&id, None).await,
        Refreshed::Superseded
    ));
    assert!(fixture.asked().is_empty(), "{:?}", fixture.asked());
    assert_eq!(proxy.sent().accepted, 0);
    assert!(matches!(
        bench.refresher.one(&id, None).await,
        Refreshed::Ran(_)
    ));
    assert_eq!(
        proxy.sent().connects,
        [format!("list.invalid:{}", origin.port())]
    );
    assert!(fixture.asked().is_empty(), "{:?}", fixture.asked());
}

/// Arm the hook after the artifact read of `id` to count the read, put a new revision in force,
/// and arm itself again: revisions that keep overtaking every pass.
fn churn(
    id: blocklist::SourceId,
    manager: Arc<config::ConfigManager>,
    reads: Arc<std::sync::atomic::AtomicUsize>,
) {
    let again = (id.clone(), Arc::clone(&manager), Arc::clone(&reads));
    AFTER_THE_ARTIFACT.lock().unwrap().push((
        id,
        Box::new(move || {
            let n = again.2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(revised(
                &again.1,
                &[("node.toml", &format!("# churn {n}\n"))],
            ));
            churn(again.0, again.1, again.2);
        }),
    ));
}

/// Revisions that keep overtaking the pass over a source: the sweep reads its artifact once,
/// the source waits the delay of a retry rather than being read again at each revision, no
/// download starts, and the sweep, which does not spin, ends within a deadline at its stop.
/// Break: give an overtaken source no deadline (it is read again at each
/// revision).
#[tokio::test]
async fn revisions_that_keep_overtaking_a_pass_do_not_spin_the_sweep() {
    let (_refusing, url) = refusing();
    let text = format!("[[source]]\nid = \"churned\"\nurl = \"{url}\"\n");
    let origin = crate::fetch::tests::Origin::start(Vec::new()).await;
    let bench = Bench::new(&text, Some(origin.fetcher()));
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    churn(
        Bench::id("churned"),
        Arc::clone(&bench.manager),
        Arc::clone(&reads),
    );
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        while reads.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the sweep read the artifact once");
    // A second of revisions, each of which wakes the sweep.
    for n in 0..20 {
        drop(revised(
            &bench.manager,
            &[("node.toml", &format!("# more {n}\n"))],
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        reads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the sweep read it again"
    );
    assert!(
        bench.next_at("churned").is_some(),
        "no deadline for the source"
    );
    sweeping.abort();
    let ended = tokio::time::timeout(Duration::from_secs(5), sweeping).await;
    assert!(ended.is_ok(), "the sweep did not end at its stop");
    AFTER_THE_ARTIFACT
        .lock()
        .unwrap()
        .retain(|(id, _)| *id != Bench::id("churned"));
}

/// A sweep that a revision overtakes ends at its next source and starts again under the new
/// snapshot: the sweep is held before its second source, `ours`, a revision adds the proxy,
/// and `ours` then goes through the proxy, by its name, and this machine looks up nothing.
/// Break: keep the way of the sweep for the
/// sources after a revision (`ours` goes direct, and the fixture is asked for its name).
#[tokio::test]
async fn a_sweep_that_a_revision_overtakes_starts_again_under_its_routes() {
    use crate::fetch::tests::fakes::{Act, Lookups, Proxy};
    let origin = crate::fetch::tests::Origin::start_named(
        "list.invalid",
        vec![crate::fetch::tests::Canned::ok(&names("a", 200))],
    )
    .await;
    let map = [("list.invalid", origin.address())];
    let proxy = Proxy::socks5(&map, Act::Tunnel, None).await;
    let fixture = Lookups::new(&[]);
    let text = format!(
        "{}[[source]]\nid = \"ours\"\nurl = \"{}\"\n",
        path_source("a"),
        origin.url_at("list.invalid", "/l")
    );
    let bench = Bench::with_node(
        &text,
        Some(origin.strict().with_net(fixture.net())),
        "",
        crate::Password::default(),
    );
    bench.list("a", &names("a", 200));
    let (entered, gate) = (
        Arc::new(tokio::sync::Semaphore::new(0)),
        Arc::new(tokio::sync::Semaphore::new(0)),
    );
    bench
        .refresher
        .sweep_waits_at(Bench::id("ours"), Arc::clone(&entered), Arc::clone(&gate));
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    let held = tokio::time::timeout(Duration::from_secs(10), entered.acquire())
        .await
        .expect("the sweep reached ours");
    drop(held.expect("the semaphore is open"));
    revised(
        &bench.manager,
        &[(
            "node.toml",
            &format!("outbound_proxy = \"socks5://{}\"\n", proxy.address()),
        )],
    );
    // The held sweep, and the one after it, which meets the same wait once more.
    gate.add_permits(2);
    let attempt = tokio::time::timeout(Duration::from_secs(10), bench.recorded("ours"))
        .await
        .expect("ours was read");
    assert_eq!(attempt.state, record::State::Read, "{attempt:?}");
    assert_eq!(
        proxy.sent().connects,
        [format!("list.invalid:{}", origin.port())]
    );
    assert!(fixture.asked().is_empty(), "{:?}", fixture.asked());
    sweeping.abort();
}

/// With a proxy in `node.toml` and the kinds of the defaults, a pass reads its list over HTTPS
/// through the proxy, which is asked for the name and port of the list with the stored
/// password, and this machine looks up nothing and opens no socket but the one to the proxy.
/// The routes are those of the revision of the pass, which the switch reads from its snapshot.
/// Break: build the way of
/// a pass with `Routes::direct()` (the fixture is asked for `list.invalid`, which it does not
/// know).
#[tokio::test]
async fn a_pass_takes_the_routes_of_its_revision_through_the_proxy() {
    let node = "outbound_proxy = \"socks5://{proxy}\"\noutbound_proxy_user = \"dns\"\n";
    let (bench, origin, proxy, fixture) = proxied_list(node, right()).await;
    let id = Bench::id("ours");
    assert!(matches!(
        bench.refresher.one(&id, None).await,
        Refreshed::Ran(_)
    ));
    assert_eq!(bench.recorded("ours").await.state, record::State::Read);
    assert!(bench.blocks("ours", "a7.example.com"));
    let sent = proxy.sent();
    assert!(sent.accepted >= 1, "the proxy was asked nothing");
    assert_eq!(sent.connects, [format!("list.invalid:{}", origin.port())]);
    assert_eq!(sent.logins, [(b"dns".to_vec(), b"right".to_vec())]);
    assert!(fixture.asked().is_empty(), "{:?}", fixture.asked());
    assert_eq!(fixture.opened(), [proxy.address()]);
}

/// A host of the bypass list goes direct, by the lookup of this machine, and the proxy is
/// asked nothing. It is the control of the counts of the fixture in the test above and the one
/// below: a direct fetch shows its lookup. Break: drop the bypass list from the routes.
#[tokio::test]
async fn a_host_of_the_bypass_list_goes_direct() {
    let node = "outbound_proxy = \"socks5://{proxy}\"\noutbound_proxy_bypass = [\"invalid\"]\n";
    let (bench, _origin, proxy, fixture) = proxied_list(node, right()).await;
    let id = Bench::id("ours");
    let _ = bench.refresher.one(&id, None).await;
    assert_eq!(proxy.sent().accepted, 0);
    assert_eq!(fixture.asked(), ["list.invalid"]);
}

/// A password that the kind cannot carry, 300 bytes under SOCKS5 with a user, or one that does
/// not read, and none under SOCKS5 with a user: each pass fails with the words of the proxy,
/// keeps nothing new, and goes nowhere: no socket, no lookup, and no connection of the proxy.
/// Break: fall back to a direct fetch, or read an unreadable password as none.
#[tokio::test]
async fn a_password_that_cannot_go_fails_each_pass_and_goes_nowhere() {
    let node = "outbound_proxy = \"socks5://{proxy}\"\noutbound_proxy_user = \"dns\"\n";
    for (password, words) in [
        (
            crate::Password::new(Some(outbound::Credential::Password(
                tadoru_core::Secret::new("a".repeat(300)),
            ))),
            "longer than SOCKS5 carries",
        ),
        (
            crate::Password::new(Some(outbound::Credential::Unreadable)),
            "unreadable",
        ),
        (crate::Password::new(None), "password"),
    ] {
        let (bench, _origin, proxy, fixture) = proxied_list(node, password).await;
        let id = Bench::id("ours");
        let _ = bench.refresher.one(&id, None).await;
        let attempt = bench.recorded("ours").await;
        assert_eq!(attempt.state, record::State::Unreachable, "{words}");
        let why = attempt.unreachable.clone().unwrap_or_default();
        assert!(why.contains(words), "{words}: {why}");
        assert_eq!(proxy.sent().accepted, 0, "{words}");
        assert!(fixture.asked().is_empty(), "{words}: {:?}", fixture.asked());
        assert!(
            fixture.opened().is_empty(),
            "{words}: {:?}",
            fixture.opened()
        );
    }
}

/// The upgrade to the rule of every hop: a source on a host of the house that was read
/// while it was `private` and then is not, as a source read by an older build is after the
/// upgrade, keeps serving its stored body, from memory and after a start, while each pass is
/// refused as `inside`. Such a pass waits the interval of the source rather than the half minute
/// of a host that is down, and the line of the log names no address. Marking it `private` again
/// makes it due at once. Break: retry it in half a minute, drop the content, leave `private` out
/// of the deadline, or log the text.
#[tokio::test]
async fn a_list_of_the_house_without_private_keeps_its_body_and_waits() {
    use crate::fetch::tests::fakes::Lookups;
    let origin = crate::fetch::tests::Origin::start_named(
        "lists.lan",
        vec![
            crate::fetch::tests::Canned::ok(&names("a", 200)),
            crate::fetch::tests::Canned::ok(&names("a", 200)),
        ],
    )
    .await;
    let fixture = Lookups::new(&[("lists.lan", std::net::IpAddr::from([127, 0, 0, 1]))]);
    let plain = format!(
        "[[source]]\nid = \"ours\"\nurl = \"{}\"\n",
        origin.url_at("lists.lan", "/l")
    );
    let marked = format!("{plain}private = true\n");
    let bench = Bench::new(&marked, Some(origin.strict().with_net(fixture.net())));
    let id = Bench::id("ours");
    assert!(matches!(
        bench.refresher.one(&id, None).await,
        Refreshed::Ran(_)
    ));
    assert_eq!(bench.recorded("ours").await.state, record::State::Read);
    assert!(bench.blocks("ours", "a7.example.com"));

    bench.publish(&plain);
    let (kept, logging) = crate::store::tests::logging();
    assert!(matches!(
        bench.refresher.one(&id, None).await,
        Refreshed::Ran(_)
    ));
    drop(logging);
    let logged = kept.text();
    assert!(logged.contains("was not read"), "{logged}");
    let attempt = bench.reported.load().get(&id).cloned().expect("a record");
    assert_eq!(attempt.state, record::State::Unreachable);
    assert_eq!(attempt.unreached, Some(record::Unreached::Inside));
    assert!(
        attempt
            .unreachable
            .as_deref()
            .is_some_and(|why| why.contains("127.0.0.1")),
        "{attempt:?}"
    );
    assert!(bench.blocks("ours", "a7.example.com"), "the content went");
    assert!(!logged.contains("127.0.0.1"), "{logged}");
    assert_eq!(
        fixture.opened(),
        [origin.address()],
        "the refused pass opened a socket"
    );

    // A start serves the stored body of the source while its refresh is refused.
    let fresh = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    let snapshot = bench.live.snapshot();
    load(
        &bench.manager,
        snapshot.revision,
        &snapshot.blocking,
        &fresh,
    )
    .await;
    assert!(
        fresh.load().sets().any(|set| set.id == id),
        "a start serves nothing for the source"
    );

    // The sweep waits the interval, not the half minute.
    let before = unix_time();
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    let waited = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(at) = bench.next_at("ours") {
                return at;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no deadline");
    let retry = i64::try_from(RETRY.as_secs()).unwrap();
    assert!(waited > before + retry * 10, "{waited} from {before}");
    // Marking it again makes it due at once, so the next read is no longer the one set.
    bench.publish(&marked);
    assert_eq!(
        bench.next_at("ours"),
        None,
        "the deadline stands for a change of private"
    );
    sweeping.abort();
}

/// A proxy that is down: the source keeps its body on disk and its set, its record names the
/// proxy and holds no byte of the credential, the sweep makes one attempt and sets the retry of
/// half a minute, with no socket before it and one when it is due, under a paused clock, and
/// nothing goes direct. Then a password cleared under a user: the pass opens no socket, and the
/// source keeps its body again. Break: fall back to a direct fetch, or drop the proxy from the
/// refusal.
#[tokio::test]
async fn a_proxy_that_is_down_keeps_the_body_and_names_the_proxy() {
    use crate::fetch::tests::fakes::{Act, Lookups, Proxy};
    let origin = crate::fetch::tests::Origin::start_named(
        "list.invalid",
        vec![crate::fetch::tests::Canned::ok(&names("a", 200))],
    )
    .await;
    let map = [("list.invalid", origin.address())];
    let mut proxy = Proxy::socks5(&map, Act::Tunnel, Some(("MARKERUSER", "MARKERPASS"))).await;
    let fixture = Lookups::new(&[]);
    let routes = tadoru_core::Routes::new(
        tadoru_core::Proxy::new(tadoru_core::ProxyKind::Socks5, proxy.address()),
        vec![tadoru_core::RequestKind::Blocklists],
        Vec::new(),
        Some(String::from("MARKERUSER")),
    )
    .unwrap();
    let password = crate::Password::new(Some(outbound::Credential::Password(
        tadoru_core::Secret::new("MARKERPASS"),
    )));
    let text = format!(
        "[[source]]\nid = \"ours\"\nurl = \"{}\"\n",
        origin.url_at("list.invalid", "/l")
    );
    let node = format!(
        "outbound_proxy = \"socks5://{}\"\noutbound_proxy_for = [\"blocklists\"]\n\
             outbound_proxy_user = \"MARKERUSER\"\n",
        proxy.address()
    );
    let bench = Bench::with_node(
        &text,
        Some(origin.strict().with_net(fixture.net())),
        &node,
        password.clone(),
    );
    assert_eq!(bench.live.snapshot().node.routes(), &routes);
    let id = Bench::id("ours");
    assert!(matches!(
        bench.refresher.one(&id, None).await,
        Refreshed::Ran(_)
    ));
    assert_eq!(bench.recorded("ours").await.state, record::State::Read);
    assert!(bench.blocks("ours", "a7.example.com"));
    let state = bench.manager.roots().state.path.clone();
    let body = crate::store::stored_with_body(&state, &id).and_then(|held| held.body);
    assert!(body.is_some(), "no body on disk");

    proxy.stop().await;
    // The proxy is down, and its sockets are refused with no IO, so the paused clock of the
    // sweep outruns nothing.
    fixture.refuse(proxy.address());
    let opened = fixture.opened().len();
    tokio::time::pause();
    let before = unix_time();
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    fixture.sockets(opened + 1, Duration::from_secs(10)).await;
    let failed = async {
        loop {
            if let Some(attempt) = bench.reported.load().get(&id)
                && attempt.state == record::State::Unreachable
            {
                return attempt.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let failed = tokio::time::timeout(Duration::from_secs(10), failed)
        .await
        .expect("no pass recorded the proxy that is down");
    let after = unix_time();
    let why = failed.unreachable.clone().unwrap_or_default();
    assert!(
        why.contains(&format!("through the proxy socks5://{}", proxy.address())),
        "{why}"
    );
    for marker in ["MARKERUSER", "MARKERPASS", "TUFSS0VSVVNFUjpNQVJLRVJQQVNT"] {
        assert!(!why.contains(marker), "{why}");
        assert!(!format!("{failed:?}").contains(marker), "{failed:?}");
    }
    let source = bench.live.snapshot().blocking.sources()[0].clone();
    for json in [false, true] {
        let logged = crate::store::tests::logged_as(json, || {
            say(
                &source,
                &Outcome::Unreachable(Unreached::Unconnected, why.clone()),
                &Warned::default(),
            )
        });
        // The kind alone: the proxy and the address are in the record, for an admin.
        assert!(!logged.contains("socks5://"), "{json}: {logged}");
        assert!(
            logged.contains(Unreached::Unconnected.coarse()),
            "{json}: {logged}"
        );
        assert!(!logged.contains("MARKER"), "{json}: {logged}");
    }
    let retry = i64::try_from(RETRY.as_secs()).unwrap();
    let again = bench.next_at("ours").expect("a retry");
    assert!(
        again >= before + retry && again <= after + retry + retry / 10 + 1,
        "{again} for the retry from {before}..{after}"
    );
    // One attempt of the pass, to the proxy alone, and none direct.
    assert_eq!(fixture.opened()[opened..], [proxy.address()]);
    assert!(fixture.asked().is_empty(), "{:?}", fixture.asked());

    // The sweep runs on under the paused clock: no socket before the retry is due, then one
    // when it is, half a minute later and a tenth of jitter at most.
    fixture.sockets(opened + 2, RETRY * 4).await;
    let at = fixture.opened_at();
    let waited = at[opened + 1] - at[opened];
    assert!(
        waited >= RETRY && waited <= RETRY + RETRY / 10 + Duration::from_secs(1),
        "the retry came after {waited:?}"
    );
    assert_eq!(
        fixture.opened()[opened..],
        [proxy.address(), proxy.address()]
    );
    // The sweep can hold the pass a moment after its record, so it ends before the pass below.
    sweeping.abort();
    let _ = sweeping.await;
    tokio::time::resume();
    assert_eq!(origin.requests().len(), 1);
    assert!(
        bench.blocks("ours", "a7.example.com"),
        "the set was dropped"
    );
    assert_eq!(
        crate::store::stored_with_body(&state, &id).and_then(|held| held.body),
        body,
        "the body on disk changed"
    );

    // A user with its password cleared: refused before any socket, and the body stays.
    password.set(None);
    let opened = fixture.opened().len();
    let Refreshed::Ran(attempt) = bench.refresher.one(&id, None).await else {
        panic!("the pass did not run");
    };
    assert_eq!(attempt.state, record::State::Unreachable);
    let why = attempt.unreachable.clone().unwrap_or_default();
    assert!(
        why.contains("the proxy needs a password, and none is set"),
        "{why}"
    );
    assert_eq!(
        fixture.opened().len(),
        opened,
        "a socket for a refused credential"
    );
    assert!(bench.blocks("ours", "a7.example.com"));
    assert_eq!(
        crate::store::stored_with_body(&state, &id).and_then(|held| held.body),
        body
    );
}

/// A revision that changes the list file or the place of a source hides its next read at once,
/// while the sweep is held on an earlier source and has not set a new deadline. A source that
/// the revision left as it was keeps its time, and the sweep after the hold sets the new ones.
/// Break: give the time without `stands_for` in `NextReads::next_at`.
#[tokio::test]
async fn a_change_of_a_source_hides_its_next_read_at_once() {
    let text: String = ["a", "b", "c", "d"].map(path_source).concat();
    let bench = Bench::new(&text, None);
    for id in ["a", "b", "c", "d"] {
        bench.list(id, &names(id, 200));
    }
    let (entered, gate) = (
        Arc::new(tokio::sync::Semaphore::new(0)),
        Arc::new(tokio::sync::Semaphore::new(1)),
    );
    let armed = (Bench::id("a"), Arc::clone(&entered), Arc::clone(&gate));
    bench.refresher.sweep_waits_at.set(armed).unwrap();
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    bench.recorded("d").await;
    assert!(bench.next_at("d").is_some(), "no next read of d");
    let kept = bench.deadline("d");
    for id in ["a", "b", "c"] {
        assert!(bench.next_at(id).is_some(), "no next read of {id}");
    }

    // The next sweep waits at `a`. The revision changes the file of `a` and of `b`, and moves
    // `c` to another file.
    let holding = gate.acquire().await.unwrap();
    let moved = text.replace("blocklists/c.txt", "blocklists/c2.txt");
    let (a, b, c) = (names("x", 200), names("y", 200), names("z", 200));
    let (a, b, c) = (
        String::from_utf8(a).unwrap(),
        String::from_utf8(b).unwrap(),
        String::from_utf8(c).unwrap(),
    );
    revised(
        &bench.manager,
        &[
            ("blocklists/a.txt", &a),
            ("blocklists/b.txt", &b),
            ("blocklists/c2.txt", &c),
            ("blocking.toml", &moved),
        ],
    );
    drop(entered.acquire_many(2).await.expect("the next sweep waits"));
    for id in ["a", "b", "c"] {
        assert_eq!(bench.next_at(id), None, "the old deadline of {id} shows");
    }
    assert!(
        bench.next_at("d").is_some(),
        "an unchanged source lost its time"
    );
    assert_eq!(bench.deadline("d"), kept, "an unchanged source moved");

    drop(holding);
    bench
        .until(|bench| ["a", "b", "c"].iter().all(|id| bench.next_at(id).is_some()))
        .await;
    sweeping.abort();
}

/// A refresh of one source and a refresh of every source move no deadline, so `next_at` stays
/// as the sweep set it. Break: publish a deadline from a pass somebody asked for.
#[tokio::test]
async fn a_refresh_somebody_asks_for_leaves_the_next_read() {
    let bench = Bench::new(&path_source("a"), None);
    bench.list("a", &names("a", 200));
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    bench.recorded("a").await;
    assert!(bench.next_at("a").is_some(), "no next read");
    let at = bench.deadline("a");
    let checked = bench.reported.load()[&Bench::id("a")].checked_at;

    // A second later, so the record of each refresh is a new one.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let ran = bench.refresher.one(&Bench::id("a"), None).await;
    assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
    assert_eq!(bench.deadline("a"), at, "a refresh of one source moved it");
    let ran = bench.refresher.all().await;
    assert_eq!(outcomes(&ran), [(String::from("a"), "ran")]);
    assert_eq!(
        bench.deadline("a"),
        at,
        "a refresh of every source moved it"
    );
    assert!(bench.next_at("a").is_some());
    assert!(bench.reported.load()[&Bench::id("a")].checked_at > checked);
    sweeping.abort();
}

/// The published map drops a source that the revision no longer names, as the sweep's own map
/// does. Break: publish nothing after the narrowing at the end of a sweep.
#[tokio::test]
async fn a_source_that_left_leaves_the_next_reads() {
    let text = format!("{}{}", path_source("a"), path_source("b"));
    let bench = Bench::new(&text, None);
    bench.list("a", &names("a", 200));
    bench.list("b", &names("b", 200));
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    bench.recorded("b").await;
    let held =
        |bench: &Bench, id: &str| bench.refresher.next_reads().0.contains_key(&Bench::id(id));
    assert!(held(&bench, "b"));
    bench.publish(&path_source("a"));
    bench.until(|bench| !held(bench, "b")).await;
    assert!(held(&bench, "a"));
    sweeping.abort();
}

/// A source `ours` that reads `blocklists/ours.txt` and keeps 75 percent of its rules, with a
/// refresher over a running manager.
struct Accepts {
    _dir: tempfile::TempDir,
    roots: Roots,
    live: Arc<Live>,
    manager: Arc<config::ConfigManager>,
    held: Arc<ArcSwap<Sources>>,
    reported: Arc<ArcSwap<record::Records>>,
    passing: Arc<Passing>,
    refresher: Arc<Refresher>,
}

/// The `blocking.toml` of [`Accepts`], with `extra` lines at its top.
fn accepting_file(extra: &str) -> String {
    format!(
        "{extra}min_rules = 1\n[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n\
             min_share_percent = 75\n"
    )
}

/// `count` names, one a line.
fn ours(count: usize) -> String {
    (0..count)
        .map(|at| format!("n{at}.example.com\n"))
        .collect()
}

fn accepts(first: usize) -> Accepts {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("config");
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    std::fs::write(root.join("blocklists/ours.txt"), ours(first)).unwrap();
    std::fs::write(root.join("blocking.toml"), accepting_file("")).unwrap();
    let decided = |at: std::path::PathBuf| config::Decided {
        path: at,
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided(root),
        state: decided(dir.path().join("state")),
        runtime: decided(dir.path().join("run")),
    };
    let (live, manager) = running(&roots);
    let held = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    let reported = Arc::new(ArcSwap::from_pointee(record::Records::new()));
    let passing = Arc::new(Passing::new());
    let refresher = Arc::new(Refresher::new(
        Arc::clone(&live),
        Arc::clone(&manager),
        None,
        Arc::clone(&held),
        Arc::clone(&reported),
        Arc::clone(&passing),
        Password::default(),
    ));
    Accepts {
        _dir: dir,
        roots,
        live,
        manager,
        held,
        reported,
        passing,
        refresher,
    }
}

impl Accepts {
    fn id(&self) -> blocklist::SourceId {
        blocklist::SourceId::new("ours").unwrap()
    }

    /// The rules that serve `ours` under the revision that runs, where a set serves.
    fn serving(&self) -> Option<usize> {
        let snapshot = self.live.snapshot();
        let source = snapshot.blocking.sources().first()?.clone();
        let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
        self.held.load().get(&key).map(|set| set.rules.len())
    }

    /// A revision whose list file is `count` names.
    fn list(&self, count: usize) -> u64 {
        revised(&self.manager, &[("blocklists/ours.txt", &ours(count))]).0
    }

    /// The rules of the set on disk, where one is there.
    fn on_disk(&self) -> Option<usize> {
        store::stored(&self.roots.state.path, &self.id()).map(|artifact| artifact.rules.len())
    }

    fn later() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(20)
    }
}

fn blake(text: &str) -> blocklist::Checksum {
    blocklist::Checksum::new(*blake3::hash(text.as_bytes()).as_bytes())
}

async fn bounded<T>(wait: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), wait)
        .await
        .expect("waited 30 seconds")
}

/// An accept pass before any pass of the timer publishes the list, with no refusal in the
/// record to look for.
#[tokio::test]
async fn an_accept_before_any_pass_of_the_timer_publishes_the_list() {
    let bench = accepts(40);
    let revision = Revision::new(current(&bench.manager));
    let Accepting::Started(pass) = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
        .await
    else {
        panic!("the guard was free");
    };
    let Refreshed::Ran(attempt) = bounded(pass.finished()).await else {
        panic!("the pass ran");
    };
    assert_eq!(attempt.state, record::State::Read, "{attempt:?}");
    assert_eq!(attempt.refused, None, "{attempt:?}");
    assert_eq!(bench.serving(), Some(40));
    assert_eq!(bench.on_disk(), Some(40));
}

/// After the timer refused an older body of the list, an accept of the new one publishes it and
/// clears the refusal of the record.
#[tokio::test]
async fn an_accept_after_the_refusal_of_an_older_body_publishes_the_new_one() {
    let bench = accepts(100);
    bounded(bench.refresher.one(&bench.id(), None)).await;
    assert_eq!(bench.serving(), Some(100));
    bench.list(30);
    let Refreshed::Ran(refused) = bounded(bench.refresher.one(&bench.id(), None)).await else {
        panic!("the pass ran");
    };
    assert_eq!(refused.refused, Some(blake(&ours(30))), "{refused:?}");
    let revision = Revision::new(bench.list(40));
    let Accepting::Started(pass) = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
        .await
    else {
        panic!("the guard was free");
    };
    let Refreshed::Ran(attempt) = bounded(pass.finished()).await else {
        panic!("the pass ran");
    };
    assert_eq!(attempt.refused, None, "{attempt:?}");
    assert_eq!(bench.serving(), Some(40));
}

/// A revision that moves during the accept pass, with the same list and the same settings of
/// the source, publishes nothing, writes no record, and leaves the pair on disk as it was.
/// After a restart, an ordinary pass over a list that keeps 75
/// percent of the list that was not accepted, and 30 percent of the one on disk, is refused.
#[tokio::test]
async fn a_revision_that_moves_during_an_accept_keeps_memory_and_disk_as_they_were() {
    let bench = accepts(100);
    bounded(bench.refresher.one(&bench.id(), None)).await;
    let revision = Revision::new(bench.list(40));
    let (entered, gate) = (
        Arc::new(tokio::sync::Semaphore::new(0)),
        Arc::new(tokio::sync::Semaphore::new(0)),
    );
    bench
        .refresher
        .wait_at(bench.id(), Arc::clone(&entered), Arc::clone(&gate));
    let before = bench.reported.load().get(&bench.id()).cloned();
    let Accepting::Started(pass) = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
        .await
    else {
        panic!("the guard was free");
    };
    bounded(entered.acquire()).await.unwrap().forget();
    revised(
        &bench.manager,
        &[("blocking.toml", &accepting_file("refresh_hours = 12\n"))],
    );
    gate.add_permits(1);
    assert!(matches!(
        bounded(pass.finished()).await,
        Refreshed::Superseded
    ));
    assert_eq!(bench.serving(), Some(100));
    assert_eq!(bench.on_disk(), Some(100), "the pair of the old list stays");
    assert_eq!(bench.reported.load().get(&bench.id()).cloned(), before);

    // A restart: nothing serves, and the pair on disk is the baseline of the next pass.
    let held = Arc::new(ArcSwap::from_pointee(Sources::empty()));
    let restarted = Arc::new(Refresher::new(
        Arc::clone(&bench.live),
        Arc::clone(&bench.manager),
        None,
        Arc::clone(&held),
        Arc::new(ArcSwap::from_pointee(record::Records::new())),
        Arc::new(Passing::new()),
        Password::default(),
    ));
    bench.list(30);
    let Refreshed::Ran(attempt) = bounded(restarted.one(&bench.id(), None)).await else {
        panic!("the pass ran");
    };
    assert_eq!(attempt.state, record::State::Refused, "{attempt:?}");
    assert_eq!(attempt.refused, Some(blake(&ours(30))), "{attempt:?}");
    assert!(held.load().is_empty());
}

/// A guard that a pass holds past the deadline starts nothing, and so does a free guard with a
/// deadline that passed. The control: a free guard with a deadline ahead starts the pass.
#[tokio::test]
async fn an_accept_with_no_guard_by_its_deadline_starts_nothing() {
    let bench = accepts(40);
    let revision = Revision::new(current(&bench.manager));
    let holding = bench.passing.try_hold().expect("the guard is free");
    let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
    let answer = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(40)), deadline)
        .await;
    assert!(matches!(answer, Accepting::NotStarted), "{answer:?}");
    assert!(tokio::time::Instant::now() >= deadline);
    // A task that the accept left waiting for the guard runs, and joins the queue, before the
    // guard goes.
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    drop(holding);
    assert!(
        bench.passing.try_hold().is_some(),
        "a wait that gave up holds no guard"
    );
    let past = tokio::time::Instant::now();
    let answer = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(40)), past)
        .await;
    assert!(matches!(answer, Accepting::NotStarted), "{answer:?}");
    assert_eq!(bench.serving(), None);
    assert!(bench.reported.load().get(&bench.id()).is_none());
    let Accepting::Started(pass) = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
        .await
    else {
        panic!("the guard was free");
    };
    assert!(matches!(bounded(pass.finished()).await, Refreshed::Ran(_)));
    assert_eq!(bench.serving(), Some(40));
}

/// A guard that comes free before the deadline, to a wait that runs again only after it, starts
/// nothing and gives the guard back: the wait with a timer takes the free guard, and the clock
/// read after it refuses.
#[tokio::test(start_paused = true)]
async fn a_guard_taken_after_the_deadline_starts_nothing() {
    let bench = accepts(40);
    let revision = Revision::new(current(&bench.manager));
    let holding = bench.passing.try_hold().expect("the guard is free");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let refresher = Arc::clone(&bench.refresher);
    let (id, checksum) = (bench.id(), blake(&ours(40)));
    let waiting = tokio::spawn(async move {
        refresher
            .accept_after(&id, revision, checksum, deadline)
            .await
    });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!waiting.is_finished(), "the accept waits for the guard");
    drop(holding);
    tokio::time::advance(Duration::from_secs(2)).await;
    let answer = waiting.await.unwrap();
    assert!(matches!(answer, Accepting::NotStarted), "{answer:?}");
    assert!(
        bench.passing.try_hold().is_some(),
        "the guard is free again"
    );
    assert_eq!(bench.serving(), None);
}

/// The pass of an accept runs on in its own task with the guard while its caller waits, and
/// publishes once it is let go. Nothing else passes meanwhile.
#[tokio::test]
async fn an_accept_pass_runs_on_with_its_guard_and_publishes() {
    let bench = accepts(40);
    let revision = Revision::new(current(&bench.manager));
    let (entered, gate) = (
        Arc::new(tokio::sync::Semaphore::new(0)),
        Arc::new(tokio::sync::Semaphore::new(0)),
    );
    bench
        .refresher
        .wait_at(bench.id(), Arc::clone(&entered), Arc::clone(&gate));
    let Accepting::Started(pass) = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
        .await
    else {
        panic!("the guard was free");
    };
    bounded(entered.acquire()).await.unwrap().forget();
    assert!(
        bench.passing.try_hold().is_none(),
        "the accept holds the guard"
    );
    assert!(matches!(
        bench.refresher.one(&bench.id(), None).await,
        Refreshed::Busy
    ));
    assert_eq!(bench.serving(), None);
    gate.add_permits(1);
    assert!(matches!(bounded(pass.finished()).await, Refreshed::Ran(_)));
    assert_eq!(bench.serving(), Some(40));
    assert!(
        bench.passing.try_hold().is_some(),
        "the guard is free again"
    );
}

/// The disk write of an accept runs off the runtime: with the write held, a timeout on the one
/// thread of the runtime still fires, and the pass publishes once the write is let go. A write
/// on the runtime thread blocks it for the 5 seconds of the hold, and the timeout then finds
/// the pass finished.
#[tokio::test]
async fn a_held_disk_write_of_an_accept_leaves_the_runtime_free() {
    let bench = accepts(40);
    let revision = Revision::new(current(&bench.manager));
    let (started, release) = hooks::hold_commit(&bench.roots.state.path);
    let Accepting::Started(pass) = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
        .await
    else {
        panic!("the guard was free");
    };
    let heard =
        tokio::task::spawn_blocking(move || started.recv_timeout(Duration::from_secs(10)).is_ok());
    assert!(bounded(heard).await.unwrap(), "the write started");
    let mut pass = Box::pin(pass.finished());
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut pass)
            .await
            .is_err(),
        "the pass waits for its write, and the timeout fires meanwhile"
    );
    assert_eq!(bench.serving(), Some(40), "the set serves before the write");
    assert!(
        bench.passing.try_hold().is_none(),
        "the write holds the guard"
    );
    release.send(()).unwrap();
    assert!(matches!(bounded(pass).await, Refreshed::Ran(_)));
    assert_eq!(bench.on_disk(), Some(40));
    assert!(bench.passing.try_hold().is_some());
}

/// A checksum that the file of the pinned revision does not hash to publishes nothing and
/// writes no record.
#[tokio::test]
async fn an_accept_of_another_checksum_is_superseded_with_no_record() {
    let bench = accepts(40);
    let revision = Revision::new(current(&bench.manager));
    let Accepting::Started(pass) = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(41)), Accepts::later())
        .await
    else {
        panic!("the guard was free");
    };
    assert!(matches!(
        bounded(pass.finished()).await,
        Refreshed::Superseded
    ));
    assert_eq!(bench.serving(), None);
    assert!(bench.reported.load().get(&bench.id()).is_none());
    assert_eq!(bench.on_disk(), None);
}

/// An accept pinned to a revision that no longer runs starts and publishes nothing.
#[tokio::test]
async fn an_accept_of_an_older_revision_is_superseded() {
    let bench = accepts(40);
    let revision = Revision::new(current(&bench.manager));
    bench.list(41);
    let Accepting::Started(pass) = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
        .await
    else {
        panic!("the guard was free");
    };
    assert!(matches!(
        bounded(pass.finished()).await,
        Refreshed::Superseded
    ));
    assert_eq!(bench.serving(), None);
}

/// An accept pass that panics answers `Failed`, and the guard is free again.
#[tokio::test]
async fn an_accept_pass_that_panics_gives_the_guard_back() {
    let bench = accepts(40);
    let revision = Revision::new(current(&bench.manager));
    bench.refresher.panic_at(bench.id());
    let Accepting::Started(pass) = bench
        .refresher
        .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
        .await
    else {
        panic!("the guard was free");
    };
    assert!(matches!(bounded(pass.finished()).await, Refreshed::Failed));
    bounded(async {
        while bench.passing.try_hold().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// The words of the warning of a list file that does not read.
const NO_FILE: &str = "the list file of a blocklist source did not read";

/// A sweep over source `id` of `bench`, until its record, and the published time of its next
/// read with the interval of that record, checked against the clock around the pass. The
/// interval is longer than the half minute of a host that did not answer. The sweep runs on,
/// waiting for its next deadline or a revision, and holds no guard of the passes meanwhile.
///
/// Held by signals, not by time: the sweep waits at
/// a gate in its pass over `id`, which holds the guard of the passes, and the test then waits
/// for that guard, which the sweep gives back once the pass has logged its line. Each wait ends
/// at ten seconds. Later passes of the sweep go through the gate, which stays open.
async fn swept_to_its_interval(
    bench: &Bench,
    id: &str,
) -> (record::Attempt, tokio::task::JoinHandle<()>) {
    let (entered, gate) = (
        Arc::new(tokio::sync::Semaphore::new(0)),
        Arc::new(tokio::sync::Semaphore::new(0)),
    );
    bench
        .refresher
        .sweep_waits_at(Bench::id(id), Arc::clone(&entered), Arc::clone(&gate));
    let before = unix_time();
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    let within = Duration::from_secs(10);
    drop(
        tokio::time::timeout(within, entered.acquire())
            .await
            .expect("the sweep came to the gate"),
    );
    gate.add_permits(1);
    drop(
        tokio::time::timeout(within, bench.passing.hold())
            .await
            .expect("the pass of the sweep ended")
            .expect("the guard of the passes"),
    );
    let after = unix_time();
    // The deadline is published before the record is written, and both before the guard goes.
    let unread = bench
        .reported
        .load()
        .get(&Bench::id(id))
        .cloned()
        .expect("the pass recorded the source");
    assert_eq!(unread.state, record::State::Unreachable, "{unread:?}");
    let every = i64::from(unread.interval_minutes.expect("an interval")) * 60;
    let retry = i64::try_from(RETRY.as_secs()).unwrap();
    assert!(every > retry, "{every}");
    let at = bench.next_at(id).expect("a next read");
    assert!(
        at >= before + every && at <= after + every + every / 10 + 1,
        "{at} for {every} s from {before}..{after}"
    );
    (unread, sweeping)
}

/// Two passes over source `id` that somebody asked for, each recorded.
async fn asked_twice(bench: &Bench, id: &str) {
    for _ in 0..2 {
        let ran = tokio::time::timeout(
            Duration::from_secs(10),
            bench.refresher.one(&Bench::id(id), None),
        )
        .await
        .expect("the pass ended");
        assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
    }
}

/// A list file that the revision does not hold is read again at the interval of the source, not
/// after the half minute, and the log says so once over three passes. A
/// revision that brings the file is read at once. Breaks: give `NoFile` the half minute, or warn
/// at each pass.
#[tokio::test]
async fn a_list_file_the_revision_lacks_waits_its_interval_and_warns_once() {
    let bench = Bench::new(&path_source("lacking"), None);
    let (kept, _logging) = crate::store::tests::logging();
    let (unread, sweeping) = swept_to_its_interval(&bench, "lacking").await;
    assert!(
        unread
            .unreachable
            .as_deref()
            .is_some_and(|error| error.contains("holds no file at blocklists/lacking.txt")),
        "{unread:?}"
    );
    asked_twice(&bench, "lacking").await;
    let text = kept.text();
    assert_eq!(text.matches(NO_FILE).count(), 1, "{text}");
    // A revision that brings the file wakes the sweep that waits for the interval, and the
    // source is due at once.
    bench.list("lacking", &names("lacking", 200));
    bench
        .until(|bench| {
            bench
                .reported
                .load()
                .get(&Bench::id("lacking"))
                .map(|a| a.state)
                == Some(record::State::Read)
        })
        .await;
    sweeping.abort();
}

/// A list file of the running generation that does not read as its record says waits the
/// interval of the source too, and warns once. Break: keep the half minute for
/// a file that did not read.
#[tokio::test]
async fn a_damaged_list_file_waits_its_interval_and_warns_once() {
    let bench = Bench::new(&path_source("damaged"), None);
    bench.list("damaged", &names("damaged", 200));
    let running = bench.live.revision();
    let file = bench
        .manager
        .generations()
        .directory(running)
        .join("blocklists/damaged.txt");
    let _ = std::fs::remove_file(&file);
    std::fs::write(&file, b"not the recorded bytes\n").unwrap();
    let (kept, _logging) = crate::store::tests::logging();
    let (unread, sweeping) = swept_to_its_interval(&bench, "damaged").await;
    assert!(
        unread
            .unreachable
            .as_deref()
            .is_some_and(|error| error.contains("does not read")),
        "{unread:?}"
    );
    asked_twice(&bench, "damaged").await;
    sweeping.abort();
    let text = kept.text();
    assert_eq!(text.matches(NO_FILE).count(), 1, "{text}");
}

/// The warning comes again only where its words change, or where the source did something else
/// in between. Break: forget nothing on another outcome.
#[tokio::test]
async fn the_warning_of_a_list_file_comes_again_only_after_a_change() {
    let bench = Bench::new(&path_source("words"), None);
    let snapshot = bench.live.snapshot();
    let source = snapshot.blocking.sources().first().unwrap().clone();
    let warned = Warned::default();
    let lacking = Outcome::NoFile(String::from(
        "revision 1 holds no file at blocklists/words.txt",
    ));
    let other = Outcome::NoFile(String::from(
        "revision 2 holds no file at blocklists/words.txt",
    ));
    let unchanged = Outcome::Unchanged {
        body: None,
        expires: None,
        fetched: None,
    };
    let warnings = |outcomes: &[&Outcome]| {
        crate::store::tests::logged_as(false, || {
            for outcome in outcomes {
                say(&source, outcome, &warned);
            }
        })
        .matches(NO_FILE)
        .count()
    };
    assert_eq!(warnings(&[&lacking, &lacking]), 1, "once for two passes");
    assert_eq!(warnings(&[&lacking]), 0, "said already");
    assert_eq!(warnings(&[&other]), 1, "other words");
    assert_eq!(
        warnings(&[&unchanged, &other]),
        1,
        "again after something else"
    );
}

/// A file of the generation that the system refuses to open, as for too many open files, is no
/// fact of the generation: the record is `unreachable`, and the next read is in half a minute.
/// Break: map every error of the read to `NoFile`.
#[cfg(unix)]
#[tokio::test]
async fn a_list_file_that_the_system_does_not_open_is_tried_again_in_half_a_minute() {
    use std::os::unix::fs::PermissionsExt as _;
    let bench = Bench::new(&path_source("closed"), None);
    bench.list("closed", &names("closed", 200));
    let file = bench
        .manager
        .generations()
        .directory(bench.live.revision())
        .join("blocklists/closed.txt");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&file).is_ok() {
        // A root that opens any file cannot see this case.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        return;
    }
    let before = unix_time();
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    let unread = bench.recorded("closed").await;
    let after = unix_time();
    bench.until(|bench| bench.next_at("closed").is_some()).await;
    sweeping.abort();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
    assert_eq!(unread.state, record::State::Unreachable, "{unread:?}");
    let retry = i64::try_from(RETRY.as_secs()).unwrap();
    let again = bench.next_at("closed").expect("a retry");
    assert!(
        again >= before + retry && again <= after + retry + retry / 10 + 1,
        "{again} for the retry from {before}..{after}"
    );
}

/// Which errors of a read of a list file are facts of the generation.
#[test]
fn only_a_fact_of_the_generation_is_lasting() {
    let file = std::path::Path::new("blocklists/x.txt");
    let invalid = |problem: &str| {
        config::CommandError::Invalid(settings::ConfigError::invalid(
            file,
            "configuration",
            problem,
        ))
    };
    assert!(lasting(&invalid("does not match what was recorded for it")));
    assert!(lasting(&invalid("is larger than 16777216 bytes")));
    assert!(!lasting(&invalid(
        "changed while it was read: it was moved, removed or replaced"
    )));
    let system = std::io::Error::from_raw_os_error(24);
    assert!(!lasting(&config::CommandError::Invalid(
        settings::ConfigError::unreadable(file, &system)
    )));
}

/// A damaged list file that a rollback mends with the same bytes is read at once, not at the
/// interval: the deadline after the damage stands for the damaged revision alone. Break: drop
/// the revision from the check of a deadline.
#[tokio::test]
async fn a_rollback_that_mends_a_damaged_file_is_read_at_once() {
    let bench = Bench::new(&path_source("mended"), None);
    bench.list("mended", &names("mended", 200));
    let healthy = bench.live.revision();
    bench.publish(&format!("# another revision\n{}", path_source("mended")));
    let damaged = bench.live.revision();
    assert_ne!(healthy, damaged);
    let file = bench
        .manager
        .generations()
        .directory(damaged)
        .join("blocklists/mended.txt");
    let _ = std::fs::remove_file(&file);
    std::fs::write(&file, b"not the recorded bytes\n").unwrap();
    let (unread, sweeping) = swept_to_its_interval(&bench, "mended").await;
    assert_eq!(unread.state, record::State::Unreachable, "{unread:?}");
    submitted(&bench.manager, config::Payload::Rollback { to: healthy });
    bench
        .until(|bench| {
            bench
                .reported
                .load()
                .get(&Bench::id("mended"))
                .map(|a| a.state)
                == Some(record::State::Read)
        })
        .await;
    sweeping.abort();
}

/// A source that leaves the configuration leaves no words of a warning, also where no other
/// source is due in that sweep.
#[tokio::test]
async fn a_source_that_leaves_is_forgotten_by_the_warnings() {
    let text = format!("{}{}", path_source("leaving"), path_source("staying"));
    let bench = Bench::new(&text, None);
    bench.list("staying", &names("staying", 200));
    let sweeping = tokio::spawn(keep_current(
        Arc::clone(&bench.refresher),
        std::collections::BTreeMap::new(),
    ));
    bench.recorded("leaving").await;
    bench.recorded("staying").await;
    let warned = |bench: &Bench| {
        bench
            .refresher
            .warned
            .0
            .lock()
            .unwrap()
            .contains_key(&Bench::id("leaving"))
    };
    bench.until(warned).await;
    bench.publish(&path_source("staying"));
    bench.until(|bench| !warned(bench)).await;
    sweeping.abort();
}

/// Each of the eight lines of the sweep that live in `refresh::sweep` keeps the target
/// `blocklist_sources::refresh`, the target of the module that held them, which a filter of the
/// log and an operator read. Each step is run with what makes it write its line: an overtaken
/// pass, a file of a revision that no longer runs, a deadline, a configuration that moved on, a
/// write that failed and one that did not finish, the files of a source that left, and a deletion
/// that did not finish. Break: drop `target: "blocklist_sources::refresh"` from any one of the
/// eight, and its line reads `blocklist_sources::refresh::sweep`.
#[tokio::test]
async fn the_lines_of_the_steps_of_the_sweep_have_the_target_of_refresh() {
    // A second subscriber that never goes, so the capture below decides each line it meets,
    // as `store::tests::logging` does.
    static BESIDE: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    BESIDE.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new()));
    let ended_task = || async {
        let task = tokio::spawn(std::future::pending::<()>());
        task.abort();
        task.await.expect_err("an aborted task")
    };
    let (unwritten, undeleted) = (ended_task().await, ended_task().await);

    let bench = Bench::new(&path_source("a"), None);
    let snapshot = bench.live.snapshot();
    let source = snapshot.blocking.sources()[0].clone();
    let limits = snapshot.blocking.limits_for(&source);
    let running = snapshot.revision;
    drop(snapshot);
    let next_reads = ArcSwap::from_pointee(NextReads::default());
    let warned = Warned::default();
    let mut due = sweep::Due::new();
    let kept = crate::store::tests::Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let overtaken = Err(Unread {
            why: NotTheFile::Overtaken { revision: running },
            lasting: false,
        });
        let settled = sweep::settled(
            &bench.live,
            running.value(),
            overtaken,
            &source,
            limits,
            &mut due,
            &next_reads,
        );
        assert!(settled.is_none());
        let unread = Err(Unread {
            why: NotTheFile::Absent {
                revision: running,
                path: PathBuf::from("blocklists/a.txt"),
            },
            lasting: true,
        });
        let settled = sweep::settled(
            &bench.live,
            running.value() + 1,
            unread,
            &source,
            limits,
            &mut due,
            &next_reads,
        );
        assert!(settled.is_none());
        let outcome = Outcome::NoFile(String::from("revision 1 holds no file"));
        let snapshot = bench.live.snapshot();
        sweep::scheduled(
            &source,
            &snapshot.blocking,
            &outcome,
            limits,
            running.value(),
            &mut due,
            &next_reads,
        );
        drop(snapshot);
        let moved = gate::Limits {
            rules: limits.rules + 1,
            ..limits
        };
        let current = sweep::made_current(
            &bench.live,
            &bench.held,
            &source,
            moved,
            &outcome,
            &mut None,
            &warned,
        );
        assert!(!current);
        sweep::said_written(Ok(Err(Problem::TooLarge { bytes: 2, limit: 1 })));
        sweep::said_written(Err(unwritten));
        sweep::forgotten(
            Ok(vec![Bench::id("left")]),
            &[],
            &mut due,
            &next_reads,
            &warned,
        );
        sweep::forgotten(Err(undeleted), &[], &mut due, &next_reads, &warned);
    });
    let log = kept.text();
    for line in [
        "DEBUG blocklist_sources::refresh: a revision went in force before the download of a list \
         started",
        "DEBUG blocklist_sources::refresh: a list file of a revision that no longer runs did not \
         read",
        "DEBUG blocklist_sources::refresh: when this blocklist source is read again",
        "DEBUG blocklist_sources::refresh: a source finished after the configuration moved on",
        " WARN blocklist_sources::refresh: the record of blocklist attempts was not written",
        " WARN blocklist_sources::refresh: writing the record of blocklist attempts did not finish",
        " INFO blocklist_sources::refresh: a blocklist source left the configuration",
        " WARN blocklist_sources::refresh: deleting the files of sources that left did not finish",
    ] {
        assert!(log.contains(line), "no line {line:?} in {log}");
    }
    assert!(!log.contains("blocklist_sources::refresh::sweep"), "{log}");
}
