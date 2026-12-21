use super::*;
use tadoru_core::Revision;

const DAY: u64 = 86_400;

/// 2026-09-29, in whole seconds, so a time reads back as it was written.
fn today() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_790_640_000)
}

fn built_in() -> Vec<AnchorKey> {
    resolver::ROOT_ANCHORS
        .iter()
        .filter_map(resolver::BuiltIn::key)
        .collect()
}

/// A key of no build, with the flags 257.
fn stranger(seed: u8) -> AnchorKey {
    AnchorKey::new(
        dns_proto::Algorithm::RSASHA256,
        vec![3, 1, 0, 1, seed, seed],
    )
}

fn file(root: &Path) -> String {
    std::fs::read_to_string(root.join(FILE)).unwrap()
}

/// A damaged file of the anchors is read as damaged by its line, never by a value of it, which
/// the warning of the start logs whole. Break: the message of the parser kept.
#[test]
fn a_damaged_anchor_file_names_its_line_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    std::fs::write(&path, "deleted = \"hunter2\"\n").unwrap();
    let damage = read(&path).unwrap_err();
    assert_eq!(damage, "line 1 does not read");
}

/// A first start writes the built-in keys, each Valid, and a second start reads them back.
/// Its first report trusts both, with no success, and turns stale three refresh intervals
/// after the start.
#[test]
fn a_first_start_writes_the_built_in_keys() {
    let root = tempfile::tempdir().unwrap();
    let opened = open(root.path(), today());
    assert!(!opened.damaged);
    let first = first_report(&opened);
    assert_eq!(first.trusted, [20326, 38696]);
    assert_eq!(first.last_success, None);
    assert_eq!(
        first.stale_at,
        today() + 3 * opened.tracker.refresh_after(today())
    );
    assert!(first.ok(today()));
    let tracker = opened.tracker;
    assert_eq!(tracker, Tracker::seeded(today()));
    let text = file(root.path());
    assert!(text.starts_with(HEADER), "{text}");
    assert_eq!(text.matches("state = \"valid\"").count(), 2, "{text}");
    assert!(text.contains("tag = 20326"), "{text}");
    assert!(text.contains("tag = 38696"), "{text}");
    assert!(text.contains("original_ttl = 172800"), "{text}");
    assert_eq!(open(root.path(), today()).tracker, tracker);
}

/// Every state writes and reads back as it was, with the times of the task.
#[test]
fn a_tracker_reads_back_as_it_was_written() {
    let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
    let tracker = Tracker::restore(
        vec![
            (first.clone(), KeyState::Valid),
            (second.clone(), KeyState::Missing),
            (
                stranger(1),
                KeyState::AddPend {
                    first_seen: today() - Duration::from_secs(3 * DAY),
                    hold_down: Duration::from_secs(30 * DAY),
                    credit: Duration::from_secs(3 * DAY),
                    introduced_by: vec![first, second],
                },
            ),
            (
                stranger(2),
                KeyState::Revoked {
                    absent_since: Some(today() - Duration::from_secs(DAY)),
                },
            ),
            (stranger(3), KeyState::Revoked { absent_since: None }),
            (stranger(4), KeyState::Removed),
        ],
        false,
        Some(today()),
        Ttl::new(172_800).unwrap(),
        Some(today() + Duration::from_secs(15 * DAY)),
    )
    .unwrap();
    let attempts = Attempts {
        last: Some(today()),
        next: Some(today() + Duration::from_secs(DAY)),
    };
    let text = write(&tracker, attempts);
    let file: Text = toml::from_str(&text).unwrap();
    assert_eq!(parse(file).unwrap(), (tracker, attempts), "{text}");
}

/// The file wins over the build: a built-in key the file holds as Revoked stays Revoked, and
/// the start writes nothing, because nothing changed.
#[test]
fn a_revocation_in_the_file_holds_against_the_build() {
    let root = tempfile::tempdir().unwrap();
    let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
    let tracker = Tracker::restore(
        vec![
            (first, KeyState::Revoked { absent_since: None }),
            (second, KeyState::Valid),
        ],
        false,
        None,
        Ttl::new(172_800).unwrap(),
        None,
    )
    .unwrap();
    let text = write(&tracker, Attempts::default());
    std::fs::write(root.path().join(FILE), &text).unwrap();
    assert_eq!(open(root.path(), today()).tracker, tracker);
    assert_eq!(file(root.path()), text);
    assert!(!root.path().join(DAMAGED).exists());
}

/// A file where each built-in key is revoked, with the trust point not deleted, trusts no key.
/// It is not damage: the start keeps it, and validation fails closed.
#[test]
fn a_file_that_trusts_no_key_is_kept() {
    let root = tempfile::tempdir().unwrap();
    let keys = built_in()
        .into_iter()
        .map(|key| (key, KeyState::Revoked { absent_since: None }))
        .collect();
    let tracker = Tracker::restore(keys, false, None, Ttl::new(172_800).unwrap(), None).unwrap();
    let text = write(&tracker, Attempts::default());
    std::fs::write(root.path().join(FILE), &text).unwrap();
    let opened = open(root.path(), today()).tracker;
    assert!(opened.trusted_keys().is_empty());
    assert!(!opened.is_deleted());
    assert_eq!(file(root.path()), text);
    assert!(!root.path().join(DAMAGED).exists());
}

/// An upgrade brings a key: a file written before the build knew a key gains it as Valid, and
/// the start writes the file again. The times the task wrote stay.
#[test]
fn a_start_adds_a_built_in_key_the_file_does_not_hold() {
    let root = tempfile::tempdir().unwrap();
    let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
    let older = Tracker::restore(
        vec![(first.clone(), KeyState::Valid)],
        false,
        None,
        Ttl::new(172_800).unwrap(),
        None,
    )
    .unwrap();
    let attempts = Attempts {
        last: Some(today()),
        next: None,
    };
    std::fs::write(root.path().join(FILE), write(&older, attempts)).unwrap();
    let tracker = open(root.path(), today()).tracker;
    assert_eq!(
        tracker.keys(),
        &[(first, KeyState::Valid), (second, KeyState::Valid)]
    );
    let file: Text = toml::from_str(&file(root.path())).unwrap();
    assert_eq!(parse(file).unwrap(), (tracker, attempts));
}

/// Each kind of damage sets the file aside, and the start goes on from the build and writes
/// a file that reads.
#[test]
fn a_damaged_file_is_set_aside() {
    let valid = write(&Tracker::seeded(today()), Attempts::default());
    let damaged = [
        "this is not toml [".to_owned(),
        valid.replace("tag = 20326", "tag = 20327"),
        valid.replace("\"257 3 8", "\"256 3 8"),
        valid.replace("\"257 3 8 AwEAAaz", "\"257 3 8 !!!"),
        valid.replace("original_ttl = 172800", "original_ttl = 4294967295"),
        valid.replace("state = \"valid\"", "state = \"trusted\""),
        format!("last_success = 2026-09-29T00:00:00\n{valid}"),
        // A deleted trust point that still has anchors is a state the tracker cannot reach.
        format!("deleted = true\n{valid}"),
    ];
    for text in damaged {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join(FILE), &text).unwrap();
        let opened = open(root.path(), today());
        assert_eq!(opened.tracker, Tracker::seeded(today()), "{text}");
        assert!(opened.damaged, "{text}");
        assert!(first_report(&opened).damaged, "{text}");
        assert_eq!(
            std::fs::read_to_string(root.path().join(DAMAGED)).unwrap(),
            text
        );
        assert_eq!(file(root.path()), valid, "{text}");
    }
}

/// A pending key that names an introducer that is not a trusted key of the file is damage, and
/// so is one with no hold-down.
#[test]
fn a_pending_key_with_a_wrong_introducer_is_damage() {
    let [first, second] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
    let pending = Tracker::restore(
        vec![
            (first.clone(), KeyState::Valid),
            (second, KeyState::Revoked { absent_since: None }),
            (
                stranger(1),
                KeyState::AddPend {
                    first_seen: today(),
                    hold_down: Duration::from_secs(30 * DAY),
                    credit: Duration::ZERO,
                    introduced_by: vec![first],
                },
            ),
        ],
        false,
        None,
        Ttl::new(172_800).unwrap(),
        None,
    )
    .unwrap();
    let text = write(&pending, Attempts::default());
    let read = |text: &str| parse(toml::from_str(text).unwrap());
    assert_eq!(read(&text).unwrap().0, pending);
    // Beside a good tag, so the list is not empty, which `Tracker::restore` refuses by itself.
    let revoked_introducer =
        text.replace("introduced_by = [20326]", "introduced_by = [20326, 38696]");
    assert!(read(&revoked_introducer).is_err(), "{revoked_introducer}");
    let unknown = text.replace("introduced_by = [20326]", "introduced_by = [20326, 1]");
    assert!(read(&unknown).is_err(), "{unknown}");
    let no_hold_down = text.replace("hold_down = 2592000\n", "");
    assert!(read(&no_hold_down).is_err(), "{no_hold_down}");
}

/// A link where the file is refused like any other damage, and the write replaces the link
/// rather than writing through it.
#[cfg(unix)]
#[test]
fn a_link_is_not_followed() {
    let root = tempfile::tempdir().unwrap();
    let elsewhere = root.path().join("elsewhere.toml");
    let valid = write(&Tracker::seeded(today()), Attempts::default());
    std::fs::write(&elsewhere, &valid).unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.path().join(FILE)).unwrap();
    assert_eq!(open(root.path(), today()).tracker, Tracker::seeded(today()));
    assert!(
        std::fs::symlink_metadata(root.path().join(DAMAGED))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        std::fs::symlink_metadata(root.path().join(FILE))
            .unwrap()
            .is_file()
    );
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), valid);
}

/// A file past the size bound is damage, and the start does not read all of it.
#[test]
fn a_file_past_the_bound_is_damage() {
    let root = tempfile::tempdir().unwrap();
    let text = format!(
        "{}# {}\n",
        write(&Tracker::seeded(today()), Attempts::default()),
        "x".repeat(usize::try_from(LIMIT).unwrap())
    );
    std::fs::write(root.path().join(FILE), &text).unwrap();
    assert_eq!(open(root.path(), today()).tracker, Tracker::seeded(today()));
    assert!(root.path().join(DAMAGED).exists());
}

/// A whole second near the clock of this machine, which the signatures of `Signed` hold at, so
/// a time reads back from the file as it was.
fn about_now() -> SystemTime {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// A tracker that trusts the key of `root` alone.
fn trusting(root: &resolver::testing::Signed) -> Tracker {
    Tracker::restore(
        vec![(AnchorKey::of(&root.dnskey), KeyState::Valid)],
        false,
        None,
        Ttl::new(172_800).unwrap(),
        None,
    )
    .unwrap()
}

fn set(records: Vec<dns_proto::Record<'static>>) -> RecordSet {
    let (keys, signatures) = records
        .into_iter()
        .partition(|record| record.record_type() == dns_proto::RecordType::DNSKEY);
    RecordSet::new(keys)
        .unwrap()
        .with_signatures(signatures)
        .unwrap()
}

fn task(path: PathBuf, tracker: Tracker) -> Task {
    Task {
        path,
        anchors: Arc::new(resolver::Anchors::new(tracker.anchors())),
        report: Arc::new(ArcSwap::from_pointee(report(
            &tracker,
            today(),
            None,
            false,
        ))),
        tracker,
        attempts: Attempts::default(),
        due: Instant::now(),
        validated: None,
        started: today(),
        damaged: false,
    }
}

/// The anchors the task put in force, where no change of them runs.
fn in_force(task: &Task) -> Option<Vec<u8>> {
    task.anchors.unchanged(resolver::TrustAnchors::to_bytes)
}

/// The first refresh after a start waits for the next attempt the file names, and one refresh
/// interval at the most. With no attempt named, or one in the past, it runs at once.
#[test]
fn the_first_refresh_waits_for_the_file() {
    let tracker = Tracker::seeded(today());
    let minute = Duration::from_secs(60);
    assert_eq!(first_wait(&tracker, None, today()), Duration::ZERO);
    assert_eq!(
        first_wait(&tracker, Some(today() - minute), today()),
        Duration::ZERO
    );
    assert_eq!(
        first_wait(&tracker, Some(today() + minute), today()),
        minute
    );
    let far = today() + Duration::from_secs(365 * DAY);
    assert_eq!(
        first_wait(&tracker, Some(far), today()),
        tracker.refresh_after(today()),
        "a file written under a clock far ahead"
    );
}

/// A set a trusted key signed moves the tracker, and the file says so. The next refresh is a
/// refresh interval away, the anchors stay, and nothing is flushed.
#[test]
fn a_validated_set_is_written_and_waits_one_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let mut task = task(dir.path().join(FILE), trusting(&root));
    let before = in_force(&task);
    let service = DnsService::new();
    let seen = service.flushes().seen();
    let (now, at) = (about_now(), Instant::now());
    task.settle(
        Some(&set(root.key_set())),
        now,
        at,
        Support::default(),
        &service,
    );
    let refresh = task.tracker.refresh_after(now);
    assert_eq!(task.tracker.last_success(), Some(now));
    assert_eq!(task.validated, Some(at));
    assert_eq!(task.due, at + refresh);
    let (read, attempts) = parse(toml::from_str(&file(dir.path())).unwrap()).unwrap();
    assert_eq!(read, task.tracker);
    assert_eq!(
        attempts,
        Attempts {
            last: Some(now),
            next: Some(now + refresh)
        }
    );
    assert_eq!(in_force(&task), before);
    assert!(!service.flushes().since(seen));
    let published = task.report.load();
    assert_eq!(published.trusted, task.tracker.anchors().tags());
    assert_eq!(published.last_success, Some(now));
    assert_eq!(published.stale_at, now + 3 * refresh);
    assert_eq!(published.problem, None);

    // The second set credits the monotonic time since the first.
    let later = at + Duration::from_secs(60);
    task.settle(
        Some(&set(root.key_set())),
        now,
        later,
        Support::default(),
        &service,
    );
    assert_eq!(task.validated, Some(later));
}

/// No set is a failed refresh: the file records the attempt, the tracker keeps its last
/// success, and the next refresh is a retry interval away.
#[test]
fn no_set_is_written_and_waits_one_retry() {
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let mut task = task(dir.path().join(FILE), trusting(&root));
    let (now, at) = (about_now(), Instant::now());
    task.settle(None, now, at, Support::default(), &DnsService::new());
    let retry = task.tracker.retry_after(now);
    assert_eq!(task.tracker.last_success(), None);
    assert_eq!(task.validated, None);
    assert_eq!(task.due, at + retry);
    assert_eq!(task.report.load().problem, Some(AnchorProblem::NoKeySet));
    let (_, attempts) = parse(toml::from_str(&file(dir.path())).unwrap()).unwrap();
    assert_eq!(
        attempts,
        Attempts {
            last: Some(now),
            next: Some(now + retry)
        }
    );
}

/// A key that revokes itself leaves the anchors. The file says so, the new anchors are in
/// force, the cache is flushed, and the change ends, so a snapshot can run again. A file that
/// cannot be written still leaves the new anchors in force.
#[test]
fn a_revocation_is_written_published_and_flushed() {
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let paths = [dir.path().join(FILE), dir.path().join("missing").join(FILE)];
    for path in paths {
        let mut task = task(path.clone(), trusting(&root));
        let service = DnsService::new();
        let seen = service.flushes().seen();
        task.settle(
            Some(&set(root.revoked_key_set())),
            about_now(),
            Instant::now(),
            Support::default(),
            &service,
        );
        assert!(task.tracker.is_deleted(), "the last anchor revoked itself");
        assert!(task.tracker.trusted_keys().is_empty());
        assert_eq!(
            in_force(&task),
            Some(task.tracker.anchors().to_bytes()),
            "{}",
            path.display()
        );
        assert!(service.flushes().since(seen));
        let published = task.report.load();
        assert!(published.deleted && published.trusted.is_empty());
        assert!(!published.ok(about_now()));
        assert_eq!(published.states.revoked, 1);
        if path.exists() {
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(text.contains("deleted = true"), "{text}");
            assert!(text.contains("state = \"revoked\""), "{text}");
        }
    }
}

/// A set that no trusted key signed is a failed refresh, and the report says why. The last
/// success stays where it was, so the report turns stale on the same day.
#[test]
fn an_unsigned_set_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let stranger = resolver::testing::Signed::around_now(".");
    let mut task = task(dir.path().join(FILE), trusting(&root));
    let before = task.report.load().stale_at;
    task.settle(
        Some(&set(stranger.key_set())),
        about_now(),
        Instant::now(),
        Support::default(),
        &DnsService::new(),
    );
    let published = task.report.load();
    assert_eq!(published.problem, Some(AnchorProblem::Unsigned));
    assert_eq!(published.stale_at, before);
    assert_eq!(published.trusted, [AnchorKey::of(&root.dnskey).tag()]);
}

/// A pending key is reported with the day it becomes trusted: the last success, plus the part
/// of its hold-down that the credit does not cover. Before any success, its first sight counts.
#[test]
fn a_pending_key_is_reported_with_its_day() {
    let [first, _] = <[AnchorKey; 2]>::try_from(built_in()).unwrap();
    let hold_down = Duration::from_secs(30 * DAY);
    let credit = Duration::from_secs(12 * DAY);
    let seen = today() - credit;
    let restore = |last_success| {
        Tracker::restore(
            vec![
                (first.clone(), KeyState::Valid),
                (
                    stranger(1),
                    KeyState::AddPend {
                        first_seen: seen,
                        hold_down,
                        credit,
                        introduced_by: vec![first.clone()],
                    },
                ),
            ],
            false,
            last_success,
            Ttl::new(172_800).unwrap(),
            None,
        )
        .unwrap()
    };
    let pending = |tracker: &Tracker| report(tracker, today(), None, false).pending;
    assert_eq!(
        report(&restore(None), today(), None, false).states,
        AnchorStates {
            pending: 1,
            valid: 1,
            ..AnchorStates::default()
        }
    );
    assert_eq!(
        pending(&restore(Some(today()))),
        [PendingAnchor {
            tag: stranger(1).tag(),
            trusted_from: today() + Duration::from_secs(18 * DAY),
        }]
    );
    assert_eq!(
        pending(&restore(None))[0].trusted_from,
        seen + Duration::from_secs(18 * DAY)
    );
}

/// A pending key that passes its hold-down joins the anchors. The new anchors are in force, the
/// change ends, and nothing is flushed, because the anchors trust more than before.
#[test]
fn a_key_past_its_hold_down_is_published_without_a_flush() {
    use dns_proto::{Algorithm, Class, DnskeyFlags, Name, RData, Record};
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let new = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ED25519,
        vec![7; 32],
    );
    let hold_down = Duration::from_secs(30 * DAY);
    let tracker = Tracker::restore(
        vec![
            (AnchorKey::of(&root.dnskey), KeyState::Valid),
            (
                AnchorKey::of(&new),
                KeyState::AddPend {
                    first_seen: about_now() - hold_down,
                    hold_down,
                    credit: hold_down - Duration::from_secs(60),
                    introduced_by: vec![AnchorKey::of(&root.dnskey)],
                },
            ),
        ],
        false,
        None,
        Ttl::new(172_800).unwrap(),
        None,
    )
    .unwrap();
    let mut task = task(dir.path().join(FILE), tracker);
    let before = in_force(&task);
    let at = Instant::now();
    task.validated = Some(at);
    let service = DnsService::new();
    let seen = service.flushes().seen();
    let key = |dnskey: &Dnskey<'static>| {
        Record::new(
            Name::root(),
            Class::IN,
            Ttl::new(3_600).unwrap(),
            RData::Dnskey(dnskey.clone()),
        )
    };
    let records = root.sign(vec![key(&root.dnskey), key(&new)]);
    task.settle(
        Some(&set(records)),
        about_now(),
        at + Duration::from_secs(3_600),
        Support::default(),
        &service,
    );
    assert!(task.tracker.anchors().trusts(&new));
    assert_ne!(in_force(&task), before);
    assert_eq!(in_force(&task), Some(task.tracker.anchors().to_bytes()));
    assert!(!service.flushes().since(seen));
}

/// An upstream that answers every question with `records`, as the root answers its DNSKEY
/// question.
async fn root_upstream(records: Vec<dns_proto::Record<'static>>) -> std::net::SocketAddr {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((read, from)) = socket.recv_from(&mut buffer).await {
            let Ok(query) = dns_proto::Message::parse(&buffer[..read]) else {
                continue;
            };
            let mut reply = dns_proto::Message::response_to(&query, 1232).into_owned();
            reply.answers = records.clone();
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    local
}

/// A service that validates with the key of `root`, and forwards to a [`root_upstream`] that
/// answers with `records`. `DnsService::root_keys` asks only where validation is on.
async fn root_service(
    root: &resolver::testing::Signed,
    records: Vec<dns_proto::Record<'static>>,
) -> DnsService {
    let upstream = root_upstream(records).await;
    let clock = ClockGate::new(UNIX_EPOCH, Instant::now(), Duration::ZERO);
    clock.witness();
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            forwarding: pipeline::Forwarding::to(vec![pipeline::Upstream::udp([upstream])]),
            dnssec: Some(Arc::new(resolver::Validator {
                anchors: Arc::new(resolver::Anchors::new(root.anchor())),
                chain: Arc::default(),
                clock: Arc::new(clock),
                grace_names: Vec::new(),
                negative: Arc::default(),
                support: Support::default(),
                failure_ttl: Duration::from_secs(60),
                aggressive: true,
            })),
            ..pipeline::Settings::default()
        },
    );
    service
}

/// A published revision of `server.toml` as `text` gives it.
fn revision(revision: u64, text: &str) -> settings::Snapshot {
    let raw: settings::raw::Server = toml::from_str(text).unwrap();
    settings::Snapshot::new(
        Revision::new(revision),
        settings::Node::default(),
        settings::Server::validate(raw, Path::new("server.toml")).unwrap(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )
}

/// The attempts as the file keeps them, in whole seconds. `refresh` reads the wall clock itself,
/// so its times hold the part of a second that the file drops.
fn whole(attempts: Attempts) -> Attempts {
    let whole = |time: Option<SystemTime>| {
        time.map(|time| {
            let seconds = time.duration_since(UNIX_EPOCH).unwrap().as_secs();
            UNIX_EPOCH + Duration::from_secs(seconds)
        })
    };
    Attempts {
        last: whole(attempts.last),
        next: whole(attempts.next),
    }
}

/// A fetch that brings no set back is a failed refresh. `refresh` settles it: the file records
/// the attempt, the report names the problem, and the next try is a retry interval away.
#[tokio::test]
async fn a_refresh_with_no_set_waits_one_retry() {
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let service = root_service(&root, Vec::new()).await;
    assert_eq!(service.root_keys().await, RootKeys::Failed);
    let start = Instant::now();
    let task = task(dir.path().join(FILE), trusting(&root));
    let task = refresh(task, &service, &settings::Live::new(revision(1, ""))).await;
    let retry = task.tracker.retry_after(SystemTime::now());
    assert!(task.due >= start + retry && task.due <= Instant::now() + retry);
    assert_eq!(task.validated, None);
    assert_eq!(task.tracker.last_success(), None);
    assert!(task.attempts.last.is_some());
    let (_, attempts) = parse(toml::from_str(&file(dir.path())).unwrap()).unwrap();
    assert_eq!(attempts, whole(task.attempts));
    assert_eq!(task.report.load().problem, Some(AnchorProblem::NoKeySet));
}

/// The key set of `root` with the TTL of the real root, two days. Its signature ends in a day,
/// so a refresh interval is 12 hours and a retry interval is 2.4 hours. With the one hour TTL
/// of `Signed::key_set`, both are the floor of one hour, and a test cannot tell them apart.
fn long_key_set(root: &resolver::testing::Signed) -> Vec<dns_proto::Record<'static>> {
    root.sign(vec![dns_proto::Record::new(
        dns_proto::Name::root(),
        dns_proto::Class::IN,
        Ttl::new(172_800).unwrap(),
        dns_proto::RData::Dnskey(root.dnskey.clone()),
    )])
}

/// A set that a trusted key signed settles through `refresh`: the tracker records the success,
/// the file says so, and the next refresh is a refresh interval away.
#[tokio::test]
async fn a_refresh_with_a_validated_set_waits_one_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let service = root_service(&root, long_key_set(&root)).await;
    let start = Instant::now();
    let task = task(dir.path().join(FILE), trusting(&root));
    let task = refresh(task, &service, &settings::Live::new(revision(1, ""))).await;
    let now = SystemTime::now();
    let refresh = task.tracker.refresh_after(now);
    assert_ne!(
        refresh,
        task.tracker.retry_after(now),
        "the two intervals differ"
    );
    assert!(task.due >= start + refresh && task.due <= Instant::now() + refresh);
    assert!(task.validated.is_some());
    assert!(task.tracker.last_success().is_some());
    let (read, attempts) = parse(toml::from_str(&file(dir.path())).unwrap()).unwrap();
    assert_eq!(read.keys(), task.tracker.keys());
    assert_eq!(
        read.last_success(),
        whole(task.attempts).last,
        "the success is the attempt"
    );
    assert_eq!(attempts, whole(task.attempts));
    let published = task.report.load();
    assert_eq!(published.problem, None);
    assert_eq!(published.last_success, task.tracker.last_success());
}

/// A `settle` that panics leaves the task as it was before the refresh, whatever it changed
/// first, and the next try is a retry interval away.
#[tokio::test]
async fn a_settle_that_panics_keeps_the_task() {
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let before = task(dir.path().join(FILE), trusting(&root));
    let start = Instant::now();
    let task = blocking(before.clone(), |task| {
        task.tracker = Tracker::seeded(today());
        task.validated = Some(Instant::now());
        task.attempts.last = Some(today());
        panic!("a settle that panics");
    })
    .await;
    assert_eq!(task.tracker, before.tracker);
    assert_eq!(task.validated, None);
    assert_eq!(task.attempts, Attempts::default());
    let retry = task.tracker.retry_after(SystemTime::now());
    assert!(task.due >= start + retry && task.due <= Instant::now() + retry);
    assert!(!dir.path().join(FILE).exists());
}

/// Start `watch` on a tracker that trusts `root`, with its file in `dir`. The report it
/// publishes comes back.
fn watching(
    dir: &Path,
    root: &resolver::testing::Signed,
    service: DnsService,
    live: &Arc<settings::Live>,
    clock: &Arc<ClockGate>,
) -> Arc<ArcSwap<AnchorReport>> {
    let opened = Opened {
        tracker: trusting(root),
        attempts: Attempts::default(),
        started: today(),
        damaged: false,
    };
    let report = Arc::new(ArcSwap::from_pointee(first_report(&opened)));
    let anchors = Arc::new(resolver::Anchors::new(opened.tracker.anchors()));
    watch(
        dir,
        opened,
        Arc::clone(&report),
        anchors,
        service,
        Arc::clone(live),
        Arc::clone(clock),
    );
    report
}

/// How long a test waits to see that the task did not ask.
const QUIET: Duration = Duration::from_millis(300);

/// Wait for the task to publish a report after `before`. It publishes after each fetch,
/// whatever came back, and after it wrote the file. The bound is far past what the test waits
/// for, so a slow machine does not fail it.
async fn published(
    report: &ArcSwap<AnchorReport>,
    before: &Arc<AnchorReport>,
    what: &str,
) -> Arc<AnchorReport> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let now = report.load_full();
        if !Arc::ptr_eq(&now, before) {
            return now;
        }
        assert!(Instant::now() < deadline, "no refresh {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The loop of `watch` under a clock the gate trusts. It asks nothing while validation is off,
/// and a revision that turns it on wakes it. After the refresh, a new revision does not make it
/// ask again before the refresh interval ends.
#[tokio::test]
async fn the_task_asks_once_validation_is_on() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let root = resolver::testing::Signed::around_now(".");
    let service = root_service(&root, long_key_set(&root)).await;
    let live = Arc::new(settings::Live::new(revision(
        1,
        "dnssec_validation = false\n",
    )));
    let clock = Arc::new(ClockGate::new(UNIX_EPOCH, Instant::now(), Duration::ZERO));
    assert!(!clock.clock(SystemTime::now(), Instant::now()).grace());
    let report = watching(dir.path(), &root, service, &live, &clock);
    let first = report.load_full();
    tokio::time::sleep(QUIET).await;
    assert!(!path.exists(), "validation is off");

    live.publish(revision(2, "dnssec_validation = true\n"));
    let refreshed = published(&report, &first, "after validation turned on").await;
    assert_eq!(refreshed.problem, None);
    assert!(refreshed.last_success.is_some());
    assert!(path.exists());

    // Each refresh publishes a new report, and a second one in the same second writes the same
    // file, so the report is what tells them apart.
    live.publish(revision(3, "dnssec_validation = true\n"));
    tokio::time::sleep(QUIET).await;
    assert!(
        Arc::ptr_eq(&report.load_full(), &refreshed),
        "the next refresh is 12 hours away"
    );
}

/// The loop of `watch` with validation on. It asks nothing while no time client set the clock,
/// and it reads the gate again each second, so a witness lets it ask.
#[tokio::test]
async fn the_task_asks_once_the_clock_is_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let root = resolver::testing::Signed::around_now(".");
    let service = root_service(&root, long_key_set(&root)).await;
    let live = Arc::new(settings::Live::new(revision(
        1,
        "dnssec_validation = true\n",
    )));
    let clock = Arc::new(ClockGate::new(
        UNIX_EPOCH,
        Instant::now(),
        Duration::from_secs(3_600),
    ));
    let report = watching(dir.path(), &root, service, &live, &clock);
    let first = report.load_full();
    tokio::time::sleep(QUIET).await;
    assert!(!path.exists(), "no time client set the clock");

    let witnessed = Instant::now();
    clock.witness();
    let refreshed = published(&report, &first, "after the witness").await;
    assert!(
        witnessed.elapsed() < UNTRUSTED * 3,
        "the task reads the gate each second"
    );
    assert_eq!(refreshed.problem, None);
    assert!(path.exists());
}

/// The rollover simulation of the task. A service forwards to an upstream that serves the root
/// keys K1 and K2, signed by K1. The task fetches and settles once a day, and the server stops
/// on day 15 of the hold-down of K2. The start reads the file back, and the hold-down goes on
/// where it stopped: K2 is trusted 15 days later, not 30.
///
/// The days pass on the monotonic clock, which `Task::settle` takes as an argument. The wall
/// clock moves by minutes, so the signatures of `Signed` hold. `refresh` reads both clocks
/// itself, so the test runs its two halves: `DnsService::root_keys`, then `Task::settle`.
///
/// The first process starts from `trusting`, not from `open`, so the file holds no built-in
/// key. The `open` of the restart adds KSK-2017 and KSK-2024, and the fixture set leaves them
/// Missing. A real first start writes them at once, and they change nothing the hold-down waits
/// for.
#[tokio::test]
async fn a_restart_keeps_the_hold_down() {
    use dns_proto::{Algorithm, Class, DnskeyFlags, Name, RData, Record};
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let k2 = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ED25519,
        vec![7; 32],
    );
    let key = |dnskey: &Dnskey<'static>| {
        Record::new(
            Name::root(),
            Class::IN,
            Ttl::new(3_600).unwrap(),
            RData::Dnskey(dnskey.clone()),
        )
    };
    let service = root_service(&root, root.sign(vec![key(&root.dnskey), key(&k2)])).await;
    let seen = service.flushes().seen();
    let pending = |tracker: &Tracker| {
        tracker
            .keys()
            .iter()
            .find_map(|(tracked, state)| (*tracked == AnchorKey::of(&k2)).then_some(state.clone()))
    };
    let wall = about_now();
    let minute = Duration::from_secs(60);
    let day = Duration::from_secs(DAY);

    // One refresh a day, days 0 to 15 of the hold-down, on one monotonic clock.
    let mut running = task(dir.path().join(FILE), trusting(&root));
    let start = Instant::now();
    let mut last = wall;
    for days in 0..16 {
        let RootKeys::Fetched(set) = service.root_keys().await else {
            panic!("the root keys on day {days}")
        };
        last = wall + minute * days;
        running.settle(
            Some(&set),
            last,
            start + day * days,
            Support::default(),
            &service,
        );
    }
    let Some(KeyState::AddPend {
        first_seen, credit, ..
    }) = pending(&running.tracker)
    else {
        panic!("K2 waits out its hold-down")
    };
    assert_eq!(first_seen, wall);
    assert_eq!(credit, day * 15);

    // The restart: a new process, with the file and no monotonic time from before. It was down
    // for ten minutes, and that is what the first set after it credits.
    drop(running);
    let now = last + minute * 10;
    let Opened {
        tracker, attempts, ..
    } = open(dir.path(), now);
    let Some(KeyState::AddPend { credit, .. }) = pending(&tracker) else {
        panic!("K2 still waits after the restart")
    };
    assert_eq!(credit, day * 15, "the file kept the credit");
    assert_eq!(attempts.last, Some(last));
    let mut restarted = task(dir.path().join(FILE), tracker);
    restarted.attempts = attempts;
    let start = Instant::now();
    for days in 0..16 {
        assert!(
            !restarted.tracker.anchors().trusts(&k2),
            "K2 is trusted on day {days} after the restart"
        );
        let RootKeys::Fetched(set) = service.root_keys().await else {
            panic!("the root keys on day {days} after the restart")
        };
        restarted.settle(
            Some(&set),
            now + minute * days,
            start + day * days,
            Support::default(),
            &service,
        );
        if days == 0 {
            let Some(KeyState::AddPend { credit, .. }) = pending(&restarted.tracker) else {
                panic!("K2 still waits after the first set")
            };
            assert_eq!(
                credit,
                day * 15 + minute * 10,
                "the ten minutes it was down"
            );
        }
    }
    assert_eq!(pending(&restarted.tracker), Some(KeyState::Valid));
    assert_eq!(
        in_force(&restarted),
        Some(restarted.tracker.anchors().to_bytes())
    );
    let (read, _) = parse(toml::from_str(&file(dir.path())).unwrap()).unwrap();
    assert_eq!(read, restarted.tracker, "the file says K2 is trusted");
    assert!(
        !service.flushes().since(seen),
        "trust grew, so nothing was flushed"
    );
}

/// A fetch that does not start is not an attempt: no file, no change of the tracker, and the
/// next try is a retry interval away.
#[tokio::test]
async fn a_skipped_fetch_is_not_an_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let tracker = Tracker::seeded(today());
    let task = task(dir.path().join(FILE), tracker.clone());
    let start = Instant::now();
    let live = settings::Live::new(revision(1, ""));
    let task = refresh(task, &DnsService::new(), &live).await;
    assert_eq!(task.tracker, tracker);
    assert_eq!(task.attempts, Attempts::default());
    assert!(task.due >= start + Duration::from_secs(3_600));
    assert!(!dir.path().join(FILE).exists());
    let published = task.report.load();
    assert_eq!(published.problem, Some(AnchorProblem::Skipped));
    assert_eq!(published.trusted, tracker.anchors().tags());
}

/// A set whose planted signatures spend the crypto budget, beside the real ones of `root`.
fn spent(root: &resolver::testing::Signed) -> RecordSet {
    let at = u32::try_from(about_now().duration_since(UNIX_EPOCH).unwrap().as_secs()).unwrap();
    let tag = AnchorKey::of(&root.dnskey).tag();
    let mut records: Vec<dns_proto::Record<'static>> = (0u8..20)
        .map(|n| {
            dns_proto::Record::new(
                dns_proto::Name::root(),
                dns_proto::Class::IN,
                Ttl::new(172_800).unwrap(),
                dns_proto::RData::Rrsig(dns_proto::Rrsig::new(
                    dns_proto::RecordType::DNSKEY,
                    dns_proto::Algorithm::ED25519,
                    0,
                    172_800,
                    at + 86_400,
                    at - 86_400,
                    tag,
                    dns_proto::Name::root(),
                    vec![n; 64],
                )),
            )
        })
        .collect();
    records.extend(root.key_set());
    set(records)
}

/// Each refresh counts once under its outcome: a validated set, no set, an unsigned set, a
/// spent budget, and a fetch the resolver skipped.
///
/// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
/// thread and the runtime has to run inside it.
#[test]
fn each_refresh_counts_its_outcome() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let stranger = resolver::testing::Signed::around_now(".");
    let service = DnsService::new();
    metrics::with_local_recorder(&recorder, || {
        let mut task = task(dir.path().join(FILE), trusting(&root));
        for (fetched, problem) in [
            (Some(set(root.key_set())), None),
            (None, Some(AnchorProblem::NoKeySet)),
            (Some(set(stranger.key_set())), Some(AnchorProblem::Unsigned)),
            (Some(spent(&root)), Some(AnchorProblem::Budget)),
        ] {
            let support = Support::default();
            task.settle(
                fetched.as_ref(),
                about_now(),
                Instant::now(),
                support,
                &service,
            );
            assert_eq!(task.report.load().problem, problem);
        }
        let live = settings::Live::new(revision(1, ""));
        let task = runtime.block_on(refresh(task, &service, &live));
        assert_eq!(task.report.load().problem, Some(AnchorProblem::Skipped));
    });
    let text = handle.render();
    for outcome in ["validated", "failed", "unvalidated", "budget", "skipped"] {
        let line = format!("dns_trust_anchor_refreshes_total{{outcome=\"{outcome}\"}} 1\n");
        assert!(text.contains(&line), "{line} in {text}");
    }
}

/// The sampler reads the published report at each tick, so the gauge follows each state up
/// and down, and a state that holds no key reads 0. Each state holds a different count, so a
/// label on the wrong count fails.
#[test]
fn the_key_gauge_follows_the_published_report() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = resolver::testing::Signed::around_now(".");
    let task = task(dir.path().join(FILE), trusting(&root));
    let tick = Duration::from_millis(10);
    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            sample(Arc::clone(&task.report), tick);
            let revoked = KeyState::Revoked { absent_since: None };
            let mut keys = vec![
                (AnchorKey::of(&root.dnskey), revoked.clone()),
                (
                    stranger(1),
                    KeyState::AddPend {
                        first_seen: today(),
                        hold_down: Duration::from_secs(30 * DAY),
                        credit: Duration::ZERO,
                        introduced_by: vec![stranger(2)],
                    },
                ),
            ];
            let states = [
                (2..4, KeyState::Valid),
                (4..7, KeyState::Missing),
                (7..10, revoked),
                (10..15, KeyState::Removed),
            ];
            for (seeds, state) in states {
                keys.extend(seeds.map(|seed| (stranger(seed), state.clone())));
            }
            let revoked =
                Tracker::restore(keys, false, None, Ttl::new(172_800).unwrap(), None).unwrap();
            for (tracker, gauges) in [
                (trusting(&root), [0, 1, 0, 0, 0]),
                (revoked, [1, 2, 3, 4, 5]),
                (trusting(&root), [0, 1, 0, 0, 0]),
            ] {
                task.report
                    .store(Arc::new(report(&tracker, today(), None, false)));
                tokio::time::sleep(tick * 5).await;
                let text = handle.render();
                for (state, count) in ["pending", "valid", "missing", "revoked", "removed"]
                    .into_iter()
                    .zip(gauges)
                {
                    let line = format!("dns_trust_anchor_keys{{state=\"{state}\"}} {count}\n");
                    assert!(text.contains(&line), "{line} in {text}");
                }
            }
        });
    });
}

/// The file is private to the service account and its group, as the configuration is.
#[cfg(unix)]
#[test]
fn the_file_is_written_with_its_mode() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    open(root.path(), today());
    let mode = std::fs::metadata(root.path().join(FILE))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, MODE, "{mode:o}");
}
