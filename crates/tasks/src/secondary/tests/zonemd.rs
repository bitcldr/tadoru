//! The ZONEMD verification of a copy in a try: what a refused copy keeps, the AXFR after a refused
//! IXFR, the three values of `zonemd`, the check that verifies nothing, the full try of a revision,
//! a revision that lands between the verification and the lock, and the mark of each copy. Also a
//! try that started before a revision of `zonemd`, a zone turned off and on, a verification past
//! the time of its try, and a full try that finds only private pairs. Then what the verification
//! of a start tells the task: a copy that passes is checked by its serial, a stale mark gets a full
//! try, a doubted copy and a copy set aside are tried at once, and so is a copy whose value of
//! `zonemd` a revision changed before the first read of the task.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use config::Payload;
use dns_proto::RecordType;
use zone::copy::{CopyMark, CopyOutcome, CopyTransferKind, CopyVerification, VerificationOutcome};
use zone::zonemd::{HashAlgorithm, Scheme};

use super::primary::{Digest, Ixfr, Primary, Served};
use super::{
    NOW, Running, TRY_LIMIT, boot, meta, meta_path, span, started, until_stopped, wall_start,
    zone_id,
};
use crate::aname::testing::Kept;

const TIMERS: (u32, u32, u32) = (300, 60, 7200);

/// What the primary serves for a zone at `serial` with the ZONEMD record `zonemd`.
fn zoned(serial: u32, zonemd: Digest) -> Served {
    Served {
        timers: TIMERS,
        zonemd,
        ..Served::at(serial)
    }
}

fn verified(algorithm: HashAlgorithm) -> CopyMark {
    CopyMark::Verified {
        scheme: Scheme::Simple,
        algorithm,
    }
}

impl Running {
    /// The serial and the mark of the copy of `apex` on the disk.
    fn on_disk(&self, apex: &str) -> (u32, Option<CopyMark>) {
        let apex_name = dns_proto::Name::from_text(apex).unwrap();
        let stored = zone_store::secondary_copies::read(
            &self.shared.state_root,
            &zone_id(apex),
            &apex_name,
            zone::copy::Signer::Taken,
        )
        .unwrap()
        .expect("a copy is on the disk");
        (stored.header().serial().value(), stored.header().mark())
    }

    /// The temporary files in the directory of `apex`.
    fn temporaries(&self, apex: &str) -> Vec<String> {
        let directory = self.copy_file(apex).parent().unwrap().to_owned();
        std::fs::read_dir(directory)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .filter(|name| name.ends_with(".tmp"))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The last verification of `apex` in the report.
    fn verification(&self, apex: &str) -> Option<CopyVerification> {
        self.tried(apex).verification
    }

    fn verifications(&self) -> usize {
        self.shared.hooks.verifications.load(Ordering::SeqCst)
    }

    /// The revisions that the task followed.
    fn follows(&self) -> usize {
        self.shared.hooks.follows.load(Ordering::SeqCst)
    }

    /// Wait, with the clock stopped, for the task to follow more than `follows` revisions.
    async fn followed(&self, follows: usize) {
        until_stopped("the follow of the revision", || self.follows() > follows).await;
    }

    /// A revision `name` that gives `apex` the `zone.toml` of `primaries` with `more`.
    fn revise_meta(&self, name: &str, apex: &str, primaries: &[std::net::SocketAddr], more: &str) {
        self.revise(
            name,
            Payload::ReplaceFile {
                path: meta_path(apex),
                content: meta(apex, primaries, more),
            },
        );
    }
}

/// A copy with a wrong digest keeps the copy before it: the zone serves serial 10 on, the disk
/// holds it with its mark, no temporary file stays, and the report names the refusal. The warning
/// comes once for two refusals of one reason, and again after a load. The control: the same serial
/// with a good digest loads. Break: a copy whose verification fails loads, the warning comes at
/// each try, or a load does not end the row.
#[tokio::test(start_paused = true)]
async fn a_copy_with_a_wrong_digest_keeps_the_old_copy() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
    let primary =
        Primary::new(&[("copy.test", zoned(10, Digest::Good(HashAlgorithm::Sha384)))]).await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(
        running.on_disk("copy.test"),
        (10, Some(verified(HashAlgorithm::Sha384)))
    );
    let first = running.verification("copy.test").unwrap();
    assert_eq!(first.outcome, VerificationOutcome::Verified);
    assert_eq!((first.serial.value(), first.pair), (10, Some((1, 1))));
    assert!(!first.dnssec);
    assert_eq!(first.detail, "the SHA-384 digest of 5 records matches");
    assert!(
        kept.text().contains("zonemd=\"verified sha384\""),
        "{}",
        kept.text()
    );

    primary.set("copy.test", |served| *served = zoned(11, Digest::Wrong));
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    let refused = format!(
        "{}: zonemd: digest, the SHA-384 digest of 5 records does not match",
        primary.address
    );
    assert!(detail.contains(&refused), "{detail}");
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(
        running.on_disk("copy.test"),
        (10, Some(verified(HashAlgorithm::Sha384)))
    );
    assert_eq!(running.temporaries("copy.test"), Vec::<String>::new());
    let refusal = running.verification("copy.test").unwrap();
    assert_eq!(
        refusal.outcome,
        VerificationOutcome::Refused { reason: "digest" }
    );
    assert_eq!(refusal.serial.value(), 11);

    running.tries_end(3, Duration::from_secs(400)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    let warned = "the ZONEMD verification of a copy failed";
    assert_eq!(kept.text().matches(warned).count(), 1, "{}", kept.text());

    primary.set("copy.test", |served| {
        served.zonemd = Digest::Good(HashAlgorithm::Sha384);
    });
    running.tries_end(4, Duration::from_secs(400)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(running.served("copy.test"), (Some(11), None));
    assert_eq!(
        running.on_disk("copy.test"),
        (11, Some(verified(HashAlgorithm::Sha384)))
    );

    // The load ended the row, so the next refusal of the same reason warns again.
    primary.set("copy.test", |served| *served = zoned(12, Digest::Wrong));
    running.tries_end(5, Duration::from_secs(400)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert_eq!(kept.text().matches(warned).count(), 2, "{}", kept.text());
}

/// The copy that an IXFR gives holds the ZONEMD of the serial before, so it fails with `serial`,
/// and the try asks the same primary for AXFR once. That copy has a wrong digest, so the try asks
/// the next primary, whose copy loads. The load ends the row of warnings, so a later refusal of
/// the same reason warns again. Break: no AXFR after a refused IXFR, a second AXFR from the first
/// primary, or a try that loads after a refusal and keeps the row.
#[tokio::test(start_paused = true)]
async fn an_ixfr_that_fails_asks_axfr_once_then_the_next_primary() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::WARN));
    let good = Digest::Good(HashAlgorithm::Sha384);
    let first = Primary::new(&[("copy.test", zoned(10, good))]).await;
    let second = Primary::new(&[("copy.test", zoned(10, good))]).await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[first.address, second.address], ""),
    )]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);

    first.set("copy.test", |served| {
        *served = Served {
            ixfr: Ixfr::Differences(vec![(10, 11)]),
            ..zoned(11, Digest::Wrong)
        };
    });
    second.set("copy.test", |served| *served = zoned(11, good));
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Ixfr)
    );
    assert!(
        detail.starts_with(&format!("{} gave serial 11", second.address)),
        "{detail}"
    );
    assert!(
        detail.contains(&format!("{}: zonemd: digest", first.address)),
        "{detail}"
    );
    let (axfr, ixfr) = (RecordType::AXFR, RecordType::IXFR);
    assert_eq!(first.transfers(), vec![axfr, ixfr, axfr]);
    assert_eq!(second.transfers(), vec![ixfr]);
    assert_eq!(running.served("copy.test"), (Some(11), None));
    assert_eq!(
        running.on_disk("copy.test"),
        (11, Some(verified(HashAlgorithm::Sha384)))
    );
    let digest = "reason=\"digest\"";
    assert_eq!(kept.text().matches(digest).count(), 1, "{}", kept.text());

    // The try that loaded ends the row, though it refused copies first: the next refusal of the
    // same reason warns again.
    for primary in [&first, &second] {
        primary.set("copy.test", |served| *served = zoned(12, Digest::Wrong));
    }
    running.tries_end(3, Duration::from_secs(400)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert_eq!(kept.text().matches(digest).count(), 2, "{}", kept.text());
}

/// Under `require`, a copy with no ZONEMD record is refused, `absent`, and the zone stays
/// unloaded. Under `off`, a copy with a wrong digest loads with the mark `off`, no verification
/// runs, and the report holds none. Break: `require` judged as `verify`, or `off` that verifies.
#[tokio::test(start_paused = true)]
async fn require_refuses_a_copy_with_no_zonemd_and_off_loads_a_wrong_digest() {
    let primary = Primary::new(&[
        ("need.test", zoned(10, Digest::None)),
        ("loose.test", zoned(10, Digest::Wrong)),
    ])
    .await;
    let running = started(&[
        (
            "need.test",
            meta("need.test", &[primary.address], "zonemd = \"require\"\n"),
        ),
        (
            "loose.test",
            meta("loose.test", &[primary.address], "zonemd = \"off\"\n"),
        ),
    ]);
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("need.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(
        detail.contains("zonemd: absent, the apex holds no ZONEMD record"),
        "{detail}"
    );
    assert_eq!(
        running.served("need.test"),
        (None, Some(String::from(zone::Zone::UNLOADED)))
    );
    assert_eq!(
        running.verification("need.test").unwrap().outcome,
        VerificationOutcome::Refused { reason: "absent" }
    );

    assert_eq!(running.last("loose.test").0, CopyOutcome::Loaded);
    assert_eq!(running.served("loose.test"), (Some(10), None));
    assert_eq!(running.on_disk("loose.test"), (10, Some(CopyMark::Off)));
    assert_eq!(running.verification("loose.test"), None);
    assert_eq!(running.verifications(), 1);
}

/// A check that finds the serial of the copy brings no copy, so it runs no verification, and the
/// report keeps the verification of the load. Break: a check that takes a transfer and verifies.
#[tokio::test(start_paused = true)]
async fn an_equal_serial_runs_no_verification() {
    let primary =
        Primary::new(&[("copy.test", zoned(10, Digest::Good(HashAlgorithm::Sha512)))]).await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.verifications(), 1);
    let loaded = running.verification("copy.test").unwrap();
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::None)
    );
    assert_eq!(running.verifications(), 1);
    assert_eq!(running.verification("copy.test"), Some(loaded));
    assert_eq!(primary.transfers(), vec![RecordType::AXFR]);
}

/// A revision that changes `zonemd` from `off` to `verify` starts a try at once, which asks AXFR at
/// the serial of the copy. The zone serves the same records, so the load is current, and the copy
/// on the disk takes the mark of this verification in place of `off`. The next try is a check
/// again. Back to `off`, the report holds no verification. Break: no try at once for a change of
/// `zonemd`, a check in place of the AXFR, a current load that keeps the file with its old mark,
/// or a report that shows a verification under `off`.
#[tokio::test(start_paused = true)]
async fn a_revision_that_changes_zonemd_starts_a_full_try() {
    let primary =
        Primary::new(&[("copy.test", zoned(10, Digest::Good(HashAlgorithm::Sha512)))]).await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[primary.address], "zonemd = \"off\"\n"),
    )]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Off)));
    assert_eq!(running.verification("copy.test"), None);

    running.revise_meta(
        "zonemd-1",
        "copy.test",
        &[primary.address],
        "zonemd = \"verify\"\n",
    );
    running.tries_end(2, Duration::from_secs(30)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::Axfr)
    );
    assert_eq!(
        primary.transfers(),
        vec![RecordType::AXFR, RecordType::AXFR]
    );
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(
        running.on_disk("copy.test"),
        (10, Some(verified(HashAlgorithm::Sha512)))
    );
    assert_eq!(running.temporaries("copy.test"), Vec::<String>::new());
    let verification = running.verification("copy.test").unwrap();
    assert_eq!(
        (verification.outcome, verification.pair),
        (VerificationOutcome::Verified, Some((1, 2)))
    );

    running.tries_end(3, Duration::from_secs(400)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::None)
    );
    assert_eq!(primary.transfers().len(), 2);

    // Back to `off`: a full try again, which verifies nothing, so the report holds no
    // verification and the copy takes the mark `off`.
    running.revise_meta(
        "zonemd-2",
        "copy.test",
        &[primary.address],
        "zonemd = \"off\"\n",
    );
    running.tries_end(4, Duration::from_secs(30)).await;
    assert_eq!(primary.transfers().len(), 3);
    assert_eq!(running.verification("copy.test"), None);
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Off)));
}

/// A full try that fails leaves the next try full: under `require`, a copy with no ZONEMD is
/// refused at each retry, and no check of its serial keeps it. The copy that serves stays. Break:
/// a full try that ends full whatever its outcome, so the retry is a check that works.
#[tokio::test(start_paused = true)]
async fn a_full_try_that_fails_stays_full() {
    let primary = Primary::new(&[("copy.test", zoned(10, Digest::None))]).await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Absent)));

    running.revise_meta(
        "zonemd-3",
        "copy.test",
        &[primary.address],
        "zonemd = \"require\"\n",
    );
    running.tries_end(2, Duration::from_secs(30)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr)
    );
    assert!(detail.contains("zonemd: absent"), "{detail}");
    running.tries_end(3, Duration::from_secs(120)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr)
    );
    assert_eq!(primary.transfers(), vec![RecordType::AXFR; 3]);
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Absent)));
}

/// A revision that changes `zonemd` after the verification of a copy and before the lock of its
/// load: the hook holds the load after its temporary file, the revision lands, and the load is
/// refused as changed. Nothing loads and no temporary file stays. The full try of the revision
/// then loads the copy under the new value. Break: no compare of `zonemd` at step 1 of the load.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the load waits on it on its
// blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_change_of_zonemd_before_the_lock_is_changed() {
    let primary =
        Primary::new(&[("copy.test", zoned(10, Digest::Good(HashAlgorithm::Sha384)))]).await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    let held = running.shared.hooks.before_load.lock().unwrap();
    until_stopped("the load after its temporary file", || {
        running.shared.hooks.loads.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(running.temporaries("copy.test").len(), 1);
    running.revise_meta(
        "zonemd-4",
        "copy.test",
        &[primary.address],
        "zonemd = \"require\"\n",
    );
    drop(held);
    until_stopped("the end of the first try", || running.ended() == 1).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(
        detail.contains(
            "a revision changed zonemd from verify to require after the copy was verified"
        ),
        "{detail}"
    );
    assert_eq!(
        running.served("copy.test"),
        (None, Some(String::from(zone::Zone::UNLOADED)))
    );
    assert_eq!(running.temporaries("copy.test"), Vec::<String>::new());

    running.tries_end(2, Duration::from_secs(30)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(
        running.on_disk("copy.test"),
        (10, Some(verified(HashAlgorithm::Sha384)))
    );
}

/// Each copy that loads holds the mark of its outcome in `secondary.zone`: `verified 1 1`,
/// `verified 1 2`, `absent`, `unsupported`, and `off` where no verification ran. A copy of only
/// private pairs loads with its warning once for its serial. Break: the temporary file written
/// with the mark `off` whatever the outcome.
#[tokio::test(start_paused = true)]
async fn each_loaded_copy_holds_the_mark_of_its_outcome() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::WARN));
    let cases = [
        (
            "a.test",
            Digest::Good(HashAlgorithm::Sha384),
            "",
            verified(HashAlgorithm::Sha384),
        ),
        (
            "b.test",
            Digest::Good(HashAlgorithm::Sha512),
            "",
            verified(HashAlgorithm::Sha512),
        ),
        ("c.test", Digest::None, "", CopyMark::Absent),
        ("d.test", Digest::Private, "", CopyMark::Unsupported),
        (
            "e.test",
            Digest::Good(HashAlgorithm::Sha384),
            "zonemd = \"off\"\n",
            CopyMark::Off,
        ),
    ];
    let served: Vec<(&str, Served)> = cases
        .iter()
        .map(|(apex, digest, _, _)| (*apex, zoned(10, *digest)))
        .collect();
    let primary = Primary::new(&served).await;
    let zones: Vec<(&str, String)> = cases
        .iter()
        .map(|(apex, _, more, _)| (*apex, meta(apex, &[primary.address], more)))
        .collect();
    let running = started(&zones);
    running
        .until("a load of each zone", Duration::from_secs(120), |running| {
            cases.iter().all(|(apex, ..)| {
                running
                    .report(apex)
                    .and_then(|tried| tried.last_try)
                    .is_some()
            })
        })
        .await;
    for (apex, _, _, mark) in &cases {
        assert_eq!(running.last(apex).0, CopyOutcome::Loaded, "{apex}");
        assert_eq!(running.on_disk(apex), (10, Some(*mark)), "{apex}");
    }
    assert_eq!(
        running.verification("d.test").unwrap().outcome,
        VerificationOutcome::Unsupported
    );
    assert_eq!(running.verification("e.test"), None);
    let warned = "a copy holds only ZONEMD records that this server cannot verify";
    let text = kept.text();
    assert_eq!(text.matches(warned).count(), 1, "{text}");
    assert!(text.contains("pairs=241/1"), "{text}");
}

/// A check of the serial that started under `off`, and that a revision to `verify` meets before
/// its call of the applier, is refused as changed and moves no deadline. The next try is full: it
/// asks for AXFR at the same serial and verifies the copy. Break: a check under the lock with no
/// compare of `zonemd`.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the check waits on it on its
// blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_check_that_started_before_a_change_of_zonemd_leaves_the_next_try_full() {
    let primary =
        Primary::new(&[("copy.test", zoned(10, Digest::Good(HashAlgorithm::Sha384)))]).await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[primary.address], "zonemd = \"off\"\n"),
    )]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Off)));
    let due = running.tried("copy.test").next_check_at.unwrap();
    let deadline = running.deadline("copy.test");
    let check = running.shared.hooks.before_check.lock().unwrap();
    let before = running.shared.wall.now();
    tokio::time::advance(due.duration_since(before).unwrap() + Duration::from_secs(1)).await;
    until_stopped("the check before its call", || {
        running.shared.hooks.checks.load(Ordering::SeqCst) == 1
    })
    .await;
    let follows = running.follows();
    running.revise_meta(
        "zonemd-c1",
        "copy.test",
        &[primary.address],
        "zonemd = \"verify\"\n",
    );
    running.followed(follows).await;
    drop(check);
    until_stopped("the end of the check", || running.ended() == 2).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::None)
    );
    assert!(
        detail.contains(
            "a revision changed zonemd from off to verify while the check came, so the check is \
             not taken"
        ),
        "{detail}"
    );
    assert_eq!(running.deadline("copy.test"), deadline);

    running.tries_end(3, Duration::from_secs(30)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::Axfr)
    );
    assert_eq!(
        primary.transfers(),
        vec![RecordType::AXFR, RecordType::AXFR]
    );
    assert_eq!(
        running.on_disk("copy.test"),
        (10, Some(verified(HashAlgorithm::Sha384)))
    );
}

/// A load under `off` that the applier answered before a revision to `verify`, and whose try ends
/// after the task followed that revision, leaves the next try full: the copy loads with the mark
/// `off`, and the next try asks for AXFR at the same serial and verifies it. Break: the end of a
/// load clears the full try whatever the value of its try.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the load waits on it on its
// blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_load_that_started_before_a_change_of_zonemd_leaves_the_next_try_full() {
    let primary =
        Primary::new(&[("copy.test", zoned(10, Digest::Good(HashAlgorithm::Sha512)))]).await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[primary.address], "zonemd = \"off\"\n"),
    )]);
    let held = running.shared.hooks.after_load.lock().unwrap();
    until_stopped("the answer of the load", || {
        running.shared.hooks.answered.load(Ordering::SeqCst) == 1
    })
    .await;
    let follows = running.follows();
    running.revise_meta(
        "zonemd-c2",
        "copy.test",
        &[primary.address],
        "zonemd = \"verify\"\n",
    );
    running.followed(follows).await;
    drop(held);
    until_stopped("the end of the load", || running.ended() == 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Off)));

    running.tries_end(2, Duration::from_secs(30)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::Axfr)
    );
    assert_eq!(
        running.on_disk("copy.test"),
        (10, Some(verified(HashAlgorithm::Sha512)))
    );
}

/// A zone turned off and on again starts with a full try, as the task no longer knows the mark of
/// the copy that the applier kept: the copy loaded under `off`, the full try under `require`
/// refuses it for its missing ZONEMD, and after the zone is turned off and on at the same serial,
/// the next try asks for AXFR again and refuses it again. No check of the serial renews the copy.
/// Break: a zone turned on again takes the value in force as the mark of its copy.
#[tokio::test(start_paused = true)]
async fn a_zone_turned_off_and_on_keeps_its_full_try() {
    let primary = Primary::new(&[("copy.test", zoned(10, Digest::None))]).await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[primary.address], "zonemd = \"off\"\n"),
    )]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Off)));
    let require = "zonemd = \"require\"\n";
    running.revise_meta("zonemd-c3", "copy.test", &[primary.address], require);
    running.tries_end(2, Duration::from_secs(30)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr)
    );
    assert!(detail.contains("zonemd: absent"), "{detail}");

    let follows = running.follows();
    running.revise_meta(
        "zonemd-c3-off",
        "copy.test",
        &[primary.address],
        &format!("{require}enabled = false\n"),
    );
    running.followed(follows).await;
    assert!(running.report("copy.test").is_none());
    running.revise_meta("zonemd-c3-on", "copy.test", &[primary.address], require);
    running.tries_end(3, Duration::from_secs(30)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr)
    );
    assert!(detail.contains("zonemd: absent"), "{detail}");
    assert_eq!(primary.transfers(), vec![RecordType::AXFR; 3]);
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Off)));
}

/// A verification that runs past the time of its try still counts in the metrics: the hook holds
/// the verification, the try ends at its time, and once the hook lets it go, the verification
/// counts once with its time. Nothing loads. Break: the counts made after the blocking thread,
/// where a try that ran past its time drops them.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the verification waits on it
// on its blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_verification_past_the_time_of_its_try_still_counts() {
    let primary =
        Primary::new(&[("copy.test", zoned(10, Digest::Good(HashAlgorithm::Sha384)))]).await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    running.shared.hooks.recorder.set(recorder).unwrap();
    let held = running.shared.hooks.before_verification.lock().unwrap();
    until_stopped("the verification", || running.verifications() == 1).await;
    tokio::time::advance(TRY_LIMIT + Duration::from_secs(1)).await;
    until_stopped("the end of the try", || running.ended() == 1).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.contains("ran past the time of the try"), "{detail}");
    assert!(!handle.render().contains("dns_zonemd_"));

    drop(held);
    // The counter comes before the histogram, which shows a count of 0 between its registration
    // and its sample, so the wait is for both lines with their counts, in one render.
    let counted = "dns_zonemd_verifications_total{outcome=\"verified\"} 1\n";
    let timed = "dns_zonemd_verification_seconds_count 1\n";
    until_stopped("the counts of the verification", || {
        let text = handle.render();
        text.contains(counted) && text.contains(timed)
    })
    .await;
    assert_eq!(running.verifications(), 1);
    assert_eq!(
        running.served("copy.test"),
        (None, Some(String::from(zone::Zone::UNLOADED)))
    );
    assert_eq!(running.temporaries("copy.test"), Vec::<String>::new());
}

/// A full try that finds the copy current with only private pairs warns once for its serial, as a
/// load does: the copy loaded under `off`, then `verify` finds the pair 241/1 alone, writes the
/// mark `unsupported`, and warns. The next check of the serial warns no more. Break: the warning
/// for a copy that loaded alone.
#[tokio::test(start_paused = true)]
async fn a_full_try_that_finds_only_private_pairs_warns() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::WARN));
    let primary = Primary::new(&[("copy.test", zoned(10, Digest::Private))]).await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[primary.address], "zonemd = \"off\"\n"),
    )]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Off)));
    let warned = "a copy holds only ZONEMD records that this server cannot verify";
    assert_eq!(kept.text().matches(warned).count(), 0, "{}", kept.text());

    running.revise_meta(
        "zonemd-c5",
        "copy.test",
        &[primary.address],
        "zonemd = \"verify\"\n",
    );
    running.tries_end(2, Duration::from_secs(30)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::Axfr)
    );
    assert_eq!(
        running.on_disk("copy.test"),
        (10, Some(CopyMark::Unsupported))
    );
    let text = kept.text();
    assert_eq!(text.matches(warned).count(), 1, "{text}");
    assert!(text.contains("pairs=241/1"), "{text}");

    running.tries_end(3, Duration::from_secs(400)).await;
    assert_eq!(running.last("copy.test").1, CopyTransferKind::None);
    assert_eq!(kept.text().matches(warned).count(), 1);
}

/// A zone turned off while a try of it loads, and on again before that try ends, starts with a
/// full try: the copy verified under `require` at serial 10, the try under `off` loads serial 11
/// with a wrong digest and is held after its load, the zone is turned off and on under `require`,
/// and the end of the held try counts for nothing. The next try asks for AXFR at serial 11 and
/// refuses the copy for its digest, rather than a check that keeps it. Break: a zone that the task
/// begins to follow again takes the value in force as the mark of its copy.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the load waits on it on its
// blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_zone_turned_off_during_a_load_starts_with_a_full_try() {
    let primary =
        Primary::new(&[("copy.test", zoned(10, Digest::Good(HashAlgorithm::Sha384)))]).await;
    let require = "zonemd = \"require\"\n";
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], require))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(
        running.on_disk("copy.test"),
        (10, Some(verified(HashAlgorithm::Sha384)))
    );

    primary.set("copy.test", |served| *served = zoned(11, Digest::Wrong));
    let held = running.shared.hooks.after_load.lock().unwrap();
    let off = "zonemd = \"off\"\n";
    running.revise_meta("zonemd-c6-off", "copy.test", &[primary.address], off);
    until_stopped("the answer of the load under off", || {
        running.shared.hooks.answered.load(Ordering::SeqCst) == 2
    })
    .await;
    assert_eq!(running.on_disk("copy.test"), (11, Some(CopyMark::Off)));
    let follows = running.follows();
    running.revise_meta(
        "zonemd-c6-disable",
        "copy.test",
        &[primary.address],
        &format!("{require}enabled = false\n"),
    );
    running.followed(follows).await;
    let follows = running.follows();
    running.revise_meta("zonemd-c6-on", "copy.test", &[primary.address], require);
    running.followed(follows).await;
    drop(held);

    running.tries_end(3, Duration::from_secs(30)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr)
    );
    assert!(detail.contains("zonemd: digest"), "{detail}");
    assert_eq!(running.served("copy.test"), (Some(11), None));
}

/// Under `require`, the start doubts a copy marked `absent`, so the first try after it runs at once
/// and in full: the copy loaded under `verify` with the mark `absent`, the value became `require`,
/// and after a stop and a start at the same serial, the first try asks for AXFR and refuses the
/// copy for its missing ZONEMD, rather than a check of the serial that keeps it for good. Break: a
/// doubted copy that gets a check of the serial.
#[tokio::test(start_paused = true)]
async fn a_copy_found_at_a_start_has_a_full_first_try() {
    let primary = Primary::new(&[("copy.test", zoned(10, Digest::None))]).await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Absent)));
    let require = "zonemd = \"require\"\n";
    running.revise_meta("zonemd-a6", "copy.test", &[primary.address], require);
    running.tries_end(2, Duration::from_secs(30)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);

    let running = running.restarted().await;
    running.tries_end(1, Duration::from_secs(400)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr)
    );
    assert!(detail.contains("zonemd: absent"), "{detail}");
    assert_eq!(primary.transfers(), vec![RecordType::AXFR; 3]);
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Absent)));
}

/// What the primary serves for a zone at `serial` with `zonemd`, whose copy lasts about 31 years.
/// The start of [`Running::restarted`] judges the deadline of a copy by the clock of the system, so
/// such a copy still serves after it.
fn lasting(serial: u32, zonemd: Digest) -> Served {
    Served {
        timers: (300, 60, 1_000_000_000),
        zonemd,
        ..Served::at(serial)
    }
}

impl Running {
    /// [`Running::restarted`], with `edit` given the text of the copy of `apex` on the disk while
    /// the server is stopped, which it writes back.
    async fn restarted_after(self, apex: &str, edit: impl FnOnce(String) -> String) -> Self {
        let file = self.copy_file(apex);
        let Self {
            _dir: dir,
            manager,
            live,
            shared,
            ..
        } = self;
        let weak = Arc::downgrade(&manager);
        drop((manager, live, shared));
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while weak.strong_count() > 0 {
            assert!(
                std::time::Instant::now() < end,
                "the manager outlives the stop"
            );
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
        let text = std::fs::read_to_string(&file).unwrap();
        let edited = edit(text.clone());
        assert_ne!(edited, text, "the edit changes the copy");
        std::fs::write(&file, edited).unwrap();
        boot(dir, NOW + 100_000, |_, _| {})
    }

    /// The seconds of the wall of the task from its start to the end of the last try of `apex`.
    fn last_after(&self, apex: &str) -> u64 {
        span(wall_start(), self.last(apex).3)
    }
}

/// `text`, the text of a copy, with the mark `mark` in place of the one it holds.
fn remarked(text: &str, mark: &str) -> String {
    text.lines()
        .map(|line| match line.starts_with(";zonemd=") {
            true => format!(";zonemd={mark}\n"),
            false => format!("{line}\n"),
        })
        .collect()
}

/// A copy whose mark on the disk is what the verification of the start gives needs no full try:
/// the copy marked `verified 1 1` that verifies at the start waits for its refresh, and its first
/// try is a check of the serial over UDP, with no AXFR. The report holds the verification of the
/// start. Break: the start verification not passed to the task, which asks AXFR at each start, or a
/// copy that passes doubted.
#[tokio::test(start_paused = true)]
async fn a_copy_that_passes_at_a_start_is_checked_by_its_serial() {
    let primary = Primary::new(&[(
        "copy.test",
        lasting(10, Digest::Good(HashAlgorithm::Sha384)),
    )])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(
        running.on_disk("copy.test"),
        (10, Some(verified(HashAlgorithm::Sha384)))
    );
    assert_eq!(primary.transfers(), vec![RecordType::AXFR]);

    let running = running.restarted().await;
    running.tries_end(1, Duration::from_secs(400)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::None)
    );
    assert!(
        running.last_after("copy.test") >= 290,
        "it waits for its refresh"
    );
    assert_eq!(primary.transfers(), vec![RecordType::AXFR]);
    let reported = running.verification("copy.test").unwrap();
    assert_eq!(reported.outcome, VerificationOutcome::Verified);
    assert_eq!(reported.serial.value(), 10);
    assert_eq!(reported.pair, Some((1, 1)));
}

/// A copy whose mark is not what the verification of the start gives, such as a copy marked `off`
/// that verifies, waits for its refresh, and its first try is full, so it takes the mark of the
/// value in force. Break: the mark of the value taken from the verification alone, which leaves
/// the stale mark on the disk for good.
#[tokio::test(start_paused = true)]
async fn a_copy_whose_mark_is_stale_at_a_start_gets_a_full_try() {
    let primary = Primary::new(&[(
        "copy.test",
        lasting(10, Digest::Good(HashAlgorithm::Sha384)),
    )])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;

    let running = running
        .restarted_after("copy.test", |text| remarked(&text, "off"))
        .await;
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Off)));
    running.tries_end(1, Duration::from_secs(400)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::Axfr)
    );
    assert!(
        running.last_after("copy.test") >= 290,
        "it waits for its refresh"
    );
    assert_eq!(
        running.on_disk("copy.test"),
        (10, Some(verified(HashAlgorithm::Sha384)))
    );
}

/// A copy that no build verified and whose verification fails at a start serves, and the start
/// tries it at once with a full try: a copy with a wrong digest loaded under `off`, then a start
/// under `verify`. The try asks AXFR before the refresh, refuses the copy again, and the copy still
/// serves. Break: a doubted copy that waits for its refresh, or a check of the serial that keeps
/// it.
#[tokio::test(start_paused = true)]
async fn a_doubted_copy_is_tried_at_once_and_in_full() {
    let primary = Primary::new(&[("copy.test", lasting(10, Digest::Wrong))]).await;
    let off = "zonemd = \"off\"\n";
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], off))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Off)));
    running.revise_meta("zonemd-verify", "copy.test", &[primary.address], "");
    running.tries_end(2, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);

    let running = running.restarted().await;
    assert_eq!(running.served("copy.test"), (Some(10), None));
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr)
    );
    assert!(detail.contains("zonemd: digest"), "{detail}");
    assert!(running.last_after("copy.test") < 60, "it is tried at once");
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(primary.transfers(), vec![RecordType::AXFR; 3]);
}

/// A copy marked `verified` that the disk changed goes aside at a start, the zone starts with no
/// copy, and the task tries it at once: AXFR, the copy loads again, and the damaged file stays for
/// a person. Break: a damaged copy that serves, or a zone with no copy that waits.
#[tokio::test(start_paused = true)]
async fn a_copy_set_aside_at_a_start_is_tried_at_once() {
    let primary = Primary::new(&[(
        "copy.test",
        lasting(10, Digest::Good(HashAlgorithm::Sha384)),
    )])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;

    let running = running
        .restarted_after("copy.test", |text| {
            text.lines()
                .map(|line| match line.contains(" ZONEMD ") {
                    true => {
                        let last = line.chars().last().unwrap();
                        let other = if last == '0' { '1' } else { '0' };
                        format!("{}{other}\n", &line[..line.len() - 1])
                    }
                    false => format!("{line}\n"),
                })
                .collect()
        })
        .await;
    assert_eq!(
        running.served("copy.test"),
        (None, Some(String::from(zone::Zone::UNLOADED)))
    );
    let damaged = zone_store::secondary_copies::damaged_path(
        &running.shared.state_root,
        &zone_id("copy.test"),
    );
    assert!(damaged.exists());
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr)
    );
    assert!(running.last_after("copy.test") < 60, "it is tried at once");
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert!(damaged.exists());
}

/// A revision that changes `zonemd` before the first read of the task, after the start judged the
/// copy: the start passed a copy marked `absent` under `verify`, and the task first reads a
/// revision of `require`. The task takes the value of the start as the value of the mark, never
/// the value of the later revision, so it tries the zone at once in full and refuses the copy.
/// Break: the mark seeded with the value in force at the first read, which keeps the copy by a
/// check of its serial.
#[tokio::test(start_paused = true)]
async fn a_revision_before_the_first_read_of_the_task_is_tried_at_once() {
    let primary = Primary::new(&[("copy.test", lasting(10, Digest::None))]).await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.on_disk("copy.test"), (10, Some(CopyMark::Absent)));

    let running = running.restarted().await;
    // No await between the start and the revision, so the task has not read yet.
    let require = "zonemd = \"require\"\n";
    running.revise_meta("zonemd-require", "copy.test", &[primary.address], require);
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr)
    );
    assert!(detail.contains("zonemd: absent"), "{detail}");
    assert!(running.last_after("copy.test") < 60, "it is tried at once");
    assert_eq!(primary.transfers(), vec![RecordType::AXFR; 2]);
}
