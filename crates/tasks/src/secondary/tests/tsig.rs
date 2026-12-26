//! The refresh task of a secondary that names `primary_key`, against the primary on loopback with
//! keys: each query meets `judge` there, and each answer and message of a transfer is signed with
//! the signer of the server side. So the check and the transfer of the task are held by code that
//! they do not share.
//!
//! The denial comes first in each test. Each denial holds the copy that serves, its serial and its
//! deadline, as they were.

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use arc_swap::ArcSwap;
use dns_proto::Rcode;
use tadoru_core::tsig::TsigAlgorithm;
use tadoru_core::{TsigKey, TsigKeys};

use super::primary::{Answer, Tsig};
use super::*;

/// The seconds since 1970 of the wall clock, which TSIG reads, also under the paused clock of the
/// tests.
pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The secret of the key of the tests, and another secret under the same name.
const SECRET: &[u8] = b"the secret of a test, 32 octets.";
const OTHER_SECRET: &[u8] = b"another secret of a test, 32 oct";

/// The name of the key that the zones name.
const KEY: &str = "xfr.copy.test";

fn key(name: &str, secret: &[u8]) -> TsigKey {
    TsigKey::new(
        &dns_proto::Name::from_text(name).unwrap(),
        TsigAlgorithm::HmacSha256,
        secret,
    )
    .unwrap()
}

/// A key set that holds each key of `keys`, by its name and its secret.
fn set(keys: &[(&str, &[u8])]) -> TsigKeys {
    let mut set = TsigKeys::new();
    for (name, secret) in keys {
        set.add(key(name, secret)).unwrap();
    }
    set
}

/// The key set of the server, which a test can replace while the task runs.
fn served(keys: &[(&str, &[u8])]) -> Arc<ArcSwap<TsigKeys>> {
    Arc::new(ArcSwap::from_pointee(set(keys)))
}

/// The `zone.toml` of the secondary `apex` from `primaries` that names `key` in `primary_key`.
fn keyed(apex: &str, primaries: &[SocketAddr], key: &str) -> String {
    meta(apex, primaries, &format!("primary_key = \"{key}\"\n"))
}

/// A primary of `copy.test` at serial 10, which holds the key and signs, and drops each unsigned
/// query, so a try that sends one gets nothing.
async fn signing_primary(timers: (u32, u32, u32)) -> Primary {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers,
            ..Served::at(10)
        },
    )])
    .await;
    primary.keyed(Tsig {
        keys: set(&[(KEY, SECRET)]),
        drops_unsigned: true,
        ..Tsig::default()
    });
    primary
}

/// The try of `apex` that an ask of the API starts, `full` or not, and the answer of the ask.
pub(super) async fn ask_now(running: &Running, apex: &str, full: bool) -> zone::RefreshAsked {
    let (answer, answered) = tokio::sync::oneshot::channel();
    let reply = Box::new(move |asked: zone::RefreshAsked| answer.send(asked).is_ok());
    running
        .asks
        .try_send(zone::RefreshAsk {
            zone: zone_id(apex),
            full,
            root: None,
            apex: None,
            reply,
        })
        .expect("the queue of asks takes the ask");
    tokio::time::timeout(Duration::from_secs(5), answered)
        .await
        .expect("the task answers within the wait")
        .expect("the task replies")
}

/// The control: a secondary that names the key checks and transfers signed, and loads by AXFR.
/// Each query that the primary took carried a record.
#[tokio::test(start_paused = true)]
async fn a_signed_secondary_loads_its_copy() {
    let primary = signing_primary((300, 60, 600)).await;
    let running = started_keyed(
        &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
        served(&[(KEY, SECRET)]),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
    assert_eq!(running.served("copy.test"), (Some(10), None));
    let signed = primary.signed();
    assert!(!signed.is_empty());
    assert!(signed.iter().all(|&signed| signed), "{signed:?}");
}

/// What the primary does wrong in [`each_fault_of_the_primary_fails_the_try_with_its_reason`].
#[derive(Debug, Clone, Copy)]
enum Wrong {
    Unsigned,
    BadMac,
    /// The primary holds the key under another secret: BADSIG, unsigned.
    OtherSecret,
    /// The primary holds no such key: BADKEY, unsigned.
    NoKey,
    /// The clock of the primary is 1,000 seconds ahead: BADTIME, signed.
    Ahead,
}

/// The denial: after a signed load, each fault of the primary fails the next try with its reason
/// in `last_try`, and the copy, its serial and its deadline stay. Break: the failure of a check
/// maps to the words of another failure, with no reason of TSIG.
#[tokio::test(start_paused = true)]
async fn each_fault_of_the_primary_fails_the_try_with_its_reason() {
    let cases = [
        (Wrong::Unsigned, "tsig-unsigned"),
        (Wrong::BadMac, "tsig-badsig"),
        (Wrong::OtherSecret, "tsig-badsig"),
        (Wrong::NoKey, "tsig-badkey"),
        (Wrong::Ahead, "tsig-badtime"),
    ];
    for (wrong, reason) in cases {
        let primary = signing_primary((300, 60, 600)).await;
        let running = started_keyed(
            &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
            served(&[(KEY, SECRET)]),
        );
        running.tries_end(1, Duration::from_secs(60)).await;
        assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
        let deadline = running.deadline("copy.test");
        primary.set_tsig(|tsig| match wrong {
            Wrong::Unsigned => tsig.answer = Answer::Unsigned,
            Wrong::BadMac => tsig.answer = Answer::BadMac,
            Wrong::OtherSecret => tsig.keys = set(&[(KEY, OTHER_SECRET)]),
            Wrong::NoKey => tsig.keys = TsigKeys::new(),
            Wrong::Ahead => tsig.ahead = 1000,
        });
        primary.set("copy.test", |served| served.serial = 11);
        running.tries_end(2, Duration::from_secs(400)).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Failed, "{wrong:?}: {detail}");
        assert!(
            detail.starts_with(&format!("{}: {reason}: ", primary.address)),
            "{wrong:?}: {detail}"
        );
        assert_eq!(running.served("copy.test"), (Some(10), None), "{wrong:?}");
        assert_eq!(running.deadline("copy.test"), deadline, "{wrong:?}");
    }
}

/// Two primaries, the first of which answers unsigned: the try goes on to the second, which loads,
/// and the words name the fault of the first. Break: a fault of TSIG ends the try.
#[tokio::test(start_paused = true)]
async fn a_primary_that_answers_unsigned_gives_way_to_the_next() {
    let first = signing_primary((300, 60, 600)).await;
    first.set_tsig(|tsig| tsig.answer = Answer::Unsigned);
    let second = signing_primary((300, 60, 600)).await;
    let running = started_keyed(
        &[(
            "copy.test",
            keyed("copy.test", &[first.address, second.address], KEY),
        )],
        served(&[(KEY, SECRET)]),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert!(
        detail.contains(&format!("before it {}: tsig-unsigned: ", first.address)),
        "{detail}"
    );
}

/// The denial: a key that the set does not hold, and no key set at all, fail each try at once with
/// `tsig-no-key`, for a try of the timers and for a whole one that the API asks, and the primary
/// hears nothing. Break: a missing key falls back to an unsigned exchange.
#[tokio::test(start_paused = true)]
async fn a_key_that_the_set_lacks_sends_nothing() {
    for keys in [Some(served(&[("other.test", SECRET)])), None] {
        let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
        let zones = [("copy.test", keyed("copy.test", &[primary.address], KEY))];
        let running = match keys.clone() {
            Some(keys) => started_keyed(&zones, keys),
            None => started(&zones),
        };
        running.tries_end(1, Duration::from_secs(60)).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Failed);
        assert!(detail.starts_with("tsig-no-key: "), "{detail}");
        assert!(detail.contains("xfr.copy.test"), "{detail}");
        running
            .until(
                "the floor of the asks",
                Duration::from_secs(120),
                |running| !running.tried("copy.test").running,
            )
            .await;
        tokio::time::advance(Duration::from_secs(61)).await;
        let _ = ask_now(&running, "copy.test", true).await;
        running.tries_end(2, Duration::from_secs(60)).await;
        assert!(running.last("copy.test").2.starts_with("tsig-no-key: "));
        assert_eq!(primary.queries(), 0, "{:?}", keys.is_some());
    }
}

/// Signed paths that do not start at the check: a whole try that the API asks, the AXFR after a
/// signed REFUSED to IXFR, and the AXFR after a ZONEMD refusal of an IXFR. The primary drops each
/// unsigned query, so a path that signs nothing fails. Break: no key on the path of AXFR.
#[tokio::test(start_paused = true)]
async fn every_path_of_a_try_signs() {
    let primary = signing_primary((300, 60, 600)).await;
    let running = started_keyed(
        &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
        served(&[(KEY, SECRET)]),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(matches!(
        ask_now(&running, "copy.test", true).await,
        zone::RefreshAsked::Started { .. }
    ));
    running.tries_end(2, Duration::from_secs(60)).await;
    assert_ne!(running.last("copy.test").0, CopyOutcome::Failed);
    primary.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr_code = Some(Rcode::REFUSED);
    });
    running.tries_end(3, Duration::from_secs(400)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
    assert!(primary.signed().iter().all(|&signed| signed));
}

/// The denial: an unsigned REFUSED to IXFR is no code of the primary, so no AXFR follows, and the
/// try fails `tsig-unsigned`. Break: the try asks for AXFR after any failure of IXFR.
#[tokio::test(start_paused = true)]
async fn an_unsigned_refusal_of_ixfr_asks_no_axfr() {
    let primary = signing_primary((300, 60, 600)).await;
    let running = started_keyed(
        &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
        served(&[(KEY, SECRET)]),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    let before = primary.transfers().len();
    primary.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr_code = Some(Rcode::REFUSED);
    });
    primary.set_tsig(|tsig| tsig.answer = Answer::UnsignedOverTcp);
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.contains(": tsig-unsigned: "), "{detail}");
    assert_eq!(
        &primary.transfers()[before..],
        [RecordType::IXFR],
        "no AXFR after an unsigned refusal"
    );
}

/// A revision that names a key, published between the read of the key set and the admission of a
/// try of the timers: the admission sees the revision in force under the lock of its publish, and
/// starts nothing on the definition before. The task then follows the revision, and its first try
/// is a whole transfer under the key. The primary records each query before it answers, so an
/// unsigned query shows. Break: the admission compares no revision.
#[tokio::test(start_paused = true)]
async fn a_publish_at_the_admission_starts_no_unsigned_try() {
    for asked in [false, true] {
        let primary = signing_primary((300, 60, 600)).await;
        primary.set_tsig(|tsig| tsig.drops_unsigned = false);
        let running = started_keyed(
            &[("copy.test", meta("copy.test", &[primary.address], ""))],
            served(&[(KEY, SECRET)]),
        );
        running.tries_end(1, Duration::from_secs(60)).await;
        let before = primary.queries();
        let (manager, address) = (Arc::clone(&running.manager), primary.address);
        *running.shared.hooks.before_admit.0.lock().unwrap() = Some(Box::new(move || {
            let payload = Payload::ReplaceFile {
                path: meta_path("copy.test"),
                content: keyed("copy.test", &[address], KEY),
            };
            manager
                .submit(command("key", payload), UnixSeconds::new(NOW + 50_000))
                .unwrap();
        }));
        match asked {
            false => running.tries_end(2, Duration::from_secs(400)).await,
            true => {
                tokio::time::advance(Duration::from_secs(61)).await;
                // The reply came before the admission, which then marks the zone: the try starts
                // once the task follows the revision.
                assert!(matches!(
                    ask_now(&running, "copy.test", false).await,
                    zone::RefreshAsked::Started { .. }
                ));
                running.tries_end(2, Duration::from_secs(120)).await;
            }
        }
        let signed = primary.signed();
        assert!(
            signed[before..].iter().all(|&signed| signed),
            "{asked}: {signed:?}"
        );
        // The serial stays 10, so the whole transfer finds the copy current, and no check of the
        // serial came before it.
        let (outcome, transfer, detail, _) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Current, "{asked}: {detail}");
        assert_eq!(transfer, CopyTransferKind::Axfr, "{asked}");
        assert_eq!(
            primary.asked_of("copy.test")[before..],
            [("tcp", RecordType::AXFR)],
            "{asked}: a whole transfer alone"
        );
    }
}

/// A try that runs under the definition with no key, held before its load, while a revision names
/// the key: the lock refuses its copy, and the next try is a whole transfer under the key. The
/// serial stays 10, so only the key tells the two tries apart. Break: no compare of the key under
/// the lock.
// The guard of the hook stays across the waits on purpose, on the one thread of the test.
#[allow(clippy::await_holding_lock)]
#[tokio::test(start_paused = true)]
async fn a_try_under_the_old_key_loads_nothing() {
    let kept = crate::aname::testing::Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let primary = signing_primary((300, 60, 600)).await;
    primary.set_tsig(|tsig| tsig.drops_unsigned = false);
    let running = started_keyed(
        &[("copy.test", meta("copy.test", &[primary.address], ""))],
        served(&[(KEY, SECRET)]),
    );
    let held = running.shared.hooks.before_load.lock().unwrap();
    // The load waits on its blocking thread, so the paused clock does not move: the wait is on
    // the real clock.
    until_stopped("the load of try 1", || {
        running.shared.hooks.loads.load(Ordering::SeqCst) >= 1
    })
    .await;
    running.revise(
        "key",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: keyed("copy.test", &[primary.address], KEY),
        },
    );
    drop(held);
    // The refused try and the whole one after it end together, so the log tells the first.
    running.tries_end(2, Duration::from_secs(60)).await;
    assert!(
        kept.text()
            .contains("the try signed with none, and the key in force is xfr.copy.test"),
        "{}",
        kept.text()
    );
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
    let signed = primary.signed();
    assert_eq!(signed.first(), Some(&false), "{signed:?}");
    assert_eq!(signed.last(), Some(&true), "{signed:?}");
    assert_eq!(running.served("copy.test"), (Some(10), None));
}

/// A copy that came unsigned is taken again whole once a revision names a key, here as the zone
/// turns on again with the key, also at the same serial. That copy names the key in its file, so
/// after a restart under the same key it stays proven: the first try checks the serial, and a
/// signed primary that went back to 9 is behind, so nothing loads and the witness stays. Break:
/// the copy is staged with no key in its header, so the restart takes the copy at 9 whole.
#[tokio::test(start_paused = true)]
async fn a_copy_keeps_the_key_that_proved_it_across_a_restart() {
    let primary = signing_primary((300, 60, 600)).await;
    primary.set_tsig(|tsig| tsig.drops_unsigned = false);
    let keys = served(&[(KEY, SECRET)]);
    let running = started_keyed(
        &[("copy.test", meta("copy.test", &[primary.address], ""))],
        Arc::clone(&keys),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    running.revise(
        "zone-off",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: meta("copy.test", &[primary.address], "enabled = false\n"),
        },
    );
    running
        .until("the zone is off", Duration::from_secs(60), |running| {
            running.report("copy.test").is_none()
        })
        .await;
    running.revise(
        "zone-on-keyed",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: keyed("copy.test", &[primary.address], KEY),
        },
    );
    running.tries_end(2, Duration::from_secs(60)).await;
    assert_eq!(primary.transfers().last(), Some(&RecordType::AXFR));
    assert_eq!(primary.signed().last(), Some(&true));
    let transfers = primary.transfers().len();
    primary.set("copy.test", |served| served.serial = 9);
    let (queries, signed) = (primary.queries(), primary.signed().len());
    let running = running.restarted_keyed(keys).await;
    running.tries_end(1, Duration::from_secs(4000)).await;
    assert_eq!(
        primary.asked_of("copy.test")[queries..].first(),
        Some(&("udp", RecordType::SOA)),
        "the first try after the restart checks the serial"
    );
    assert_eq!(primary.transfers().len(), transfers, "no transfer at 9");
    assert_eq!(running.served("copy.test").0, Some(10));
    assert!(primary.signed()[signed..].iter().all(|&signed| signed));
}

/// The line of a bad signature warns once for each primary and reason, logs at debug while it
/// stays, and warns again at another reason and after a try that worked. One try with a fault of
/// the first primary and a load from the second clears the rows, so the next fault of the first
/// warns again. A failure of signatures alone writes no warning of a failed refresh. Break: one
/// reason for the whole zone.
#[tokio::test(start_paused = true)]
async fn the_line_of_a_bad_signature_warns_once_for_each_primary() {
    let kept = crate::aname::testing::Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let first = signing_primary((300, 60, 600)).await;
    let second = signing_primary((300, 60, 600)).await;
    first.set_tsig(|tsig| tsig.answer = Answer::Unsigned);
    second.set_tsig(|tsig| tsig.answer = Answer::BadMac);
    let running = started_keyed(
        &[(
            "copy.test",
            keyed("copy.test", &[first.address, second.address], KEY),
        )],
        served(&[(KEY, SECRET)]),
    );
    let line = "a peer answered without a valid signature";
    let count = |level: &str| {
        kept.text()
            .lines()
            .filter(|row| row.contains(level) && row.contains(line))
            .count()
    };
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(count("WARN"), 2, "{}", kept.text());
    assert!(
        kept.text().contains("key=\"xfr.copy.test\""),
        "{}",
        kept.text()
    );
    running.tries_end(2, Duration::from_secs(200)).await;
    assert_eq!(count("WARN"), 2, "{}", kept.text());
    assert_eq!(count("DEBUG"), 2, "{}", kept.text());
    assert!(
        !kept
            .text()
            .contains("WARN tadoru::secondary: a refresh of a secondary zone failed")
    );
    second.set_tsig(|tsig| tsig.answer = Answer::Signed);
    running.tries_end(3, Duration::from_secs(200)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    first.set("copy.test", |served| served.serial = 11);
    second.set("copy.test", |served| served.serial = 11);
    second.set_tsig(|tsig| tsig.answer = Answer::Unsigned);
    running.tries_end(4, Duration::from_secs(400)).await;
    assert_eq!(count("WARN"), 4, "{}", kept.text());
}

/// The address of `www` in the copy of `copy.test` that the applier holds.
fn www_held(running: &Running) -> std::net::Ipv4Addr {
    let copy = running
        .manager
        .zones()
        .held_copy(&zone_id("copy.test"))
        .expect("the applier holds a copy");
    let www = super::primary::name("www.copy.test");
    copy.copy()
        .received()
        .find_map(|record| match (&record.rdata, record.name == www) {
            (dns_proto::RData::A(address), true) => Some(*address),
            _ => None,
        })
        .expect("the copy holds www")
}

/// The revision that makes `copy.test` name `key`, or none, with `more` after it.
fn rewrite(running: &Running, name: &str, primary: SocketAddr, key: Option<&str>, more: &str) {
    let content = match key {
        Some(key) => meta(
            "copy.test",
            &[primary],
            &format!("primary_key = \"{key}\"\n{more}"),
        ),
        None => meta("copy.test", &[primary], more),
    };
    running.revise(
        name,
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content,
        },
    );
}

/// A copy taken before the key, at serial 12, while the true primary, which signs, serves 10: the
/// first whole copy signed under the new key loads at 10, and the witness moves back to it once.
/// The same at one serial with other records: the signed copy replaces them. The next try is a
/// check under the key. Breaks: the load meets the witness as any load does, and the try fails
/// the primary as behind before the build.
#[tokio::test(start_paused = true)]
async fn the_first_signed_copy_after_a_key_moves_the_witness_once() {
    for (before, www) in [(12, None), (10, Some(77))] {
        let primary = Primary::new(&[(
            "copy.test",
            Served {
                timers: (300, 60, 600),
                www,
                ..Served::at(before)
            },
        )])
        .await;
        let running = started_keyed(
            &[("copy.test", meta("copy.test", &[primary.address], ""))],
            served(&[(KEY, SECRET)]),
        );
        running.tries_end(1, Duration::from_secs(60)).await;
        assert_eq!(running.served("copy.test").0, Some(before));
        let unsigned_www = www_held(&running);
        primary.set("copy.test", |served| {
            served.serial = 10;
            served.www = None;
        });
        primary.keyed(Tsig {
            keys: set(&[(KEY, SECRET)]),
            drops_unsigned: true,
            ..Tsig::default()
        });
        rewrite(&running, "key", primary.address, Some(KEY), "");
        running.tries_end(2, Duration::from_secs(60)).await;
        let (outcome, transfer, detail, _) = running.last("copy.test");
        assert_eq!(
            (outcome, transfer),
            (CopyOutcome::Loaded, CopyTransferKind::Axfr),
            "{before}: {detail}"
        );
        assert_eq!(running.served("copy.test").0, Some(10), "{before}");
        assert_ne!(
            www_held(&running),
            unsigned_www,
            "{before}: the signed records"
        );
        // Proved, so the next try checks the serial first.
        let queries = primary.queries();
        tokio::time::advance(Duration::from_secs(61)).await;
        let _ = ask_now(&running, "copy.test", false).await;
        running.tries_end(3, Duration::from_secs(60)).await;
        assert_eq!(
            primary.asked_of("copy.test")[queries..].first(),
            Some(&("udp", RecordType::SOA)),
            "{before}"
        );
    }
}

/// A try that a turn of the key crossed loads nothing: the zone turned off and on again, and the
/// key changed to another and back, while the load of a try under the key waits and the task holds
/// its read, so the task reads neither revision before the load. The lock refuses the copy at 11,
/// and once the task reads, the turn starts a try at once, which loads 11 under the key. Break:
/// the lock compares no turn.
// The guards of the hooks stay across the waits on purpose: the load and the read wait on their
// blocking threads.
#[allow(clippy::await_holding_lock)]
#[tokio::test(start_paused = true)]
async fn a_try_that_a_turn_of_the_key_crossed_loads_nothing() {
    for pair in ["off-on", "a-b-a"] {
        let primary = signing_primary((3600, 600, 7200)).await;
        primary.set_tsig(|tsig| {
            tsig.keys = set(&[(KEY, SECRET), ("other.copy.test", SECRET)]);
        });
        let running = started_keyed(
            &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
            served(&[(KEY, SECRET), ("other.copy.test", SECRET)]),
        );
        running.tries_end(1, Duration::from_secs(60)).await;
        assert_eq!(running.served("copy.test").0, Some(10), "{pair}");
        primary.set("copy.test", |served| served.serial = 11);
        let hooks = &running.shared.hooks;
        let loads = hooks.loads.load(Ordering::SeqCst);
        let loading = hooks.before_load.lock().unwrap();
        tokio::time::advance(Duration::from_secs(3601)).await;
        let _ = ask_now(&running, "copy.test", false).await;
        until_stopped("the load of try 2", || {
            hooks.loads.load(Ordering::SeqCst) > loads
        })
        .await;
        let reads = hooks.reads.load(Ordering::SeqCst);
        let reading = hooks.before_read.lock().unwrap();
        match pair {
            "off-on" => rewrite(
                &running,
                "off",
                primary.address,
                Some(KEY),
                "enabled = false\n",
            ),
            _ => rewrite(
                &running,
                "other",
                primary.address,
                Some("other.copy.test"),
                "",
            ),
        }
        until_stopped("the read of the first revision", || {
            hooks.reads.load(Ordering::SeqCst) > reads
        })
        .await;
        rewrite(&running, "back", primary.address, Some(KEY), "");
        let asked = hooks.asked.load(Ordering::SeqCst);
        drop(loading);
        until_stopped("the ask of the load under the lock", || {
            hooks.asked.load(Ordering::SeqCst) > asked
        })
        .await;
        // The load holds the lock of the applier from its ask to its end, so this read of the book
        // waits for that end.
        let held = running
            .manager
            .zones()
            .held_copy(&zone_id("copy.test"))
            .expect("a copy");
        assert_eq!(
            held.copy().zone().soa().serial.value(),
            10,
            "{pair}: the try that the turn crossed loaded"
        );
        drop(reading);
        running
            .until("the copy at 11", Duration::from_secs(120), |running| {
                running.served("copy.test").0 == Some(11)
            })
            .await;
        assert!(primary.signed().iter().all(|&signed| signed), "{pair}");
    }
}

/// A turn of the key that the task reads alone starts a try at once. The read of the revision of
/// the other key fails, and the read again meets the key changed back, the name that the task
/// follows already. Only the turn moved, and a try starts at once, which loads 11 under the key.
/// Break: a turn alone starts no try, so the next try waits for the refresh of an hour.
// The guard of the hook stays across the waits on purpose: the read waits on its blocking thread.
#[allow(clippy::await_holding_lock)]
#[tokio::test(start_paused = true)]
async fn a_turn_of_the_key_that_the_task_reads_alone_starts_a_try() {
    let primary = signing_primary((3600, 600, 7200)).await;
    primary.set_tsig(|tsig| {
        tsig.keys = set(&[(KEY, SECRET), ("other.copy.test", SECRET)]);
    });
    let running = started_keyed(
        &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
        served(&[(KEY, SECRET), ("other.copy.test", SECRET)]),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    primary.set("copy.test", |served| served.serial = 11);
    let hooks = &running.shared.hooks;
    let (reads, ended) = (hooks.reads.load(Ordering::SeqCst), running.ended());
    hooks.fail_reads_from.store(reads + 1, Ordering::SeqCst);
    let reading = hooks.before_read.lock().unwrap();
    rewrite(
        &running,
        "other",
        primary.address,
        Some("other.copy.test"),
        "",
    );
    until_stopped("the read that fails", || {
        hooks.reads.load(Ordering::SeqCst) > reads
    })
    .await;
    rewrite(&running, "back", primary.address, Some(KEY), "");
    drop(reading);
    // The task answers the ask after the read that fails, and the revision that it did not read
    // starts nothing.
    assert_eq!(
        ask_now(&running, "copy.test", false).await,
        zone::RefreshAsked::NotFollowed
    );
    hooks.fail_reads_from.store(0, Ordering::SeqCst);
    running
        .until("the copy at 11", Duration::from_secs(120), |running| {
            running.served("copy.test").0 == Some(11)
        })
        .await;
    assert_eq!(running.ended(), ended + 1, "one try after the turn");
    assert!(primary.signed().iter().all(|&signed| signed));
}

/// A check of a try under the old key, held before its call of the applier while a revision names
/// the key: the lock refuses it, and the deadline of the copy stays. Break: the check compares no
/// key.
// The guard of the hook stays across the waits on purpose: the check waits on its blocking thread.
#[allow(clippy::await_holding_lock)]
#[tokio::test(start_paused = true)]
async fn a_check_under_the_old_key_moves_no_deadline() {
    let kept = crate::aname::testing::Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let primary = signing_primary((300, 60, 600)).await;
    primary.set_tsig(|tsig| tsig.drops_unsigned = false);
    let running = started_keyed(
        &[("copy.test", meta("copy.test", &[primary.address], ""))],
        served(&[(KEY, SECRET)]),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    let deadline = running.deadline("copy.test");
    let checks = running.shared.hooks.checks.load(Ordering::SeqCst);
    let held = running.shared.hooks.before_check.lock().unwrap();
    tokio::time::advance(Duration::from_secs(61)).await;
    let _ = ask_now(&running, "copy.test", false).await;
    until_stopped("the check of try 2", || {
        running.shared.hooks.checks.load(Ordering::SeqCst) > checks
    })
    .await;
    rewrite(&running, "key", primary.address, Some(KEY), "");
    // The whole transfer that the key starts waits before its load, so the deadline that the
    // refused check left can be read.
    let loading = running.shared.hooks.before_load.lock().unwrap();
    drop(held);
    until_stopped("the end of try 2", || running.ended() >= 2).await;
    assert_eq!(
        running.deadline("copy.test"),
        deadline,
        "the refused check moved it"
    );
    assert!(
        kept.text()
            .contains("the try signed with none, and the key in force is xfr.copy.test")
            && kept.text().contains("no deadline moves"),
        "{}",
        kept.text()
    );
    drop(loading);
    running
        .until("the whole transfer", Duration::from_secs(60), |running| {
            running.ended() >= 3
        })
        .await;
    assert_eq!(running.last("copy.test").1, CopyTransferKind::Axfr);
}

/// A try spawns inside the lock of the publish: the step at the spawn of the try finds the lock
/// held, so no revision can land between the compare of the revisions and the spawn. Break: the
/// spawn moved out of the lock, after the compare.
// The view of the lock of the publish builds with debug assertions alone.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_publish_waits_for_the_spawn_of_a_try() {
    let primary = signing_primary((300, 60, 600)).await;
    primary.set_tsig(|tsig| tsig.drops_unsigned = false);
    let running = started_keyed(
        &[("copy.test", meta("copy.test", &[primary.address], ""))],
        served(&[(KEY, SECRET)]),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    let live = running
        .manager
        .live()
        .cloned()
        .expect("a published revision");
    let held: Arc<std::sync::Mutex<Option<bool>>> = Arc::default();
    let seen = Arc::clone(&held);
    *running.shared.hooks.at_spawn.0.lock().unwrap() = Some(Box::new(move || {
        *seen.lock().unwrap() = Some(live.publish_held_for_tests());
    }));
    tokio::time::advance(Duration::from_secs(61)).await;
    let _ = ask_now(&running, "copy.test", false).await;
    assert_eq!(
        *held.lock().unwrap(),
        Some(true),
        "the try spawned outside the lock of the publish"
    );
}

/// A due zone during a read of a revision that failed starts no try, and wakes the task at the
/// retry of the read, not at once: the turns stay few while the real clock runs. Break: the wake
/// of the due zones ignores the failed read.
#[tokio::test(start_paused = true)]
async fn a_due_zone_during_a_failed_read_does_not_spin_the_task() {
    let primary = signing_primary((300, 60, 600)).await;
    let running = started_keyed(
        &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
        served(&[(KEY, SECRET)]),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    let hooks = &running.shared.hooks;
    let reads = hooks.reads.load(Ordering::SeqCst);
    hooks.fail_reads_from.store(reads + 1, Ordering::SeqCst);
    rewrite(
        &running,
        "change",
        primary.address,
        Some(KEY),
        "min_refresh = 60\n",
    );
    until_stopped("the read that fails", || {
        hooks.reads.load(Ordering::SeqCst) > reads
    })
    .await;
    tokio::time::advance(Duration::from_secs(301)).await;
    let turns = hooks.turns.load(Ordering::SeqCst);
    let end = std::time::Instant::now() + Duration::from_millis(300);
    while std::time::Instant::now() < end {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    let spun = hooks.turns.load(Ordering::SeqCst) - turns;
    assert!(spun < 20, "{spun} turns while the read failed");
    assert_eq!(running.ended(), 1, "no try during the failed read");
    hooks.fail_reads_from.store(0, Ordering::SeqCst);
}

/// A try reads the key set once, at its start: the set changes between the check of the serial and
/// the transfer, here emptied by the primary right after it answered the check, and the transfer
/// still goes with the key of the start. The next try finds no key. Break: none reaches it, since
/// no code reads the set again within a try.
#[tokio::test(start_paused = true)]
async fn a_try_keeps_its_key_from_its_check_to_its_transfer() {
    let primary = signing_primary((300, 60, 600)).await;
    let keys = served(&[(KEY, SECRET)]);
    let running = started_keyed(
        &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
        Arc::clone(&keys),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    primary.set("copy.test", |served| served.serial = 11);
    primary.set_tsig(|tsig| tsig.empties_after_soa = Some(Arc::clone(&keys)));
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Ixfr),
        "{detail}"
    );
    assert!(primary.signed().iter().all(|&signed| signed));
    assert!(keys.load().is_empty(), "the set changed within the try");
}

/// A try in flight while a revision changes the key logs the key that it signed with: the line of
/// its bad signature names the old key, though the revision names another one by the time the task
/// logs it. Break: the line names the key of the definition in force.
#[tokio::test(start_paused = true)]
async fn a_try_in_flight_logs_the_key_of_its_start() {
    let kept = crate::aname::testing::Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let primary = signing_primary((300, 60, 600)).await;
    primary.set_tsig(|tsig| {
        tsig.keys = set(&[(KEY, SECRET), ("other.copy.test", SECRET)]);
        tsig.answer = Answer::BadMac;
    });
    let running = started_keyed(
        &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
        served(&[(KEY, SECRET), ("other.copy.test", SECRET)]),
    );
    let ending = running.shared.hooks.hold_try_end.lock().await;
    running
        .until("try 1 at its end", Duration::from_secs(60), |_| {
            primary.queries() > 0
        })
        .await;
    let follows = running.shared.hooks.follows.load(Ordering::SeqCst);
    rewrite(
        &running,
        "other",
        primary.address,
        Some("other.copy.test"),
        "",
    );
    running
        .until("the follow", Duration::from_secs(60), |running| {
            running.shared.hooks.follows.load(Ordering::SeqCst) > follows
        })
        .await;
    drop(ending);
    // The new key starts a try of its own at once, so two can end here.
    running
        .until("the end of try 1", Duration::from_secs(60), |running| {
            running.ended() >= 1
        })
        .await;
    let line = kept
        .text()
        .lines()
        .find(|line| line.contains("a peer answered without a valid signature"))
        .map(str::to_owned)
        .expect("the line of the bad signature");
    assert!(line.contains("key=\"xfr.copy.test\""), "{line}");
}

/// The counts of `dns_secondary_transfers_total` of `kind` and `outcome`.
fn transfers(
    recorder: &metrics_exporter_prometheus::PrometheusRecorder,
    kind: &str,
    outcome: &str,
) -> u64 {
    let rendered = recorder.handle().render();
    rendered
        .lines()
        .filter(|line| line.starts_with(pipeline::telemetry::SECONDARY_TRANSFERS))
        .filter(|line| {
            line.contains(&format!("kind=\"{kind}\""))
                && line.contains(&format!("outcome=\"{outcome}\""))
        })
        .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
        .sum()
}

/// The signed paths that do not end at the check: AXFR after a signed FORMERR and a signed NOTIMP
/// to IXFR, AXFR after the ZONEMD refusal of the copy of an IXFR, and the whole try that the API
/// asks. Each path sends the queries that it should, in order, and each carries a record. The
/// primary drops each unsigned query. A TSIG fault of a transfer counts `stream`. Break: the
/// AXFR after IXFR goes with no key.
#[tokio::test(start_paused = true)]
async fn each_fallback_of_a_try_signs_its_axfr() {
    for path in ["formerr", "notimp", "zonemd", "whole"] {
        let primary = Primary::new(&[(
            "copy.test",
            Served {
                timers: (300, 60, 600),
                zonemd: super::primary::Digest::Good(zone::zonemd::HashAlgorithm::Sha384),
                ..Served::at(10)
            },
        )])
        .await;
        primary.keyed(Tsig {
            keys: set(&[(KEY, SECRET)]),
            drops_unsigned: true,
            ..Tsig::default()
        });
        let running = started_keyed(
            &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
            served(&[(KEY, SECRET)]),
        );
        running.tries_end(1, Duration::from_secs(60)).await;
        let queries = primary.queries();
        let expected: &[(&str, RecordType)] = match path {
            "whole" => {
                tokio::time::advance(Duration::from_secs(61)).await;
                assert!(matches!(
                    ask_now(&running, "copy.test", true).await,
                    zone::RefreshAsked::Started { .. }
                ));
                &[("tcp", RecordType::AXFR)]
            }
            _ => {
                primary.set("copy.test", |served| {
                    served.serial = 11;
                    match path {
                        "formerr" => served.ixfr_code = Some(Rcode::FORMERR),
                        "notimp" => served.ixfr_code = Some(Rcode::NOTIMP),
                        _ => served.ixfr = super::primary::Ixfr::Differences(vec![(10, 11)]),
                    }
                });
                match path {
                    // A FORMERR or a NOTIMP of a query with an OPT record asks once more with
                    // none, then the try asks for AXFR.
                    "zonemd" => &[
                        ("udp", RecordType::SOA),
                        ("tcp", RecordType::IXFR),
                        ("tcp", RecordType::AXFR),
                    ],
                    _ => &[
                        ("udp", RecordType::SOA),
                        ("tcp", RecordType::IXFR),
                        ("tcp", RecordType::IXFR),
                        ("tcp", RecordType::AXFR),
                    ],
                }
            }
        };
        running.tries_end(2, Duration::from_secs(400)).await;
        let (outcome, transfer, detail, _) = running.last("copy.test");
        assert_ne!(outcome, CopyOutcome::Failed, "{path}: {detail}");
        assert_eq!(transfer, CopyTransferKind::Axfr, "{path}");
        assert_eq!(
            primary.asked_of("copy.test")[queries..],
            *expected,
            "{path}"
        );
        assert!(primary.signed().iter().all(|&signed| signed), "{path}");
    }

    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let _metrics = ::metrics::set_default_local_recorder(&recorder);
    let primary = signing_primary((300, 60, 600)).await;
    let running = started_keyed(
        &[("copy.test", keyed("copy.test", &[primary.address], KEY))],
        served(&[(KEY, SECRET)]),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    primary.set("copy.test", |served| served.serial = 11);
    primary.set_tsig(|tsig| tsig.answer = Answer::UnsignedOverTcp);
    running.tries_end(2, Duration::from_secs(400)).await;
    assert_eq!(transfers(&recorder, "ixfr", "stream"), 1);
    assert_eq!(transfers(&recorder, "ixfr", "refused"), 0);
}

/// The `zone.toml` of the member `apex` of the secondary catalog zone `catalog.test`, at `label`,
/// in the groups `groups`, with no primaries and no key of its own.
fn member_of(apex: &str, label: &str, groups: &[&str]) -> String {
    let groups: Vec<String> = groups.iter().map(|group| format!("\"{group}\"")).collect();
    format!(
        "name = \"{apex}\"\nkind = \"secondary\"\nmember_of = \"catalog-test\"\n\
         member_label = \"{label}\"\nmember_groups = [{}]\n",
        groups.join(", ")
    )
}

/// The content of a catalog zone at `apex` with no member: the NS of `invalid.` and the version.
fn empty_catalog(apex: &str) -> Arc<super::primary::Content> {
    use dns_proto::{Class, RData, Record, Ttl, TxtData};
    let at = |owner: &str| super::primary::name(&format!("{owner}{apex}"));
    let record = |owner: &str, data: RData<'static>| {
        Record::new(at(owner), Class::IN, Ttl::new(0).unwrap(), data)
    };
    let version = RData::Txt(TxtData::new(b"\x012").unwrap().into_owned());
    Arc::new(super::primary::Content {
        records: vec![
            record("", RData::Ns(super::primary::name("invalid"))),
            record("version.", version),
        ],
        per_message: 10,
        ixfr: None,
    })
}

/// Wait for the last try of `apex`.
async fn tried_once(running: &Running, apex: &str) {
    running
        .until(
            &format!("a try of {apex}"),
            Duration::from_secs(60),
            |running| {
                running
                    .report(apex)
                    .is_some_and(|tried| tried.last_try.is_some())
            },
        )
        .await;
}

/// Members of a secondary catalog zone take the key of their profile. The denial first: the
/// member of a profile whose key the set does not hold fails `tsig-no-key` and sends nothing, and
/// holds no copy. In the same task, the member of a profile whose key the set holds, and the member
/// of no profile, which takes the key of `[member]`, each load signed from a primary that drops
/// each unsigned query: a missing key fails that member alone. Breaks: a member that takes no key
/// of its profile, and a missing key of a profile that falls back to an unsigned try.
#[tokio::test(start_paused = true)]
async fn a_member_takes_the_key_of_its_profile_and_a_missing_one_fails_it_alone() {
    let primary = Primary::new(&[
        ("a.partner.test", Served::at(10)),
        ("lost.partner.test", Served::at(10)),
        ("plain.partner.test", Served::at(10)),
    ])
    .await;
    primary.keyed(Tsig {
        keys: set(&[("a.copy.test", SECRET), ("m.copy.test", OTHER_SECRET)]),
        drops_unsigned: true,
        ..Tsig::default()
    });
    let catalog = format!(
        "name = \"catalog.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"{}\"]\n\
         member_names = [\"partner.test\"]\n\n[member]\nprimaries = [\"{}\"]\n\
         primary_key = \"m.copy.test\"\n\n[[group]]\nname = \"a\"\nprimary_key = \"a.copy.test\"\n\n\
         [[group]]\nname = \"lost\"\nprimary_key = \"lost.copy.test\"\n",
        std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
        primary.address
    );
    let running = started_keyed(
        &[
            ("catalog.test", catalog),
            ("a.partner.test", member_of("a.partner.test", "ma", &["a"])),
            (
                "lost.partner.test",
                member_of("lost.partner.test", "ml", &["lost"]),
            ),
            (
                "plain.partner.test",
                member_of("plain.partner.test", "mp", &[]),
            ),
        ],
        served(&[("a.copy.test", SECRET), ("m.copy.test", OTHER_SECRET)]),
    );
    for apex in ["lost.partner.test", "a.partner.test", "plain.partner.test"] {
        tried_once(&running, apex).await;
    }
    let (outcome, _, detail, _) = running.last("lost.partner.test");
    assert_eq!(outcome, CopyOutcome::Failed, "{detail}");
    assert!(detail.starts_with("tsig-no-key: "), "{detail}");
    assert!(detail.contains("lost.copy.test"), "{detail}");
    assert!(primary.asked_of("lost.partner.test").is_empty());
    assert_eq!(running.served("lost.partner.test").0, None);
    for apex in ["a.partner.test", "plain.partner.test"] {
        let (outcome, _, detail, _) = running.last(apex);
        assert_eq!(outcome, CopyOutcome::Loaded, "{apex}: {detail}");
        assert_eq!(running.served(apex).0, Some(10), "{apex}");
    }
    assert!(primary.signed().iter().all(|&signed| signed));
}

/// A secondary catalog zone that names `primary_key` copies its own zone signed. The denial first:
/// a primary that answers unsigned fails the try with `tsig-unsigned`, and the catalog holds no
/// copy. Then the primary signs, and the copy loads. Break: no key of the catalog in the keys of
/// its copy.
#[tokio::test(start_paused = true)]
async fn a_secondary_catalog_copies_its_zone_signed() {
    let primary = Primary::new(&[(
        "catalog.test",
        Served {
            content: Some(empty_catalog("catalog.test")),
            ..Served::at(10)
        },
    )])
    .await;
    primary.keyed(Tsig {
        keys: set(&[(KEY, SECRET)]),
        answer: Answer::Unsigned,
        ..Tsig::default()
    });
    let catalog = format!(
        "name = \"catalog.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"{}\"]\n\
         member_names = [\"partner.test\"]\nprimary_key = \"{KEY}\"\n",
        primary.address
    );
    let running = started_keyed(&[("catalog.test", catalog)], served(&[(KEY, SECRET)]));
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("catalog.test");
    assert_eq!(outcome, CopyOutcome::Failed, "{detail}");
    assert!(detail.contains("tsig-unsigned"), "{detail}");
    assert_eq!(running.served("catalog.test").0, None);
    primary.set_tsig(|tsig| tsig.answer = Answer::default());
    running
        .until("the signed copy", Duration::from_secs(900), |running| {
            running.served("catalog.test").0 == Some(10)
        })
        .await;
    assert!(primary.signed().iter().all(|&signed| signed));
}
