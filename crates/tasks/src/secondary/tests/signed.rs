//! A secondary of a signed zone: what a try takes by AXFR and by IXFR, what it does with a copy that
//! is refused, what signatures that ran out change, and a zone below a built-in zone. Then the zone
//! that turns into a catalog zone, which takes no signed copy, during a try.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use dns_proto::{Record, RecordType};
use resolver::testing::Signed;
use tadoru_core::Revision;
use zone::copy::CopyOutcome;

use super::parent::{Shape, TIMERS, WHOLE, asking, holding, less, serves, signed};
use super::primary::{Content, Digest, Primary, Served, name, records};
use super::tsig::ask_now;
use super::{Running, meta, meta_path, started_with, until_stopped, zone_id};

/// The revision that makes `copy.test` a secondary catalog zone of `primary`.
fn made_a_catalog(running: &Running, primary: &Primary) {
    let content = format!(
        "name = \"copy.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"{}\"]\n\
         member_names = [\"partner.example\"]\n",
        primary.address
    );
    let path = meta_path("copy.test");
    running.revise("kind", config::Payload::ReplaceFile { path, content });
}

/// The octets of the copy on the disk, its deadline, and what the zone serves.
fn facts(running: &Running) -> (Vec<u8>, SystemTime, (Option<u32>, Option<String>)) {
    let file = std::fs::read(running.copy_file("copy.test")).unwrap();
    (
        file,
        running.deadline("copy.test"),
        running.served("copy.test"),
    )
}

/// A zone that turns into a catalog zone while a try of it runs, with its AXFR built or with its
/// check answered, takes nothing of that try, and the words name the kind. The signed copy stays,
/// and each next try asks for the whole zone at its serial too, which is refused, until the primary
/// sends a later serial with no signature. Breaks: a try that gives the lock no role, and one that
/// asks for IXFR from the signed copy of a catalog, or extends it.
#[tokio::test(start_paused = true)]
// The test holds the lock of a hook across its waits on purpose: the load or the check waits on it
// on its blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_zone_that_turns_into_a_catalog_during_a_try_keeps_its_copy() {
    for loads in [true, false] {
        let signer = Signed::new("copy.test");
        let primary = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
        let parents = holding(&[("copy.test", Some(&signer))], true);
        let secondary = meta("copy.test", &[primary.address], "");
        let running = started_with(&[("copy.test", secondary)], asking(parents));
        running.tries_end(1, Duration::from_secs(60)).await;
        assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
        let before = facts(&running);
        if loads {
            primary.set("copy.test", |served| *served = serves(&signer, 11, WHOLE));
        }

        let hooks = &running.shared.hooks;
        let (count, lock) = match loads {
            true => (&hooks.loads, &hooks.before_load),
            false => (&hooks.checks, &hooks.before_check),
        };
        let reached = count.load(Ordering::SeqCst);
        let held = lock.lock().unwrap();
        tokio::time::advance(Duration::from_secs(61)).await;
        let _ = ask_now(&running, "copy.test", false).await;
        until_stopped("the try before the lock", || {
            count.load(Ordering::SeqCst) > reached
        })
        .await;
        // The next try stops before its transfer, so the words of this one stay to be read.
        let next = hooks.before_transfer.lock().await;
        made_a_catalog(&running, &primary);
        drop(held);
        running.tries_end(2, Duration::from_secs(60)).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Failed);
        assert!(detail.contains("changed the kind"), "{loads}: {detail}");
        assert_eq!(facts(&running), before, "{loads}");

        let asked = primary.transfers().len();
        drop(next);
        running.tries_end(3, Duration::from_secs(400)).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Failed);
        assert!(detail.contains("which a signer makes"), "{loads}: {detail}");
        assert_eq!(primary.transfers()[asked..], [RecordType::AXFR]);
        assert_eq!(facts(&running), before, "{loads}");

        primary.set("copy.test", |served| *served = Served::at(12));
        running
            .until("a load", Duration::from_secs(4_000), |running| {
                running.served("copy.test") == (Some(12), None)
            })
            .await;
        let held = running.manager.zones().held_copy(&zone_id("copy.test"));
        assert!(!held.unwrap().copy().zone().is_signed_copy());
        assert!(!primary.transfers().contains(&RecordType::IXFR) || loads);
    }
}

/// `primary` serves `after` for `copy.test` at `serial`, whole or by IXFR from `before`, the records
/// at the serial before it.
fn moves(primary: &Primary, serial: u32, before: &[Record<'static>], after: &[Record<'static>]) {
    let content = Content {
        ixfr: Some((serial - 1, less(before, after), less(after, before))),
        records: after.to_vec(),
        per_message: 100,
    };
    primary.set("copy.test", |served| {
        (served.serial, served.content) = (serial, Some(Arc::new(content)));
    });
}

impl Running {
    /// Whether the copy that `copy.test` serves has signatures.
    fn serves_signed(&self) -> bool {
        let snapshot = self.live.snapshot();
        let mut zones = snapshot.zones.iter();
        let zone = zones.find(|zone| *zone.id() == zone_id("copy.test"));
        zone.unwrap().signed().is_some()
    }
}

/// A secondary, and a member of a catalog zone, follow a primary that signs its zone, renews the
/// signatures alone, turns signing off and turns it on again: each step comes by IXFR, and the zone
/// answers with what the step gave. Breaks: an IXFR that takes no record of a signer, a load of a
/// whole signed copy that is refused, and a member that counts as a catalog.
#[tokio::test(start_paused = true)]
async fn each_step_of_a_signer_comes_by_ixfr() {
    for member in [false, true] {
        let signer = Signed::new("copy.test");
        let primary = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
        let mut zones = vec![("copy.test", meta("copy.test", &[primary.address], ""))];
        if member {
            zones[0].1 += "member_of = \"catalog-test\"\nmember_label = \"xcagvnti\"\n";
            // The primary never answers for the catalog, so its tries transfer nothing.
            let names = "member_names = [\"copy.test\"]\n";
            let catalog = meta("catalog.test", &[primary.address], names);
            let catalog = catalog.replace("\"secondary\"", "\"secondary_catalog\"");
            zones.push(("catalog.test", catalog));
        }
        let parents = holding(&[("copy.test", None)], true);
        let running = started_with(&zones, asking(parents));
        let comes = async |serial| {
            let what = format!("serial {serial}, {member}");
            running
                .until(&what, Duration::from_secs(400), |running| {
                    running.served("copy.test") == (Some(serial), None)
                })
                .await;
        };
        comes(10).await;
        assert!(running.serves_signed(), "{member}");

        let still = |ends| Shape {
            www: Some(10),
            ends,
            ..WHOLE
        };
        let plain = records(&signer.apex, 12);
        let steps = [
            (signed(&signer, 11, still(40 * 86_400)), true),
            (plain, false),
            (signed(&signer, 13, WHOLE), true),
        ];
        let mut before = signed(&signer, 10, WHOLE);
        for (at, (after, is_signed)) in (0u32..).zip(steps) {
            let serial = 11 + at;
            moves(&primary, serial, &before, &after);
            comes(serial).await;
            assert_eq!(running.serves_signed(), is_signed, "{member}: {serial}");
            before = after;
        }
        let (axfr, ixfr) = (RecordType::AXFR, RecordType::IXFR);
        assert_eq!(primary.transfers(), [axfr, ixfr, ixfr, ixfr], "{member}");
    }
}

/// A refused signed copy costs the zone nothing. Differences that take a record out of the chain ask
/// the same primary once for the whole zone. Where that has no whole chain either, the next primary
/// gives the copy. Where none has a good one, the last good copy serves on at its old deadline.
/// Breaks: a refusal that stops the zone, and one that ends the try at the first primary.
#[tokio::test(start_paused = true)]
async fn a_refused_signed_copy_leaves_the_last_good_one() {
    let signer = Signed::new("copy.test");
    let first = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
    let second = Primary::new(&[("copy.test", serves(&signer, 10, WHOLE))]).await;
    let running = started_with(
        &[(
            "copy.test",
            meta("copy.test", &[first.address, second.address], ""),
        )],
        asking(holding(&[("copy.test", Some(&signer))], true)),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.served("copy.test"), (Some(10), None));

    let ns = name("ns.copy.test");
    let torn = |mut records: Vec<Record<'static>>| {
        records.retain(|record| record.name != ns || record.record_type() != RecordType::NSEC);
        records
    };
    let (axfr, ixfr) = (RecordType::AXFR, RecordType::IXFR);
    let step = async |count| {
        let asked = [&first, &second].map(|primary| primary.transfers().len());
        running.tries_end(count, Duration::from_secs(400)).await;
        (
            first.transfers()[asked[0]..].to_vec(),
            second.transfers()[asked[1]..].to_vec(),
        )
    };

    // The differences lose the record of `ns` in the chain, and the whole zone has it.
    let (before, good) = (signed(&signer, 10, WHOLE), signed(&signer, 11, WHOLE));
    let mut added = less(&good, &before);
    added.retain(|record| record.name != ns);
    let gone: Vec<_> = before
        .iter()
        .filter(|record| record.name == ns && record.record_type() == RecordType::NSEC)
        .cloned()
        .collect();
    let mut deleted = less(&before, &good);
    deleted.extend(gone);
    let content = Content {
        ixfr: Some((10, deleted, added)),
        records: good,
        per_message: 100,
    };
    first.set("copy.test", |served| {
        (served.serial, served.content) = (11, Some(Arc::new(content)));
    });
    assert_eq!(step(2).await, (vec![ixfr, axfr], vec![]));
    assert_eq!(running.served("copy.test"), (Some(11), None));

    // The first primary has no whole chain, and the second one has.
    let broken = |serial| {
        let content = Content {
            records: torn(signed(&signer, serial, WHOLE)),
            per_message: 8,
            ixfr: None,
        };
        Served {
            timers: TIMERS,
            content: Some(Arc::new(content)),
            ..Served::at(serial)
        }
    };
    first.set("copy.test", |served| *served = broken(12));
    second.set("copy.test", |served| *served = serves(&signer, 12, WHOLE));
    assert_eq!(step(3).await, (vec![ixfr], vec![ixfr]));
    assert_eq!(running.served("copy.test"), (Some(12), None));

    // None has.
    let before = facts(&running);
    first.set("copy.test", |served| *served = broken(13));
    second.set("copy.test", |served| *served = broken(13));
    running.tries_end(4, Duration::from_secs(400)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.contains("no whole chain of denial"), "{detail}");
    assert_eq!(facts(&running), before);
    assert!(running.serves_signed());
}

/// Signatures that ran out and a new load: with `off` the copy loads, and where the parent has no DS
/// set the digest alone decides, so it loads too. Under a DS set, a signature that ran out over the
/// address of `www` refuses nothing, and one over the SOA refuses the copy. Break: a load that asks
/// the clock for each signature of the copy.
#[tokio::test(start_paused = true)]
async fn signatures_that_ran_out_judge_a_load_by_the_word_of_the_parent() {
    let old = Shape {
        ends: -600,
        ..WHOLE
    };
    let old_www = Shape {
        www_ends: Some(-600),
        ..WHOLE
    };
    let bare = Shape {
        zonemd: Digest::None,
        named: false,
        ..old
    };
    // The policy, whether the parent has a DS set, the copy, and the reason of the refusal.
    let rows = [
        ("off", true, old, None),
        ("verify", false, old, None),
        ("verify", true, old_www, None),
        ("verify", true, old, Some("signature")),
        ("require", false, bare, Some("absent")),
    ];
    for (policy, has_ds, shape, reason) in rows {
        let signer = Signed::new("copy.test");
        let primary = Primary::new(&[("copy.test", serves(&signer, 10, shape))]).await;
        let policy = format!("zonemd = \"{policy}\"\n");
        let running = started_with(
            &[("copy.test", meta("copy.test", &[primary.address], &policy))],
            asking(holding(&[("copy.test", has_ds.then_some(&signer))], true)),
        );
        running.tries_end(1, Duration::from_secs(60)).await;
        let (_, _, detail, _) = running.last("copy.test");
        let serial = reason.is_none().then_some(10);
        assert_eq!(running.served("copy.test").0, serial, "{policy}: {detail}");
        if let Some(reason) = reason {
            assert_eq!(running.decided("copy.test").1, Some(reason), "{detail}");
        }
    }
}

/// A start serves a signed copy whose signatures ran out, to its deadline, and asks no clock. Under
/// `off`, the first check at its serial extends it with no transfer. Under `verify`, that check asks
/// for the whole zone, whose signatures the parent refuses, and the copy serves on. Break: a start
/// that asks the clock of a signature.
#[tokio::test(start_paused = true)]
async fn a_start_serves_a_copy_whose_signatures_ran_out() {
    for policy in ["off", "verify"] {
        let signer = Signed::new("copy.test");
        // The task starts an hour after the time that `ends` counts from. So they run out ten minutes
        // after the load, during the first try after the start. The start reads the real clock, so
        // the copy has a long expire.
        let soon = Shape {
            ends: 4_200,
            timers: (300, 60, 1_000_000_000),
            ..WHOLE
        };
        let primary = Primary::new(&[("copy.test", serves(&signer, 10, soon))]).await;
        let parents = holding(&[("copy.test", Some(&signer))], true);
        let more = format!("zonemd = \"{policy}\"\n");
        let zones = [("copy.test", meta("copy.test", &[primary.address], &more))];
        let running = started_with(&zones, asking(parents.clone()));
        running.tries_end(1, Duration::from_secs(60)).await;
        let (_, _, detail, _) = running.last("copy.test");
        assert_eq!(running.served("copy.test"), (Some(10), None), "{detail}");

        let asked = primary.transfers().len();
        let running = running.restarted_with(asking(parents)).await;
        let held = running.shared.hooks.before_transfer.lock().await;
        assert_eq!(running.served("copy.test"), (Some(10), None), "{policy}");
        assert!(running.serves_signed(), "{policy}");
        let deadline = running.deadline("copy.test");
        tokio::time::sleep(Duration::from_secs(700)).await;
        drop(held);
        // A check under `off` needs no transfer, so checks end during the wait too.
        let count = running.ended() + 1;
        running.tries_end(count, Duration::from_secs(400)).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        let more = primary.transfers()[asked..].to_vec();
        match policy {
            "off" => {
                assert_eq!(outcome, CopyOutcome::Current, "{detail}");
                assert_eq!(more, []);
                assert_ne!(running.deadline("copy.test"), deadline);
            }
            _ => {
                assert_eq!(outcome, CopyOutcome::Failed, "{detail}");
                assert_eq!(more, [RecordType::AXFR]);
                assert_eq!(running.decided("copy.test").1, Some("signature"));
                assert_eq!(running.deadline("copy.test"), deadline);
            }
        }
        assert_eq!(running.served("copy.test"), (Some(10), None), "{policy}");
    }
}

/// A signed zone below a built-in zone of this server has no parent that can prove anything. The
/// default refuses its copy, and the words name the one way out for this zone, `off` and not
/// `verify`. With `off` it loads, and serves its signatures. Break: the words of an unsigned copy.
#[tokio::test(start_paused = true)]
async fn a_signed_zone_below_a_built_in_zone_loads_with_no_check_alone() {
    let apex = "lab.home.arpa";
    let signer = Signed::new(apex);
    let primary = Primary::new(&[(apex, serves(&signer, 10, WHOLE))]).await;
    let parents = pipeline::DnsService::new();
    let settings = pipeline::Settings {
        zones: Arc::new(zone::Zones::new(Vec::new(), zone::Served::Locally).unwrap()),
        dnssec: Some(super::parent::validating(&Signed::new("."), true)),
        ..pipeline::Settings::default()
    };
    parents.reload(Revision::new(1), settings);
    let running = started_with(
        &[(apex, meta(apex, &[primary.address], ""))],
        asking(parents),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    let (_, _, detail, _) = running.last(apex);
    let unknown = ("refused", Some("parent-unknown"), false);
    assert_eq!(running.decided(apex), unknown, "{detail}");
    assert!(detail.contains("zonemd = \"off\""), "{detail}");
    assert!(!detail.contains("verify"), "{detail}");
    assert_eq!(running.served(apex).0, None);

    let content = meta(apex, &[primary.address], "zonemd = \"off\"\n");
    let path = meta_path(apex);
    running.revise("off", config::Payload::ReplaceFile { path, content });
    running.tries_end(2, Duration::from_secs(60)).await;
    assert_eq!(running.served(apex), (Some(10), None));
    let snapshot = running.live.snapshot();
    let mut zones = snapshot.zones.iter();
    let zone = zones.find(|zone| *zone.id() == zone_id(apex)).unwrap();
    assert!(zone.signed().is_some());
}
