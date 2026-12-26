//! A secondary of a signed zone: what a try takes, and the zone that turns into a catalog zone, which
//! takes no signed copy, with one in place or during a try.

use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use dns_proto::RecordType;
use resolver::testing::Signed;
use zone::copy::CopyOutcome;

use super::parent::{WHOLE, asking, holding, serves};
use super::primary::{Primary, Served};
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
