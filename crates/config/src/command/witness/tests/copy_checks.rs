//! A check of the copy of a secondary zone that worked, and the expiry of a copy: an expired copy
//! that a check serves again, the largest EXPIRE of the row, a check after a revision that keeps
//! the copy, a check from a primary that left, an expired copy that loads again, a check that the
//! set refuses, and other records at the serial of a check.

use zone_store::secondary_copies::Checked;

use super::copies::*;
use super::*;
use crate::command::copies::hooks;
use crate::command::copies::{
    CheckDone, CheckRefused, CopyExpired, CopyGone, LoadRefused, STOP_EXPIRED,
};

/// A check of serial `serial` that worked at `now`, by an answer of `from`, with the deadline of
/// a week.
fn check_from(serial: u32, now: i64, from: std::net::SocketAddr) -> Checked {
    Checked::new(
        Serial::new(serial),
        at(now),
        at(now + i64::from(WEEK)),
        from,
    )
}

/// A check of a zone that serves its copy raises the largest EXPIRE of the row to the expire of
/// the copy where the row holds less, and moves no serial and no digest. The control: the row
/// lowered by hand reads back lowered before the check. Break: the raise taken out of the check of
/// a zone that serves.
#[cfg(debug_assertions)]
#[test]
fn a_check_of_a_zone_that_serves_raises_the_expire_of_the_row() {
    let (dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let row = held_row(&manager).unwrap();
    lower_expire(&manager, 100);
    assert_eq!(held_row(&manager).unwrap().max_expire, Some(100));
    let checked = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 400, primary()),
        UnixSeconds::new(NOW + 400),
    );
    assert!(matches!(checked, Ok(CheckDone::Checked)), "{checked:?}");
    let raised = held_row(&manager).unwrap();
    assert_eq!(raised.max_expire, Some(WEEK));
    assert_eq!((raised.serial, raised.digest), (row.serial, row.digest));
    drop(manager);
    assert_eq!(row_of_disk(&dir).unwrap().max_expire, Some(WEEK));
}

/// A revision that keeps a secondary keeps its copy serving, so the next check that works at its
/// serial writes the check, moves the deadline and publishes nothing, as before the revision. The
/// control: a check of a zone that serves its copy before the revision. Break: the revision that
/// publishes the secondary with no copy again, after which the check serves the copy again.
#[test]
fn a_check_after_a_revision_that_keeps_the_copy_publishes_nothing() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let published = live.snapshot();
    let served = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 250, primary()),
        UnixSeconds::new(NOW + 250),
    );
    assert!(matches!(served, Ok(CheckDone::Checked)), "{served:?}");
    assert!(Arc::ptr_eq(&published.zones, &live.snapshot().zones));
    generation(
        &manager,
        "more-primaries",
        meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\", \"192.0.2.54\"]\n"),
        NOW + 270,
    );
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    let published = live.snapshot();
    let again = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 300, primary()),
        UnixSeconds::new(NOW + 300),
    );
    assert!(matches!(again, Ok(CheckDone::Checked)), "{again:?}");
    assert!(Arc::ptr_eq(&published.zones, &live.snapshot().zones));
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let text = check_on_disk(&manager).unwrap();
    assert!(text.contains("checked = 2026-10-07T12:05:00Z\n"), "{text}");
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.deadline().at(), at(NOW + 300 + i64::from(WEEK)));
}

/// A check from a primary that the revision no longer names is refused, and writes nothing: the
/// check on the disk, the deadline in memory and the zone stay. The control: a check from the
/// primary that the revision names is taken. Break: the step 1 of a load taken out of the check.
#[test]
fn a_check_from_a_primary_that_left_writes_nothing() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    generation(
        &manager,
        "other-primary",
        meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.54\"]\n"),
        NOW + 250,
    );
    let (text, deadline) = (
        check_on_disk(&manager),
        manager
            .zones()
            .held_copy(&copy_id())
            .unwrap()
            .deadline()
            .at(),
    );
    let before = standing(&manager, &live);
    let left = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 300, primary()),
        UnixSeconds::new(NOW + 300),
    );
    assert!(
        matches!(
            &left,
            Err(CheckRefused::Refused(LoadRefused::Gone(CopyGone::Primary { from, .. })))
                if *from == primary()
        ),
        "{left:?}"
    );
    assert_eq!(standing(&manager, &live), before);
    assert_eq!(check_on_disk(&manager), text);
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.deadline().at(), deadline);
    let named = "192.0.2.54:53".parse().unwrap();
    let served = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 400, named),
        UnixSeconds::new(NOW + 400),
    );
    assert!(matches!(served, Ok(CheckDone::Checked)), "{served:?}");
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
}

/// An expired copy at its row loads again: the zone in force is stopped `expired`, so it does not
/// serve the copy, and the same copy loads and serves, with the row as it was. The control: the
/// same copy once the zone serves it is a check that worked. Break: a stopped zone read as one that
/// serves its copy.
#[test]
fn an_expired_copy_at_its_row_loads_again() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let row = held_row(&manager).unwrap();
    let deadline = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .at();
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Stopped
    );
    let loaded = load(&manager, copy_of(5, ""), NOW + 300).unwrap();
    assert!(
        matches!(loaded, crate::command::copies::CopyLoaded::Served { .. }),
        "{loaded:?}"
    );
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    assert_eq!(held_row(&manager).as_ref(), Some(&row));
    let current = load(&manager, copy_of(5, ""), NOW + 400).unwrap();
    assert!(
        matches!(current, crate::command::copies::CopyLoaded::Current { .. }),
        "{current:?}"
    );
}

/// A check whose copy the set refuses as it serves again writes nothing: the check on the disk, the
/// deadline in memory and the zone stopped `expired` stay. A revision added a zone file whose MX
/// exchange is an alias in the copy, which the set took while the copy was stopped, by its name
/// alone. The control: the same check once the zone file names an address serves the copy. Break:
/// the check written before the set is built.
#[test]
fn a_check_whose_copy_the_set_refuses_writes_nothing() {
    let (_dir, manager, live) = secondary();
    load(
        &manager,
        copy_of(5, "host.copy.test. 300 IN CNAME ns.copy.test.\n"),
        NOW + 200,
    )
    .unwrap();
    let deadline = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .at();
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Stopped
    );
    primary_zone(&manager, "third", "@ IN MX 10 host.copy.test.\n", NOW + 210);
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(STOP_EXPIRED)))
    );
    let (text, before) = (check_on_disk(&manager), standing(&manager, &live));
    let refused = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 300, primary()),
        UnixSeconds::new(NOW + 300),
    );
    assert!(
        matches!(
            &refused,
            Err(CheckRefused::Refused(LoadRefused::Set(zone::ZoneError::TargetIsAlias { id, .. })))
                if id.as_str() == "third-test"
        ),
        "{refused:?}"
    );
    assert_eq!(standing(&manager, &live), before);
    assert_eq!(check_on_disk(&manager), text);
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.deadline().at(), deadline);
    generation(
        &manager,
        "third-address",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/third-test/records.zone"),
            content: String::from(
                "$TTL 300\n@ IN SOA ns.third.test. admin.third.test. (2 3600 600 604800 300)\n\
                 @ IN NS ns.third.test.\nns IN A 192.0.2.7\n",
            ),
        },
        NOW + 350,
    );
    let served = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 400, primary()),
        UnixSeconds::new(NOW + 400),
    );
    assert!(matches!(served, Ok(CheckDone::ServesAgain)), "{served:?}");
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
}

/// A check whose zone in force answers the serial of the copy with other records is refused, and
/// writes nothing: one serial never names two contents. No path of this build publishes such a
/// zone, so the test publishes it by hand. The control: the zone in force with the records of the
/// copy takes the check. Break: the zone in force at another digest replaced by the copy.
#[test]
fn a_check_of_a_zone_that_serves_other_records_at_its_serial_is_refused() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let published = live.snapshot();
    let other = copy_of(5, "other.copy.test. 300 IN A 192.0.2.12\n").into_zone();
    live.publish_zones(Arc::new(published.zones.with_zone(other).unwrap()), |_| {});
    let text = check_on_disk(&manager);
    let refused = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 300, primary()),
        UnixSeconds::new(NOW + 300),
    );
    assert!(
        matches!(
            &refused,
            Err(CheckRefused::Refused(LoadRefused::SameSerial { serial })) if serial.value() == 5
        ),
        "{refused:?}"
    );
    assert_eq!(check_on_disk(&manager), text);
    live.publish_zones(Arc::clone(&published.zones), |_| {});
    let taken = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 400, primary()),
        UnixSeconds::new(NOW + 400),
    );
    assert!(matches!(taken, Ok(CheckDone::Checked)), "{taken:?}");
}

/// A copy past its deadline stops the zone `expired`, and a check that works at the serial of the
/// copy serves it again, writes `secondary.checked` and moves the deadline. The controls: an
/// expiry with a deadline that a check already moved leaves the zone serving, and a check of
/// another serial is refused. Break: the compare of the deadline taken out of `expire_copy`, or
/// the publish of the copy again taken out of `checked`.
#[test]
fn an_expired_copy_serves_again_after_a_check_that_works() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let deadline = manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .at();
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), at(NOW)),
        CopyExpired::Moved
    );
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Stopped
    );
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(STOP_EXPIRED)))
    );
    let check = |serial: u32, now: i64| {
        Checked::new(
            Serial::new(serial),
            at(now),
            at(now + i64::from(WEEK)),
            primary(),
        )
    };
    let other = manager.zones().checked(
        &copy_id(),
        &check(6, NOW + 300),
        UnixSeconds::new(NOW + 300),
    );
    assert!(
        matches!(other, Err(CheckRefused::NotHeld { .. })),
        "{other:?}"
    );
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(STOP_EXPIRED)))
    );
    let again = manager.zones().checked(
        &copy_id(),
        &check(5, NOW + 400),
        UnixSeconds::new(NOW + 400),
    );
    assert!(matches!(again, Ok(CheckDone::ServesAgain)), "{again:?}");
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    let text = check_on_disk(&manager).unwrap();
    assert!(text.contains("checked = 2026-10-07T12:06:40Z\n"), "{text}");
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert_eq!(held.deadline().at(), at(NOW + 400 + i64::from(WEEK)));
    let later = manager.zones().checked(
        &copy_id(),
        &check(5, NOW + 500),
        UnixSeconds::new(NOW + 500),
    );
    assert!(matches!(later, Ok(CheckDone::Checked)), "{later:?}");
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Moved
    );
    assert_eq!(stop_in(&live, "copy-test"), Some(None));
}

/// A check whose row fails writes nothing more: the check on the disk, the deadline in memory and
/// the row stay as they were, and so does the last check of the stamp, for a zone that serves its
/// copy with the row lowered by hand, and for one whose revision raised its bounds. The control:
/// the same checks with no failure take. Break: the deadline, the last check or the check written
/// before the row.
#[cfg(debug_assertions)]
#[test]
fn a_check_whose_row_fails_writes_nothing_more() {
    for raised in [false, true] {
        let (_dir, manager, live) = secondary();
        load_soon(&manager, copy_expiring(5, 4_200, ""), NOW + 200);
        match raised {
            true => generation(
                &manager,
                "bounds",
                meta_with(
                    "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nmin_refresh = 7200\n",
                ),
                NOW + 250,
            ),
            false => lower_expire(&manager, 100),
        }
        let row = held_row(&manager);
        let text = check_on_disk(&manager);
        let held = manager.zones().held_copy(&copy_id()).unwrap();
        let (deadline, last_check) = (held.deadline().at(), held.stamp().checked());
        let before = standing(&manager, &live);
        super::copies::fail_next_row(&manager);
        let check = check_from(5, NOW + 300, primary());
        let failed = manager
            .zones()
            .checked(&copy_id(), &check, UnixSeconds::new(NOW + 300));
        assert!(
            matches!(failed, Err(CheckRefused::Row(_))),
            "{raised}: {failed:?}"
        );
        assert_eq!(check_on_disk(&manager), text, "{raised}");
        assert_eq!(held_row(&manager), row, "{raised}");
        let held = manager.zones().held_copy(&copy_id()).unwrap();
        assert_eq!(held.deadline().at(), deadline, "{raised}");
        assert_eq!(held.stamp().checked(), last_check, "{raised}");
        assert_eq!(standing(&manager, &live), before, "{raised}");
        let taken = manager
            .zones()
            .checked(&copy_id(), &check, UnixSeconds::new(NOW + 400));
        assert!(taken.is_ok(), "{raised}: {taken:?}");
        assert_ne!(check_on_disk(&manager), text, "{raised}");
    }
}

/// A check reads the digest of the zone in force before the lock, and under the lock takes it
/// where the set in force holds the very same zone, so a check of a zone that nothing published
/// over computes no digest under the lock. Where a set published between holds another zone, the
/// check computes the digest of that zone under the lock, and here refuses its other records at
/// the serial. Break: the digest computed under the lock each time, or the one read before the
/// lock taken whatever the set in force holds.
#[test]
fn a_check_reads_the_digest_of_the_zone_in_force_before_the_lock() {
    let (_dir, manager, _live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let before = hooks::digests_under_lock();
    let taken = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 300, primary()),
        UnixSeconds::new(NOW + 300),
    );
    assert!(matches!(taken, Ok(CheckDone::Checked)), "{taken:?}");
    assert_eq!(hooks::digests_under_lock(), before);
    hooks::before_next_lock(|manager| {
        let live = manager.live.as_ref().unwrap();
        let published = live.snapshot();
        let other = copy_of(5, "other.copy.test. 300 IN A 192.0.2.12\n").into_zone();
        live.publish_zones(Arc::new(published.zones.with_zone(other).unwrap()), |_| {});
    });
    let refused = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 400, primary()),
        UnixSeconds::new(NOW + 400),
    );
    assert!(
        matches!(
            &refused,
            Err(CheckRefused::Refused(LoadRefused::SameSerial { serial })) if serial.value() == 5
        ),
        "{refused:?}"
    );
    assert_eq!(hooks::digests_under_lock(), before + 1);
}

/// After a check of a zone that serves its copy, and after a revision that changed no value of
/// `zone.toml` and a check after it, the set and the book hold the very zone of the load: neither
/// clones the zone. Break: the copy of the book cloned for the set where its values hold.
#[test]
fn the_set_and_the_book_hold_one_zone_after_a_check() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let loaded = manager.zones().held_copy(&copy_id()).unwrap();
    let checked = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 250, primary()),
        UnixSeconds::new(NOW + 250),
    );
    assert!(matches!(checked, Ok(CheckDone::Checked)), "{checked:?}");
    assert!(super::copy_steps::one_zone(&manager, &live));
    generation(
        &manager,
        "a-comment",
        meta_with("name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\n# the domain controller\n"),
        NOW + 270,
    );
    assert!(super::copy_steps::one_zone(&manager, &live));
    let again = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 300, primary()),
        UnixSeconds::new(NOW + 300),
    );
    assert!(matches!(again, Ok(CheckDone::Checked)), "{again:?}");
    assert!(super::copy_steps::one_zone(&manager, &live));
    let held = manager.zones().held_copy(&copy_id()).unwrap();
    assert!(Arc::ptr_eq(
        held.copy().shared_zone(),
        loaded.copy().shared_zone()
    ));
}

/// A revision that changes a value of `zone.toml` gives the served zone the new value, as it keeps
/// the copy, and the book takes the zone with the new value too, so the two hold one zone still,
/// and a check after it serves on. The control: the zone of the load served with no `query_from`.
/// Break: the values of the revision not set on the copy that it keeps, or the book left with the
/// zone before.
#[test]
fn a_revision_that_changes_a_value_gives_the_served_zone_the_new_value() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let query_from = |live: &Live| -> Option<Vec<String>> {
        let snapshot = live.snapshot();
        let served = snapshot.zones.iter().find(|zone| zone.id() == &copy_id())?;
        let nets = served.overrides().query_from()?;
        Some(nets.iter().map(ToString::to_string).collect())
    };
    assert_eq!(query_from(&live), None);
    generation(
        &manager,
        "query-from",
        meta_with(
            "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nquery_from = [\"192.0.2.0/24\"]\n",
        ),
        NOW + 270,
    );
    assert_eq!(query_from(&live), Some(vec![String::from("192.0.2.0/24")]));
    assert!(super::copy_steps::one_zone(&manager, &live));
    let again = manager.zones().checked(
        &copy_id(),
        &check_from(5, NOW + 300, primary()),
        UnixSeconds::new(NOW + 300),
    );
    assert!(matches!(again, Ok(CheckDone::Checked)), "{again:?}");
    assert_eq!(query_from(&live), Some(vec![String::from("192.0.2.0/24")]));
    assert_eq!(standing(&manager, &live).0, Some((5, None)));
    assert!(super::copy_steps::one_zone(&manager, &live));
}

/// The book charges the zone of a copy once, and the set holds that zone and no second one. A
/// revision that gives the zone 64 networks of `query_from`, which keeps the copy, raises the
/// charge of the book by exactly what it raises the charge of the zone, and not twice that. The
/// control: the networks raise the charge of the zone. Break: the zone counted twice in
/// `Copy::footprint`, which the book charges, or the set given another zone.
#[test]
fn the_book_and_the_set_each_count_the_zone_of_a_copy_once() {
    let (_dir, manager, live) = secondary();
    assert_eq!(manager.zones().copies_footprint(), 0);
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let charge = |manager: &ConfigManager| {
        let held = manager.zones().held_copy(&copy_id()).unwrap();
        let zone = held.copy().zone().footprint();
        (manager.zones().copies_footprint(), zone)
    };
    let (book_before, zone_before) = charge(&manager);
    let networks: Vec<String> = (0..64u8).map(|at| format!("\"10.{at}.0.0/16\"")).collect();
    generation(
        &manager,
        "wide-query-from",
        meta_with(&format!(
            "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nquery_from = [{}]\n",
            networks.join(", ")
        )),
        NOW + 270,
    );
    let (book_after, zone_after) = charge(&manager);
    assert!(
        zone_after > zone_before,
        "the zone charges {zone_before} then {zone_after}"
    );
    assert_eq!(book_after - book_before, zone_after - zone_before);
    assert!(super::copy_steps::one_zone(&manager, &live));
    let snapshot = live.snapshot();
    let set: usize = snapshot
        .zones
        .iter()
        .filter(|served| served.id() == &copy_id())
        .map(zone::Zone::footprint)
        .sum();
    assert_eq!(set, zone_after);
}
