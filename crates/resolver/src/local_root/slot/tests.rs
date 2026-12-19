use std::net::Ipv4Addr;
use std::time::Duration;

use dns_proto::{Algorithm, Class, Dnskey, Name, Record, RecordType, Rrsig, Soa, Ttl, Zonemd};

use super::*;

mod left;
mod out_of_use;

/// The wall clock of the tests, in seconds since 1970: in 2026, where the built-in anchors hold
/// keys.
const NOW: u64 = 1_795_000_000;

/// The earliest expiration of the apex signatures of a copy of [`root`]: a day after [`NOW`].
const SIGNATURES_END: u32 = 1_795_086_400;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(86_400).unwrap(), rdata)
}

fn rrsig(owner: &str, covered: RecordType, expiration: u32) -> Record<'static> {
    let labels = u8::try_from(name(owner).label_count()).unwrap();
    let rrsig = Rrsig::new(
        covered,
        Algorithm::ED25519,
        labels,
        86_400,
        expiration,
        1_790_000_000,
        20326,
        Name::root(),
        vec![1; 64],
    );
    record(owner, RData::Rrsig(rrsig))
}

/// The records of a root of the shape at `serial`, whose ZONEMD digest is `digest` repeated. Its
/// SOA signature ends at [`SIGNATURES_END`] and its DNSKEY signature an hour after it.
fn root(serial: u32, digest: u8) -> Vec<Record<'static>> {
    let soa = Soa {
        mname: name("a.root-servers.net"),
        rname: name("nstld.verisign-grs.com"),
        serial: Serial::new(serial),
        refresh: 1_800,
        retry: 900,
        expire: 604_800,
        minimum: 86_400,
    };
    let key = Dnskey::from_text("257 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
    let zonemd = Zonemd::new(Serial::new(serial), 1, 1, vec![digest; 48]);
    vec![
        record(".", RData::Soa(soa)),
        record(".", RData::Ns(name("a.root-servers.net"))),
        record(".", RData::Dnskey(key)),
        record(".", RData::Zonemd(zonemd)),
        rrsig(".", RecordType::SOA, SIGNATURES_END),
        rrsig(".", RecordType::DNSKEY, SIGNATURES_END + 3_600),
        record("net", RData::Ns(name("a.root-servers.net"))),
        record("a.root-servers.net", RData::A(Ipv4Addr::new(198, 41, 0, 4))),
    ]
}

pub(super) fn index(serial: u32, digest: u8) -> Arc<RootIndex> {
    Arc::new(RootIndex::build(&root(serial, digest)).unwrap())
}

/// A deadline of the wall clock, which passes at its second.
struct Deadline(SystemTime);

impl CopyExpiry for Deadline {
    fn expired(&self, now: SystemTime) -> bool {
        now >= self.0
    }
}

/// A deadline that never passes in these tests.
pub(super) fn far() -> Arc<dyn CopyExpiry> {
    Arc::new(Deadline(at(NOW + 365 * 86_400)))
}

fn generation(value: u64) -> CopyGeneration {
    CopyGeneration::new(value)
}

/// The generation in force at [`NOW`], with a checked clock and the built-in anchors, or the
/// reason it is not in force.
fn in_force(slot: &LocalRoot) -> Result<(u32, CopyGeneration), Unused> {
    let anchors = TrustAnchors::built_in(at(NOW));
    let validating = Validating {
        anchors: &anchors,
        wall: Wall::Checked(SerialTime::from_unix(NOW)),
    };
    slot.in_force(at(NOW), Some(validating))
        .map(|installed| (installed.index().serial().value(), installed.generation()))
}

/// An install with a generation below the highest seen is refused, and the copy in force stays.
/// One above it goes in.
#[test]
fn an_install_below_the_highest_generation_is_refused() {
    let slot = LocalRoot::new();
    slot.install(index(10, 1), far(), generation(5), Origin::Load)
        .unwrap();
    assert_eq!(
        slot.install(index(11, 1), far(), generation(4), Origin::Load),
        Err(Stale::Behind {
            given: generation(4),
            highest: generation(5),
        }),
    );
    assert_eq!(in_force(&slot), Ok((10, generation(5))));
    slot.install(index(12, 1), far(), generation(6), Origin::Load)
        .unwrap();
    assert_eq!(in_force(&slot), Ok((12, generation(6))));
}

/// A revision that turns the zone off between the load and the install wins: its withdraw has the
/// higher generation, so the install of the older load is refused, and the slot stays empty.
#[test]
fn a_withdraw_of_a_later_revision_refuses_the_install_of_an_older_load() {
    let slot = LocalRoot::new();
    slot.withdraw_for(generation(8), Revised::Off);
    assert_eq!(
        slot.install(index(10, 1), far(), generation(7), Origin::Load),
        Err(Stale::Behind {
            given: generation(7),
            highest: generation(8),
        }),
    );
    assert_eq!(in_force(&slot), Err(Unused::Off));
}

/// One revision cannot both take the local root out of use and make it usable, so an install at
/// the generation of a withdraw is refused. The next generation goes in.
#[test]
fn an_install_at_the_generation_of_a_withdraw_is_refused() {
    let slot = LocalRoot::new();
    slot.install(index(10, 1), far(), generation(3), Origin::Load)
        .unwrap();
    slot.withdraw_for(generation(4), Revised::Forwarding);
    assert_eq!(
        slot.install(index(10, 1), far(), generation(4), Origin::Book),
        Err(Stale::Revised {
            generation: generation(4),
        }),
    );
    assert_eq!(in_force(&slot), Err(Unused::Forwarding));
    slot.install(index(10, 1), far(), generation(5), Origin::Book)
        .unwrap();
    assert_eq!(in_force(&slot), Ok((10, generation(5))));
}

/// Two installs at one generation both go in: only a withdraw of a revision closes a generation.
#[test]
fn an_install_at_the_generation_of_an_install_goes_in() {
    let slot = LocalRoot::new();
    slot.install(index(10, 1), far(), generation(3), Origin::Book)
        .unwrap();
    slot.install(index(11, 1), far(), generation(3), Origin::Book)
        .unwrap();
    assert_eq!(in_force(&slot), Ok((11, generation(3))));
}

/// A withdraw of a generation below the highest changes nothing. One at it takes the copy out.
#[test]
fn a_withdraw_below_the_highest_generation_changes_nothing() {
    let slot = LocalRoot::new();
    slot.install(index(10, 1), far(), generation(6), Origin::Load)
        .unwrap();
    slot.withdraw_for(generation(5), Revised::Off);
    assert_eq!(in_force(&slot), Ok((10, generation(6))));
    slot.withdraw_for(generation(6), Revised::NotValidating);
    assert_eq!(in_force(&slot), Err(Unused::NotValidating));
}

/// `withdraw_judged` with an index that is no longer in force withdraws nothing, and the copy
/// installed since stays. With the index in force, it withdraws it.
#[test]
fn withdraw_judged_with_an_index_no_longer_in_force_withdraws_nothing() {
    let slot = LocalRoot::new();
    let judged = index(10, 1);
    slot.install(Arc::clone(&judged), far(), generation(1), Origin::Load)
        .unwrap();
    let newer = index(11, 2);
    slot.install(Arc::clone(&newer), far(), generation(2), Origin::Load)
        .unwrap();
    let detail = "com. DS: the RRSIG does not verify";
    assert_ne!(
        slot.withdraw_judged(&judged, Withdrawn::new(at(NOW), detail)),
        Met::InForce
    );
    assert_eq!(in_force(&slot), Ok((11, generation(2))));
    assert_eq!(slot.report(at(NOW), None).withdrawn, None);

    // An index of the same records, but another `Arc`, is not the index that the walk read.
    assert_ne!(
        slot.withdraw_judged(&index(11, 2), Withdrawn::new(at(NOW), detail)),
        Met::InForce
    );
    assert_eq!(in_force(&slot), Ok((11, generation(2))));

    assert_eq!(
        slot.withdraw_judged(&newer, Withdrawn::new(at(NOW), detail)),
        Met::InForce
    );
    assert_eq!(in_force(&slot), Err(Unused::Withdrawn));
    // Nothing is in force, so a second withdraw of the same index withdraws nothing.
    assert_ne!(
        slot.withdraw_judged(&newer, Withdrawn::new(at(NOW), detail)),
        Met::InForce
    );
}

/// The watch of the withdraws moves once for each copy whose failure drops what it proved, and
/// for nothing else. A copy that left force moves it at its first failure (`Left`), the copy in
/// force at its withdraw (`InForce`), and a second failure of either moves nothing (`Judged`), in
/// any order of the failures of A and B. An install and a withdraw of a revision move nothing, and
/// a copy that a revision deleted moves it once at its first failure. Breaks: no move on `Left`;
/// the list keeps the latest failure alone, so the second failure of A moves it again; no add in
/// the arm of the copy in force, so the second failure of B moves it again; a move on `Judged`; a
/// move on an install or on a withdraw of a revision; the list cleared at an install or a
/// revision, so a walk that still holds A moves it again.
#[test]
fn the_watch_moves_once_for_each_copy_whose_failure_drops_what_it_proved() {
    let slot = LocalRoot::new();
    let mut withdraws = slot.withdraws();
    let detail = "com. DS failed validation: signature";
    let fail =
        |index: &Arc<RootIndex>| slot.withdraw_judged(index, Withdrawn::new(at(NOW), detail));
    let a = index(10, 1);
    slot.install(Arc::clone(&a), far(), generation(1), Origin::Load)
        .unwrap();
    let b = index(11, 2);
    slot.install(Arc::clone(&b), far(), generation(2), Origin::Load)
        .unwrap();
    assert!(!withdraws.has_changed().unwrap(), "installs");
    for (copy, met, count) in [
        (&a, Met::Left, Some(1)),
        (&b, Met::InForce, Some(2)),
        (&a, Met::Judged, None),
        (&b, Met::Judged, None),
    ] {
        assert_eq!(fail(copy), met);
        match count {
            Some(count) => {
                assert!(withdraws.has_changed().unwrap(), "{met:?}");
                assert_eq!(*withdraws.borrow_and_update(), count);
            }
            None => assert!(!withdraws.has_changed().unwrap(), "{met:?}"),
        }
    }
    // A and B, which a walk still holds, stay judged across a revision and an install.
    let judged_again = |after: &str| {
        for copy in [&a, &b] {
            assert_eq!(fail(copy), Met::Judged, "{after}");
        }
        assert!(!withdraws.has_changed().unwrap(), "{after}");
    };
    slot.withdraw_for(generation(3), Revised::Off);
    judged_again("a revision");
    let c = index(12, 3);
    slot.install(Arc::clone(&c), far(), generation(4), Origin::Load)
        .unwrap();
    judged_again("an install");
    slot.withdraw_for(generation(5), Revised::Deleted);
    judged_again("a revision that deletes");
    assert!(!withdraws.has_changed().unwrap(), "revisions and installs");
    assert_eq!(fail(&c), Met::Left);
    assert_eq!(*withdraws.borrow_and_update(), 3);
    assert_eq!(fail(&c), Met::Judged);
    assert!(!withdraws.has_changed().unwrap(), "a second failure of C");
}

/// What `withdraw_judged` meets: the copy in force, which it withdraws, and then the same index
/// as met already. An index that an install took out of force is met as left the first time, and
/// as met already after. Breaks: meet a left copy as left each time. Meet a withdrawn copy as left.
#[test]
fn withdraw_judged_says_what_it_met() {
    let slot = LocalRoot::new();
    let reason = || Withdrawn::new(at(NOW), "com. DS failed validation: signature");
    let first = index(10, 1);
    slot.install(Arc::clone(&first), far(), generation(1), Origin::Load)
        .unwrap();
    let second = index(11, 2);
    slot.install(Arc::clone(&second), far(), generation(2), Origin::Load)
        .unwrap();
    assert_eq!(slot.withdraw_judged(&first, reason()), Met::Left);
    assert_eq!(slot.withdraw_judged(&first, reason()), Met::Judged);
    assert_eq!(slot.withdraw_judged(&second, reason()), Met::InForce);
    assert_eq!(slot.withdraw_judged(&second, reason()), Met::Judged);
    assert_eq!(in_force(&slot), Err(Unused::Withdrawn));
}

/// The copy that the walk withdrew is refused from the book, also after a revision takes the zone
/// out of use and the next makes it usable again. A load of the same copy puts it in force.
#[test]
fn the_withdrawn_copy_is_refused_from_the_book_and_taken_after_a_load() {
    let slot = LocalRoot::new();
    let judged = index(10, 1);
    slot.install(Arc::clone(&judged), far(), generation(1), Origin::Load)
        .unwrap();
    assert_eq!(
        slot.withdraw_judged(&judged, Withdrawn::new(at(NOW), "bogus")),
        Met::InForce
    );
    assert_eq!(
        slot.install(index(10, 1), far(), generation(2), Origin::Book),
        Err(Stale::Withdrawn {
            serial: Serial::new(10),
        }),
    );
    slot.withdraw_for(generation(3), Revised::Off);
    assert_eq!(
        slot.install(index(10, 1), far(), generation(4), Origin::Book),
        Err(Stale::Withdrawn {
            serial: Serial::new(10),
        }),
    );
    // The refusal above the highest generation says again that the walk withdrew the copy.
    assert_eq!(in_force(&slot), Err(Unused::Withdrawn));
    slot.install(index(10, 1), far(), generation(5), Origin::Load)
        .unwrap();
    assert_eq!(in_force(&slot), Ok((10, generation(5))));
    // The load cleared the mark, so the book takes the same copy again.
    slot.install(index(10, 1), far(), generation(6), Origin::Book)
        .unwrap();
    assert_eq!(in_force(&slot), Ok((10, generation(6))));
}

/// The mark is the pair of the serial and the ZONEMD digest: the book takes a copy of another
/// serial, and one of the same serial with another digest.
#[test]
fn the_book_takes_a_copy_that_is_not_the_withdrawn_pair() {
    for (serial, digest) in [(11, 1), (10, 2)] {
        let slot = LocalRoot::new();
        let judged = index(10, 1);
        slot.install(Arc::clone(&judged), far(), generation(1), Origin::Load)
            .unwrap();
        assert_eq!(
            slot.withdraw_judged(&judged, Withdrawn::new(at(NOW), "bogus")),
            Met::InForce
        );
        slot.install(index(serial, digest), far(), generation(2), Origin::Book)
            .unwrap();
        assert_eq!(in_force(&slot), Ok((serial, generation(2))), "{serial}");
    }
}

/// The expiry stops at the end of the apex signatures where that comes before the deadline. The
/// copy holds at the second of the expiration itself, and stops the second after.
#[test]
fn the_expiry_stops_at_the_end_of_the_apex_signatures() {
    let slot = LocalRoot::new();
    slot.install(index(10, 1), far(), generation(1), Origin::Load)
        .unwrap();
    let anchors = TrustAnchors::built_in(at(NOW));
    let end = u64::from(SIGNATURES_END);
    let use_at = |seconds: u64| {
        let validating = Validating {
            anchors: &anchors,
            wall: Wall::Checked(SerialTime::from_unix(seconds)),
        };
        slot.in_force(at(seconds), Some(validating)).map(|_| ())
    };
    assert_eq!(use_at(end), Ok(()));
    assert_eq!(use_at(end + 1), Err(Unused::Expired));
}

/// A deadline that comes before the end of the signatures stops the copy at the deadline.
#[test]
fn the_expiry_stops_at_a_deadline_before_the_end_of_the_signatures() {
    let slot = LocalRoot::new();
    let deadline = Arc::new(Deadline(at(NOW + 60)));
    slot.install(index(10, 1), deadline, generation(1), Origin::Load)
        .unwrap();
    let anchors = TrustAnchors::built_in(at(NOW));
    let use_at = |seconds: u64| {
        let validating = Validating {
            anchors: &anchors,
            wall: Wall::Checked(SerialTime::from_unix(seconds)),
        };
        slot.in_force(at(seconds), Some(validating)).map(|_| ())
    };
    assert_eq!(use_at(NOW + 59), Ok(()));
    assert_eq!(use_at(NOW + 60), Err(Unused::Expired));
}

/// A wall clock before 1970 has no time to judge the signatures against, so the copy is expired.
#[test]
fn a_wall_clock_before_1970_expires_the_copy() {
    assert!(signatures_ended(
        SerialTime::new(SIGNATURES_END),
        UNIX_EPOCH - Duration::from_secs(1),
    ));
    // Half the circle away has no serial order, so it has ended too.
    let half = u64::from(SIGNATURES_END) + (1 << 31);
    assert!(signatures_ended(SerialTime::new(SIGNATURES_END), at(half)));
    assert!(!signatures_ended(SerialTime::new(SIGNATURES_END), at(NOW)));
}

/// Under `Wall::Unconfirmed` and `Implausible` the copy is not in force, and under `Checked` it
/// is.
#[test]
fn only_a_checked_clock_puts_the_copy_in_force() {
    let slot = LocalRoot::new();
    slot.install(index(10, 1), far(), generation(1), Origin::Load)
        .unwrap();
    let anchors = TrustAnchors::built_in(at(NOW));
    let now = SerialTime::from_unix(NOW);
    let cases = [
        (Wall::Unconfirmed(now), Err(Unused::Clock)),
        (Wall::Implausible, Err(Unused::Clock)),
        (Wall::Checked(now), Ok(10)),
    ];
    for (wall, expected) in cases {
        let validating = Validating {
            anchors: &anchors,
            wall,
        };
        let got = slot
            .in_force(at(NOW), Some(validating))
            .map(|installed| installed.index().serial().value());
        assert_eq!(got, expected, "{wall:?}");
    }
}

/// Anchors that hold no key never put the copy in force: a deleted trust point, which makes every
/// answer Indeterminate, and an empty list. The built-in keys do.
#[test]
fn anchors_with_no_key_keep_the_copy_out_of_force() {
    let slot = LocalRoot::new();
    slot.install(index(10, 1), far(), generation(1), Origin::Load)
        .unwrap();
    let wall = Wall::Checked(SerialTime::from_unix(NOW));
    let cases = [
        (TrustAnchors::deleted(), Err(Unused::NoAnchor)),
        (TrustAnchors::keys(Vec::new()), Err(Unused::NoAnchor)),
        (TrustAnchors::built_in(at(NOW)), Ok(10)),
    ];
    for (anchors, expected) in cases {
        let validating = Validating {
            anchors: &anchors,
            wall,
        };
        let got = slot
            .in_force(at(NOW), Some(validating))
            .map(|installed| installed.index().serial().value());
        assert_eq!(got, expected, "{anchors:?}");
    }
}

/// A walk that holds no validator never reads the copy.
#[test]
fn a_walk_without_a_validator_never_reads_the_copy() {
    let slot = LocalRoot::new();
    slot.install(index(10, 1), far(), generation(1), Origin::Load)
        .unwrap();
    assert_eq!(
        slot.in_force(at(NOW), None).map(|_| ()),
        Err(Unused::NotValidating)
    );
}

/// The reasons come in the order of the read of the zone: an expired copy reads `expired`, even
/// with no validator and a clock that the gate does not trust.
#[test]
fn an_expired_copy_reads_expired_before_any_other_reason() {
    let slot = LocalRoot::new();
    let deadline = Arc::new(Deadline(at(NOW)));
    slot.install(index(10, 1), deadline, generation(1), Origin::Load)
        .unwrap();
    assert_eq!(
        slot.in_force(at(NOW), None).map(|_| ()),
        Err(Unused::Expired)
    );
    let anchors = TrustAnchors::deleted();
    let validating = Validating {
        anchors: &anchors,
        wall: Wall::Implausible,
    };
    assert_eq!(
        slot.in_force(at(NOW), Some(validating)).map(|_| ()),
        Err(Unused::Expired)
    );
}

/// The report of each state: a new slot, a copy in force, a copy the walk withdrew, a revision
/// that turns the zone off, one that deletes it, and the install that clears the withdraw.
#[test]
fn the_report_follows_each_state() {
    let slot = LocalRoot::new();
    let anchors = TrustAnchors::built_in(at(NOW));
    let validating = Some(Validating {
        anchors: &anchors,
        wall: Wall::Checked(SerialTime::from_unix(NOW)),
    });
    let report = |slot: &LocalRoot| slot.report(at(NOW), validating);
    let unloaded = LocalRootReport {
        unused: Some(Unused::Unloaded),
        serial: None,
        withdrawn: None,
        out_since: None,
    };
    assert_eq!(report(&slot), unloaded);
    assert!(!report(&slot).in_use());

    let judged = index(10, 1);
    slot.install(Arc::clone(&judged), far(), generation(1), Origin::Load)
        .unwrap();
    let in_use = report(&slot);
    assert!(in_use.in_use());
    assert_eq!(
        in_use,
        LocalRootReport {
            unused: None,
            serial: Some(Serial::new(10)),
            withdrawn: None,
            out_since: None,
        }
    );
    // The report reads the conditions of the use too.
    assert_eq!(
        slot.report(at(NOW), None).unused,
        Some(Unused::NotValidating)
    );

    let withdrawn = Withdrawn::new(at(NOW - 5), "com. DS: the RRSIG does not verify");
    assert_eq!(
        slot.withdraw_judged(&judged, withdrawn.clone()),
        Met::InForce
    );
    assert_eq!(
        report(&slot),
        LocalRootReport {
            unused: Some(Unused::Withdrawn),
            serial: Some(Serial::new(10)),
            withdrawn: Some(withdrawn.clone()),
            out_since: None,
        }
    );

    slot.withdraw_for(generation(2), Revised::Off);
    assert_eq!(
        report(&slot),
        LocalRootReport {
            unused: Some(Unused::Off),
            serial: Some(Serial::new(10)),
            withdrawn: Some(withdrawn),
            out_since: None,
        }
    );

    slot.install(index(11, 1), far(), generation(3), Origin::Load)
        .unwrap();
    assert_eq!(
        report(&slot),
        LocalRootReport {
            unused: None,
            serial: Some(Serial::new(11)),
            withdrawn: None,
            out_since: None,
        }
    );

    slot.withdraw_for(generation(4), Revised::Deleted);
    assert_eq!(report(&slot), unloaded);
}

/// After a withdraw of the walk, a revision that takes the zone out of use and the next that makes
/// it usable again: the book offers the withdrawn copy at a generation above the highest. The slot
/// refuses it, takes the generation and reports `withdrawn` again, so the read does not say
/// `forwarding` until the next serial. An install behind that generation is refused, one at it
/// goes in, and a later load goes in too. A refusal at or below the highest changes nothing.
/// Break: the fix taken out, so the report stays `forwarding`.
#[test]
fn a_refused_install_of_the_book_above_the_highest_reports_withdrawn() {
    let slot = LocalRoot::new();
    let judged = index(10, 1);
    slot.install(Arc::clone(&judged), far(), generation(1), Origin::Load)
        .unwrap();
    assert_eq!(
        slot.withdraw_judged(&judged, Withdrawn::new(at(NOW), "bogus")),
        Met::InForce
    );
    slot.withdraw_for(generation(2), Revised::Forwarding);
    assert_eq!(slot.report(at(NOW), None).unused, Some(Unused::Forwarding));
    assert_eq!(
        slot.install(index(10, 1), far(), generation(3), Origin::Book),
        Err(Stale::Withdrawn {
            serial: Serial::new(10),
        }),
    );
    let report = slot.report(at(NOW), None);
    assert_eq!(report.unused, Some(Unused::Withdrawn));
    assert_eq!(report.serial, Some(Serial::new(10)));
    assert_eq!(report.withdrawn, Some(Withdrawn::new(at(NOW), "bogus")));
    // The generation of the refusal is now the highest.
    assert_eq!(
        slot.install(index(11, 2), far(), generation(2), Origin::Load),
        Err(Stale::Behind {
            given: generation(2),
            highest: generation(3),
        }),
    );
    // A refusal at the highest changes nothing: the report stays.
    assert_eq!(
        slot.install(index(10, 1), far(), generation(3), Origin::Book),
        Err(Stale::Withdrawn {
            serial: Serial::new(10),
        }),
    );
    assert_eq!(slot.report(at(NOW), None), report);
    // Another copy at that generation goes in, as does a later load.
    slot.install(index(11, 2), far(), generation(3), Origin::Book)
        .unwrap();
    assert_eq!(in_force(&slot), Ok((11, generation(3))));
    slot.install(index(12, 3), far(), generation(4), Origin::Load)
        .unwrap();
    assert_eq!(in_force(&slot), Ok((12, generation(4))));

    // A refusal below the highest changes nothing either.
    let slot = LocalRoot::new();
    slot.install(Arc::clone(&judged), far(), generation(1), Origin::Load)
        .unwrap();
    slot.withdraw_judged(&judged, Withdrawn::new(at(NOW), "bogus"));
    slot.withdraw_for(generation(5), Revised::Forwarding);
    assert_eq!(
        slot.install(index(10, 1), far(), generation(4), Origin::Book),
        Err(Stale::Behind {
            given: generation(4),
            highest: generation(5),
        }),
    );
    assert_eq!(slot.report(at(NOW), None).unused, Some(Unused::Forwarding));
}

/// A deleted zone reports as a slot with no copy, even where the walk withdrew its copy: no serial
/// and no withdraw. A zone that is turned off keeps both, so the book does not put the copy back.
#[test]
fn a_deleted_zone_forgets_the_withdrawn_copy() {
    let unloaded = LocalRootReport {
        unused: Some(Unused::Unloaded),
        serial: None,
        withdrawn: None,
        out_since: None,
    };
    let judged = index(10, 1);
    let slot = LocalRoot::new();
    slot.install(Arc::clone(&judged), far(), generation(1), Origin::Load)
        .unwrap();
    assert_eq!(
        slot.withdraw_judged(&judged, Withdrawn::new(at(NOW), "bogus")),
        Met::InForce
    );
    slot.withdraw_for(generation(2), Revised::Deleted);
    assert_eq!(slot.report(at(NOW), None), unloaded);

    // The control: the same steps with the zone turned off keep the serial and the withdraw.
    let slot = LocalRoot::new();
    slot.install(Arc::clone(&judged), far(), generation(1), Origin::Load)
        .unwrap();
    assert_eq!(
        slot.withdraw_judged(&judged, Withdrawn::new(at(NOW), "bogus")),
        Met::InForce
    );
    slot.withdraw_for(generation(2), Revised::Off);
    let report = slot.report(at(NOW), None);
    assert_eq!(report.unused, Some(Unused::Off));
    assert_eq!(report.serial, Some(Serial::new(10)));
    assert_eq!(report.withdrawn, Some(Withdrawn::new(at(NOW), "bogus")));
}

/// The serial of the report covers only the copy in force or the copy that the walk withdrew. A
/// zone made idle by a revision reports none: the slot keeps no copy for it, and the read of the
/// zone takes that serial from the book of the applier.
#[test]
fn an_idle_zone_reports_no_serial() {
    let slot = LocalRoot::new();
    slot.install(index(10, 1), far(), generation(1), Origin::Load)
        .unwrap();
    assert_eq!(slot.report(at(NOW), None).serial, Some(Serial::new(10)));
    slot.withdraw_for(generation(2), Revised::Forwarding);
    assert_eq!(
        slot.report(at(NOW), None),
        LocalRootReport {
            unused: Some(Unused::Forwarding),
            serial: None,
            withdrawn: None,
            out_since: None,
        }
    );
}

/// Each reason has the word of the read of the zone.
#[test]
fn each_reason_has_its_word() {
    let words = [
        (Unused::Off, "off"),
        (Unused::Forwarding, "forwarding"),
        (Unused::NotValidating, "not-validating"),
        (Unused::Unloaded, "unloaded"),
        (Unused::Expired, "expired"),
        (Unused::Withdrawn, "withdrawn"),
        (Unused::NoAnchor, "no-anchor"),
        (Unused::Clock, "clock"),
    ];
    for (unused, word) in words {
        assert_eq!(unused.label(), word);
    }
}

/// A revision reads as the reason of the read: off, idle for either cause, and a deleted zone as
/// one with no copy.
#[test]
fn each_revision_reads_as_its_reason() {
    let cases = [
        (Revised::Off, Unused::Off),
        (Revised::Forwarding, Unused::Forwarding),
        (Revised::NotValidating, Unused::NotValidating),
        (Revised::Deleted, Unused::Unloaded),
    ];
    for (revised, expected) in cases {
        let slot = LocalRoot::new();
        slot.install(index(10, 1), far(), generation(1), Origin::Load)
            .unwrap();
        slot.withdraw_for(generation(2), revised);
        assert_eq!(in_force(&slot), Err(expected), "{revised:?}");
    }
}

/// The detail of a withdraw keeps 512 bytes at most, cut on a character, so a name of many
/// characters of two bytes never splits one.
#[test]
fn the_detail_of_a_withdraw_is_cut_on_a_character() {
    let short = Withdrawn::new(at(NOW), "short");
    assert_eq!(short.detail(), "short");
    assert_eq!(short.at(), at(NOW));
    let exact = "a".repeat(512);
    assert_eq!(Withdrawn::new(at(NOW), &exact).detail(), exact);
    let long = format!("{exact}b");
    assert_eq!(Withdrawn::new(at(NOW), &long).detail(), exact);
    // 511 bytes of `a`, then a character of two bytes across the 512th byte.
    let across = format!("{}é", "a".repeat(511));
    assert_eq!(Withdrawn::new(at(NOW), &across).detail(), "a".repeat(511));
}

/// The words of each refusal of an install.
#[test]
fn each_refusal_of_an_install_has_its_words() {
    let cases = [
        (
            Stale::Behind {
                given: generation(4),
                highest: generation(5),
            },
            "the copy of generation 4 is behind generation 5 of the local root",
        ),
        (
            Stale::Revised {
                generation: generation(4),
            },
            "generation 4 of the local root took it out of use",
        ),
        (
            Stale::Withdrawn {
                serial: Serial::new(2_026_113_000),
            },
            "the copy of serial 2026113000 is the one that the walk withdrew, and no copy loaded \
             since",
        ),
    ];
    for (stale, words) in cases {
        assert_eq!(stale.to_string(), words);
    }
}

/// One step of a sequence of writes of the slot.
#[derive(Debug, Clone, Copy)]
enum Step {
    Install(u64, Origin, usize),
    WithdrawFor(u64),
    /// A withdraw of the walk of one of the two copies.
    Judge(usize),
}

/// Over every sequence of four writes of three generations and two copies, the rules hold:
///
/// - An install that goes in has a generation at or above each generation written before it, and
///   above that of a withdraw of a revision that was the last write at its generation.
/// - The copy in force is the one of the last install that went in, at its generation, and no
///   withdraw that took effect came after it.
/// - A withdraw of a revision at or above every generation seen leaves nothing in force.
/// - The book never installs the copy that the walk withdrew, until a load clears the mark.
#[test]
fn every_short_sequence_of_writes_keeps_the_rules() {
    let copies = [index(10, 1), index(11, 2)];
    let mut steps = Vec::new();
    for generation in 1..=3 {
        for origin in [Origin::Load, Origin::Book] {
            for copy in 0..copies.len() {
                steps.push(Step::Install(generation, origin, copy));
            }
        }
        steps.push(Step::WithdrawFor(generation));
    }
    steps.extend((0..copies.len()).map(Step::Judge));
    let count = steps.len();
    for code in 0..count.pow(4) {
        let sequence: Vec<Step> = (0..4)
            .map(|place| steps[(code / count.pow(place)) % count])
            .collect();
        check_sequence(&copies, &sequence);
    }
}

fn check_sequence(copies: &[Arc<RootIndex>; 2], sequence: &[Step]) {
    let slot = LocalRoot::new();
    // Each generation written, with whether the last write at the highest was a withdraw.
    let mut seen: Option<(u64, bool)> = None;
    // The copy and generation of the last install that went in, while it stays in force.
    let mut current: Option<(usize, u64)> = None;
    // The copy that the walk withdrew, until an install goes in.
    let mut judged: Option<usize> = None;
    for &step in sequence {
        match step {
            Step::Install(value, origin, copy) => {
                let went_in = slot
                    .install(Arc::clone(&copies[copy]), far(), generation(value), origin)
                    .is_ok();
                let above = seen.is_none_or(|(highest, _)| value > highest);
                let generation_allows = match seen {
                    None => true,
                    Some((highest, revised)) => above || (value == highest && !revised),
                };
                let marked = origin == Origin::Book && judged == Some(copy);
                assert_eq!(went_in, generation_allows && !marked, "{sequence:?}");
                if went_in {
                    seen = Some((value, false));
                    current = Some((copy, value));
                    judged = None;
                } else if marked && above {
                    // The refusal of the withdrawn copy above the highest takes its generation.
                    seen = Some((value, false));
                }
            }
            Step::WithdrawFor(value) => {
                slot.withdraw_for(generation(value), Revised::Off);
                if seen.is_none_or(|(highest, _)| value >= highest) {
                    seen = Some((value, true));
                    current = None;
                }
            }
            Step::Judge(copy) => {
                let withdrew = slot
                    .withdraw_judged(&copies[copy], Withdrawn::new(at(NOW), "bogus"))
                    == Met::InForce;
                let in_force = current.is_some_and(|(held, _)| held == copy);
                assert_eq!(withdrew, in_force, "{sequence:?}");
                if withdrew {
                    current = None;
                    judged = Some(copy);
                }
            }
        }
        let expected =
            current.map(|(copy, value)| (copies[copy].serial().value(), generation(value)));
        assert_eq!(in_force(&slot).ok(), expected, "{sequence:?}");
    }
}

/// A walk that reads the slot while the task installs reads one whole copy, the old one or the
/// new one, never a copy with the generation of the other.
#[test]
fn a_read_during_installs_sees_one_whole_copy() {
    let slot = LocalRoot::new();
    slot.install(index(1, 1), far(), generation(1), Origin::Load)
        .unwrap();
    let copies: Vec<Arc<RootIndex>> = (2..=200).map(|serial| index(serial, 1)).collect();
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut last = 0;
            for _ in 0..20_000 {
                let (serial, generation) = in_force(&slot).unwrap();
                assert_eq!(u64::from(serial), generation.value());
                assert!(generation.value() >= last, "the generation went back");
                last = generation.value();
            }
        });
        for copy in copies {
            let value = u64::from(copy.serial().value());
            slot.install(copy, far(), generation(value), Origin::Load)
                .unwrap();
        }
        reader.join().unwrap();
    });
}
