//! The pure parts of the writer of the expiry sweep: the id, the limit, the counts and the outcome
//! of a sweep that writes nothing. The writes, the crashes and the failures are in
//! `command/witness/tests/sweeps.rs`, beside the serial witness that they count from.

use super::*;

fn id() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

fn name(text: &str) -> dns_proto::Name<'static> {
    dns_proto::Name::from_text(text).unwrap()
}

fn record(owner: &str, rdata: dns_proto::RData<'static>) -> dns_proto::Record<'static> {
    dns_proto::Record::new(
        name(owner),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(60).unwrap(),
        rdata,
    )
}

/// The SOA of `example.test` at `serial`.
fn soa(serial: u32) -> dns_proto::Record<'static> {
    record(
        "example.test",
        dns_proto::RData::Soa(dns_proto::Soa {
            mname: name("ns.example.test"),
            rname: name("admin.example.test"),
            serial,
            refresh: 3_600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// An A record of `label.example.test`.
fn host(label: &str, last: u8) -> dns_proto::Record<'static> {
    record(
        &format!("{label}.example.test"),
        dns_proto::RData::A([192, 0, 2, last].into()),
    )
}

/// The id of a sweep is `expiry:` and 32 hex digits, 128 fresh random bits, so two sweeps never
/// share one (ADR-157).
#[test]
fn the_id_of_a_sweep_holds_128_random_bits() {
    let (one, other) = (sweep_id(), sweep_id());
    for drawn in [&one, &other] {
        let hex = drawn.as_str().strip_prefix("expiry:").unwrap();
        assert_eq!(hex.len(), 32, "{drawn}");
        assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()), "{drawn}");
    }
    assert_ne!(one, other);
}

/// The limit is whole seconds since 1970, rounded down. A time before 1970-01-01T00:00:01Z is no
/// limit, and a time past the last mark takes the last mark.
#[test]
fn the_limit_takes_whole_seconds_within_the_range_of_a_mark() {
    let at = |seconds: u64, nanos: u32| {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_nanos(nanos.into())
    };
    assert_eq!(
        limit_of(at(1_803_945_600, 999_999_999)).map(zone::Expiry::get),
        Some(1_803_945_600)
    );
    assert_eq!(limit_of(at(1, 0)).map(zone::Expiry::get), Some(1));
    assert_eq!(limit_of(at(0, 500)), None);
    assert_eq!(
        limit_of(SystemTime::UNIX_EPOCH - Duration::from_secs(5)),
        None
    );
    assert_eq!(
        limit_of(at(zone::Expiry::MAX + 86_400, 0)).map(zone::Expiry::get),
        Some(zone::Expiry::MAX)
    );
}

/// The count of a change leaves out the SOA that it removes and adds again, and counts the
/// records turned off (review SW-P-006).
#[test]
fn the_count_leaves_the_soa_out() {
    let mut change = zone::Change::default();
    change.removed = vec![soa(1), host("old", 10)];
    change.added = vec![soa(2)];
    change.off_removed = vec![host("gone", 11)];
    assert_eq!(removed_by(&change), 2);
    assert_eq!(removed_by(&zone::Change::default()), 0);
}

/// A sweep with nothing due writes nothing. A sweep with due records that no frame holds, and
/// nothing else, is refused for the bound (review SW-P-005, decision 522), with the count that it
/// keeps. A refusal of a rule keeps the records of its change, the SOA left out. The control: the
/// removals give their change.
#[test]
fn a_sweep_that_writes_nothing_says_why() {
    let sweep = |outcome, bound| zone::ExpirySweep {
        outcome,
        left: 0,
        bound,
    };
    assert_eq!(
        change_of(&id(), sweep(zone::SweepOutcome::Nothing, 0)).unwrap_err(),
        ExpiryOutcome::Nothing
    );
    let bound = change_of(&id(), sweep(zone::SweepOutcome::Nothing, 3)).unwrap_err();
    assert!(
        matches!(&bound, ExpiryOutcome::Refused { check: SweepCheck::Bound, kept: 3, reason } if reason.contains("one frame")),
        "{bound:?}"
    );
    let mut change = zone::Change::default();
    change.removed = vec![
        soa(1),
        record(
            "sec.example.test",
            dns_proto::RData::Ns(name("ns.example.test")),
        ),
    ];
    let refused = change_of(
        &id(),
        sweep(
            zone::SweepOutcome::Refused {
                error: zone::ZoneError::NoSoa {
                    id: id(),
                    apex: name("example.test"),
                },
                change,
            },
            0,
        ),
    )
    .unwrap_err();
    assert!(
        matches!(
            refused,
            ExpiryOutcome::Refused {
                check: SweepCheck::Rule,
                kept: 1,
                ..
            }
        ),
        "{refused:?}"
    );
}

/// Each state that blocks a sweep has the word of `state` in "What blocks a sweep", and a zone
/// with no `expiry` to show has none.
#[test]
fn each_state_passed_over_has_its_word() {
    let words = [
        (PassedOver::Off, Some("off")),
        (PassedOver::Stopped, Some("stopped")),
        (PassedOver::Frozen, Some("frozen")),
        (PassedOver::Unsettled, Some("unsettled")),
        (PassedOver::AtFiles, Some("at-files")),
        (PassedOver::Listed, Some("listed")),
        (PassedOver::Received, Some("received")),
        (PassedOver::NotHeld, None),
        (PassedOver::ExpiryOff, None),
    ];
    for (state, word) in words {
        assert_eq!(state.as_str(), word, "{state:?}");
    }
}
