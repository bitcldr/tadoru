//! `from`, `transferred` and `checked` of the copy of a secondary in `GET /api/zones/{id}`: the
//! stamp that the zone of the set carries, which the read takes with no lock. Each test loads and
//! checks through the applier, from the two primaries of [`META`], P0 and P1, at T0 and at T1 at
//! least a second later, so a field that took the wrong primary or the wrong moment shows.

use super::*;

/// The first primary of [`META`].
fn p0() -> SocketAddr {
    "192.0.2.53:53".parse().unwrap()
}

/// The second primary of [`META`].
fn p1() -> SocketAddr {
    "[2001:db8::53]:5300".parse().unwrap()
}

/// The object `copy` of the read of `served`.
async fn copy_row(served: &Served) -> Value {
    served.one().await["secondary"]["copy"].clone()
}

/// The object `copy` of a copy at `serial` from `from`, transferred at `transferred` and last found
/// current at `checked`, with `expires` where the zone serves.
fn row(
    serial: u32,
    from: SocketAddr,
    (transferred, checked): (u64, u64),
    expires: Option<u64>,
) -> Value {
    let mut row = json!({
        "serial": serial,
        "from": from.to_string(),
        "transferred": transferred,
        "checked": checked,
    });
    if let Some(expires) = expires {
        row["expires"] = json!(expires);
    }
    row
}

impl Served {
    /// The check of the copy at `serial` from `from` at `at`, with the deadline of a week, through
    /// the applier.
    fn check(&self, serial: u32, from: SocketAddr, at: u64) -> config::CheckDone {
        let checked = zone_store::secondary_copies::Checked::new(
            dns_proto::Serial::new(serial),
            whole(at),
            whole(at + WEEK),
            from,
        );
        self.manager
            .zones()
            .checked(
                &copy_id(),
                &checked,
                UnixSeconds::new(i64::try_from(now_seconds()).unwrap()),
            )
            .unwrap()
    }

    /// The stamp of the zone that the set serves at `copy-test`, which shares its cell.
    fn stamp(&self) -> zone::copy::CopyStamp {
        self.served_zone().copy_stamp().unwrap().clone()
    }

    /// Whether the book of the applier holds the stamp that the set serves.
    fn book_shares_the_stamp(&self) -> bool {
        let held = self.manager.zones().held_copy(&copy_id()).unwrap();
        held.stamp() == &self.stamp()
    }

    /// The address of the zone that the set of `view` serves at `copy-test`.
    fn zone_in(view: &config::command::view::ZoneView) -> *const zone::Zone {
        view.snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &copy_id() && zone.origin() == zone::Origin::Operator)
            .map(std::ptr::from_ref)
            .unwrap()
    }
}

/// A check from P1 at T1 that finds the serial current moves `checked` to T1 alone: `from` stays P0
/// and `transferred` T0, `expires` takes the check, the set serves the very zone of before, and the
/// book holds its stamp. Break: the check leaves the cell, or the check sets `from`.
#[tokio::test]
async fn a_check_moves_checked_alone() {
    let served = served();
    let t0 = now_seconds() - 100;
    served.load_with(5, "", p0(), t0, config::CopyTransfer::Whole);
    assert_eq!(
        copy_row(&served).await,
        row(5, p0(), (t0, t0), Some(t0 + WEEK))
    );
    let before = served.manager.zones().zone_view().unwrap();
    let t1 = t0 + 40;
    assert_eq!(served.check(5, p1(), t1), config::CheckDone::Checked);
    assert_eq!(
        copy_row(&served).await,
        row(5, p0(), (t0, t1), Some(t1 + WEEK))
    );
    let after = served.manager.zones().zone_view().unwrap();
    assert!(std::ptr::eq(
        Served::zone_in(&before),
        Served::zone_in(&after)
    ));
    assert!(served.book_shares_the_stamp());
    assert_eq!(
        served.manager.zones().held_copy(&copy_id()).unwrap().from(),
        p0()
    );
}

/// A check whose clock stepped back before the transfer leaves `checked` at the transfer, as the
/// reader of `secondary.checked` counts it at a start. Break: no clamp.
#[tokio::test]
async fn a_check_before_the_transfer_leaves_checked_at_the_transfer() {
    let served = served();
    let t0 = now_seconds() - 100;
    served.load_with(5, "", p0(), t0, config::CopyTransfer::Whole);
    assert_eq!(served.check(5, p1(), t0 - 30), config::CheckDone::Checked);
    let copy = copy_row(&served).await;
    assert_eq!(copy["checked"], t0, "{copy}");
    assert_eq!(copy["transferred"], t0, "{copy}");
}

/// A whole transfer from P1 at T1 of the serial and the records that the zone serves keeps the copy
/// that serves: the same zone, `from` P0 and `transferred` T0, with `checked` and `expires` moved
/// to the transfer, and the book holds the stamp of the set. Break: the load leaves `checked`, or
/// it stamps the copy of the transfer, which it does not publish.
#[tokio::test]
async fn a_whole_transfer_at_the_same_serial_moves_checked_alone() {
    let served = served();
    let lines = "www.copy.test. 300 IN A 192.0.2.80\n";
    let t0 = now_seconds() - 100;
    served.load_with(5, lines, p0(), t0, config::CopyTransfer::Whole);
    let before = served.manager.zones().zone_view().unwrap();
    let t1 = t0 + 40;
    let loaded = served.load_with(5, lines, p1(), t1, config::CopyTransfer::Whole);
    assert_eq!(
        loaded,
        config::CopyLoaded::Current {
            serial: dns_proto::Serial::new(5)
        }
    );
    assert_eq!(
        copy_row(&served).await,
        row(5, p0(), (t0, t1), Some(t1 + WEEK))
    );
    let after = served.manager.zones().zone_view().unwrap();
    assert!(std::ptr::eq(
        Served::zone_in(&before),
        Served::zone_in(&after)
    ));
    assert!(served.book_shares_the_stamp());
}

/// An incremental transfer from P1 at T1 brings a copy of its own with a stamp of its own: `from`
/// P1, and `transferred` and `checked` T1. Break: the stamp of the base copy kept.
#[tokio::test]
async fn an_incremental_transfer_stamps_its_own_copy() {
    let served = served();
    let t0 = now_seconds() - 100;
    served.load_with(5, "", p0(), t0, config::CopyTransfer::Whole);
    let t1 = t0 + 40;
    let owners = vec![dns_proto::Name::from_text("www.copy.test").unwrap()];
    served.load_with(
        6,
        "www.copy.test. 300 IN A 192.0.2.80\n",
        p1(),
        t1,
        config::CopyTransfer::Incremental { owners },
    );
    assert_eq!(
        copy_row(&served).await,
        row(6, p1(), (t1, t1), Some(t1 + WEEK))
    );
    assert!(served.book_shares_the_stamp());
}

/// A copy that expired keeps its `from`, `transferred` and `checked`, with no `expires`. A check of
/// P1 at T1 that finds it current moves `checked`, and the zone serves again with the very stamp
/// of before. Break: the stop drops the stamp, or the zone that serves again takes a new one.
#[tokio::test]
async fn an_expired_copy_keeps_its_stamp_and_a_check_moves_it() {
    let served = served();
    let t0 = now_seconds() - 100;
    served.load_with(7, "", p0(), t0, config::CopyTransfer::Whole);
    let stamp = served.stamp();
    served.expire();
    let row_expired = served.one().await;
    assert_eq!(row_expired["serving"], "expired", "{row_expired}");
    assert_eq!(
        row_expired["secondary"]["copy"],
        row(7, p0(), (t0, t0), None)
    );
    let t1 = t0 + 40;
    assert_eq!(served.check(7, p1(), t1), config::CheckDone::ServesAgain);
    let again = served.one().await;
    assert!(again.get("serving").is_none(), "{again}");
    assert_eq!(
        again["secondary"]["copy"],
        row(7, p0(), (t0, t1), Some(t1 + WEEK))
    );
    assert_eq!(served.stamp(), stamp);
    assert!(served.book_shares_the_stamp());
}
