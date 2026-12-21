use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::CopyStamp;
use crate::copy::{Copy, CopyOver, StoredOver};
use crate::{Zone, ZoneId, master};
use dns_proto::Name;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn tcp() -> StoredOver {
    StoredOver::Known(CopyOver::Tcp)
}

fn primary() -> std::net::SocketAddr {
    "192.0.2.53:53".parse().unwrap()
}

const HOME: &str =
    "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";

fn apex() -> Name<'static> {
    Name::from_text("home.arpa").unwrap()
}

fn id() -> ZoneId {
    ZoneId::new("home-arpa").unwrap()
}

/// The copy of `home.arpa`.
fn copy() -> Copy {
    let records = master::read(HOME, &apex()).unwrap().records;
    Copy::whole(id(), apex(), records).unwrap()
}

/// A clone shares the cell of the last check: a move shows for every holder, and the two stay
/// equal. A stamp of the same values with a cell of its own is another stamp.
#[test]
fn a_clone_shares_the_last_check() {
    let stamp = CopyStamp::new(primary(), tcp(), at(1_000), at(1_000));
    let clone = stamp.clone();
    stamp.set_checked(at(1_500));
    assert_eq!(clone.checked(), at(1_500));
    assert_eq!(clone.from(), primary());
    assert_eq!(clone.transferred(), at(1_000));
    assert_eq!(stamp, clone);
    assert_ne!(
        stamp,
        CopyStamp::new(primary(), tcp(), at(1_000), at(1_500))
    );
}

/// The stamp keeps whole seconds, and a check before the transfer, which a clock that stepped back
/// gives, counts as the transfer, at the build and at a move.
#[test]
fn a_check_before_the_transfer_counts_as_the_transfer() {
    let stamp = CopyStamp::new(
        primary(),
        tcp(),
        at(1_000) + Duration::from_millis(700),
        at(900),
    );
    assert_eq!(stamp.transferred(), at(1_000));
    assert_eq!(stamp.checked(), at(1_000));
    stamp.set_checked(at(1_200) + Duration::from_millis(300));
    assert_eq!(stamp.checked(), at(1_200));
    stamp.set_checked(at(10));
    assert_eq!(stamp.checked(), at(1_000));
}

/// The zone of a copy carries the stamp that it was given, and a stop keeps it, so a stopped copy
/// still names its primary and its times. A zone of a file carries none.
#[test]
fn a_stop_keeps_the_stamp() {
    let stamp = CopyStamp::new(primary(), tcp(), at(1_000), at(1_000));
    let copy = copy().with_stamp(&stamp);
    assert_eq!(copy.zone().copy_stamp(), Some(&stamp));
    let same = copy.clone().with_stamp(&stamp);
    assert!(std::sync::Arc::ptr_eq(
        copy.shared_zone(),
        same.shared_zone()
    ));
    let stopped = copy.zone().stopped_from("expired".into());
    assert_eq!(stopped.copy_stamp(), Some(&stamp));
    assert_eq!(stopped.copy_deadline(), None);
    stamp.set_checked(at(2_000));
    assert_eq!(stopped.copy_stamp().unwrap().checked(), at(2_000));
    let file = Zone::read(id(), apex(), HOME).unwrap();
    assert_eq!(file.copy_stamp(), None);
    let unloaded = Zone::unloaded(id(), apex());
    assert_eq!(unloaded.copy_stamp(), None);
}

/// A raised floor holds every later check at or after it for every holder, the end of the transfer
/// stays, and a lower floor raises nothing. Break: the clamp to the end of the transfer.
#[test]
fn a_raised_floor_clamps_the_last_check() {
    let stamp = CopyStamp::new(primary(), tcp(), at(1_000), at(1_000));
    let clone = stamp.clone();
    stamp.raise_floor(at(1_040));
    stamp.raise_floor(at(1_010));
    clone.set_checked(at(1_020));
    assert_eq!(stamp.checked(), at(1_040));
    assert_eq!(stamp.transferred(), at(1_000));
    clone.set_checked(at(1_100));
    assert_eq!(stamp.checked(), at(1_100));
}

/// The stamp holds the transport of its load: two stamps that share one cell and differ in the
/// transport alone are not equal, and a check and a raised floor keep the transport. Break: the
/// transport left out of the equality.
#[test]
fn a_stamp_keeps_the_transport_of_its_load() {
    let tls = StoredOver::Known(CopyOver::Tls);
    let stamp = CopyStamp::new(primary(), tls, at(1_000), at(1_000));
    assert_eq!(stamp.over(), tls);
    let other = CopyStamp {
        over: StoredOver::Unknown,
        ..stamp.clone()
    };
    assert_ne!(stamp, other);
    assert_eq!(
        stamp,
        CopyStamp {
            over: tls,
            ..stamp.clone()
        }
    );
    stamp.set_checked(at(1_500));
    stamp.raise_floor(at(1_600));
    assert_eq!(stamp.over(), tls);
    assert_eq!(stamp.clone().over(), tls);
    assert!(format!("{stamp:?}").contains("over: Known(Tls)"));
}
