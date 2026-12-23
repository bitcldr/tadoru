//! The marks of the wake of the client identity at the end of a try, read on a zone in memory: a
//! try of the channel of now whose every link failed for want of a key waits for the next show,
//! or is due where a show came during it. A try of an older channel, and a try where a link went
//! out, arm nothing.

use super::super::attempt::{Failure, Tried, Why};
use super::super::identity::waits_for_identity;
use super::super::{Definition, Followed};
use super::*;

/// The primaries A and B of the zone.
const A: ([u8; 4], u16) = ([127, 0, 0, 2], 853);
const B: ([u8; 4], u16) = ([127, 0, 0, 3], 853);

/// A failure of the link to `primary` with `reason`.
fn failed(primary: ([u8; 4], u16), reason: &'static str) -> Failure {
    Failure {
        primary: Some(SocketAddr::from(primary)),
        why: Why::Tls {
            reason,
            words: String::from("words of the test"),
        },
    }
}

/// A zone whose try started at the value 0 of the wake, on the turn `turn` of its channel, whose
/// channel is at the turn 1 now.
fn followed(turn: u64) -> Followed {
    let definition = Definition {
        apex: super::primary::name("copy.test"),
        primaries: vec![SocketAddr::from(A), SocketAddr::from(B)],
        bounds: zone::copy::CopyBounds::DEFAULT,
        zonemd: settings::zones::ZonemdPolicy::Off,
        catalog: false,
        key: None,
        channel: settings::zones::PrimaryChannel::Plain,
    };
    let mut followed = Followed::first(1, definition, None, None, (SystemTime::now(), false));
    followed.channel.turn = 1;
    followed.identity_started = Some((0, turn));
    followed
}

/// The marks after a try of the zone of `turn` that failed with `failures`, where the wake is at
/// `shown` at its end.
fn marks(turn: u64, failures: Vec<Failure>, shown: u64) -> (bool, Option<u64>) {
    let mut followed = followed(turn);
    waits_for_identity(&mut followed, &Tried::failed(failures), shown);
    (followed.identity_due, followed.identity_wait)
}

/// Each link failed for want of a key: the zone waits for the next show, or is due at once where a
/// show came during the try. The control of the two tests below.
#[test]
fn a_try_with_no_key_at_each_primary_waits_or_is_due() {
    let none = || vec![failed(A, "tls-no-identity"), failed(B, "tls-no-identity")];
    assert_eq!(marks(1, none(), 0), (false, Some(0)));
    assert_eq!(marks(1, none(), 1), (true, None));
}

/// A try that missed the key at A, and linked to B with a key shown meanwhile, arms nothing when
/// B fails, because a link went out. Break: arm where any link failed for want of a key (the zone
/// is due at once).
#[test]
fn a_try_where_a_link_went_out_arms_no_wake() {
    let failures = vec![failed(A, "tls-no-identity"), failed(B, "tls-pin")];
    assert_eq!(marks(1, failures, 1), (false, None));
}

/// A try of an older channel arms nothing, also where each link failed for want of a key and a
/// show came during it. Break: no check of the turn of the channel (the zone is due at once).
#[test]
fn a_try_of_an_old_channel_arms_no_wake_in_memory() {
    let none = vec![failed(A, "tls-no-identity"), failed(B, "tls-no-identity")];
    assert_eq!(marks(0, none, 1), (false, None));
}
