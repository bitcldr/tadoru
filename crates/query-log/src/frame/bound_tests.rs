//! The bound of a head: each state reads back to itself. A head of the form before the bound is
//! refused. So are a code that no state has, an hour that is not at the start of an hour, and a
//! byte past the bound. A write never gives a head that does not read back.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::body_tests::{frame_of, of, stream};
use super::wire::Out;
use super::*;
use crate::HOUR_MS;

const STORE: [u8; 16] = [3; 16];

fn head(bound: HeadBound) -> Head {
    Head {
        store: STORE,
        segment: 12,
        opened_at: 1_796_256_000_123,
        bound,
    }
}

/// The body of a head, as `encode_head` writes it, with `tail` after `opened_at` in place of the
/// bound.
fn head_frame(tail: impl FnOnce(&mut Out)) -> Vec<u8> {
    let mut out = Out::default();
    out.bytes(&STORE);
    out.varint(12);
    out.signed(1_796_256_000_123);
    tail(&mut out);
    frame_of(Header::empty(Kind::Head), &[out])
}

/// The least and the greatest start of an hour that an `i64` holds.
fn extreme_hours() -> [i64; 2] {
    [
        i64::MIN.div_euclid(HOUR_MS).saturating_add(1) * HOUR_MS,
        i64::MAX.div_euclid(HOUR_MS) * HOUR_MS,
    ]
}

/// Each state of the bound reads back to itself: `Unknown`, `Empty`, `Open` at zero, at the least
/// and at the greatest start of an hour, and `Open` of the policy. Break: a decoder that reads no
/// bound and gives `Unknown` fails each state but the first.
#[test]
fn each_bound_of_a_head_reads_back_to_itself() {
    let [least, most] = extreme_hours();
    let mut bounds = vec![HeadBound::Unknown, HeadBound::Empty];
    for hour in [0, least, most, 1_796_256_000_000] {
        for policy in [false, true] {
            bounds.push(HeadBound::Open { hour, policy });
        }
    }
    for bound in bounds {
        let frame = write(0, &Body::Head(head(bound))).unwrap();
        let mut unpacked = Vec::new();
        let Read::Valid { body, .. } = read(&frame, 0, Before::default(), &mut unpacked).unwrap()
        else {
            panic!("{bound:?} does not read");
        };
        assert_eq!(body, Body::Head(head(bound)), "{bound:?}");
    }
}

/// A head of the form before the bound, with nothing after `opened_at`, is refused: no clock hour
/// stands in for the bound that it lacks. So are a code past the four states, an hour that is not
/// at the start of an hour, and a byte past the bound. The control, the same bytes with the code
/// of `Empty`, reads. Break: a decoder that takes a head with no bound as `Unknown`.
#[test]
fn a_head_with_no_bound_or_a_bound_that_does_not_hold_is_refused() {
    assert_eq!(of(&head_frame(|out| out.byte(1))), Ok(Kind::Head));
    assert_eq!(of(&head_frame(|_| {})), stream(0, Fault::Short));
    assert_eq!(of(&head_frame(|out| out.byte(4))), stream(0, Fault::Code));
    for hour in [1, HOUR_MS - 1, HOUR_MS + 1, -1] {
        for code in [2, 3] {
            let frame = head_frame(|out| {
                out.byte(code);
                out.signed(hour);
            });
            assert_eq!(of(&frame), stream(0, Fault::Align), "{hour} {code}");
        }
    }
    let frame = head_frame(|out| {
        out.byte(2);
        out.signed(HOUR_MS);
        out.byte(0);
    });
    assert_eq!(of(&frame), stream(0, Fault::Left));
}

/// The write of a head whose `Open` hour is not at the start of an hour is refused, as the head
/// reads back to nothing: `i64::MIN`, `i64::MIN + 1`, and one millisecond past an hour. Break: an
/// encoder that rounds the hour down writes a head that reads as another body.
#[test]
fn a_head_whose_hour_is_not_at_the_start_of_an_hour_is_not_written() {
    for hour in [i64::MIN, i64::MIN + 1, 1_796_256_000_001] {
        for policy in [false, true] {
            let written = write(0, &Body::Head(head(HeadBound::Open { hour, policy })));
            assert!(
                matches!(
                    written,
                    Err(Unwritable::Refused(Refusal::Stream {
                        fault: Fault::Align,
                        ..
                    }))
                ),
                "{hour} {policy}: {written:?}"
            );
        }
    }
}
