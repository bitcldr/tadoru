//! The bytes under the frames (`wire.rs`): the CRC and the varints against literals written by
//! hand.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::wire::{Crc, In, Out};

/// The CRC is CRC-32 of IEEE 802.3: the check value of its catalogue for "123456789".
/// Break: start the register at 0 in place of all ones.
#[test]
fn the_crc_gives_the_check_value_of_crc_32() {
    assert_eq!(Crc::new().add(b"123456789").value(), 0xCBF4_3926);
    assert_eq!(Crc::new().add(b"1234").add(b"56789").value(), 0xCBF4_3926);
}

/// The largest value of a column that can be empty has no room for its 1, and is written as the
/// one below it: the compare of `write` then refuses its body.
#[test]
fn the_largest_value_of_a_column_that_can_be_empty_is_written_as_the_one_below() {
    let mut largest = Out::default();
    largest.some(Some(u64::MAX));
    let mut below = Out::default();
    below.some(Some(u64::MAX - 1));
    assert_eq!(largest.0, below.0);
    let mut none = Out::default();
    none.some(None);
    assert_eq!(none.0, [0]);
}

/// The varints are LEB128: seven bits a byte, the low group first, and the zigzag of a signed
/// value puts its sign in bit 0.
#[test]
fn varints_take_the_bytes_of_leb128() {
    let mut out = Out::default();
    out.varint(300);
    out.varint(0);
    out.varint(u64::MAX);
    out.signed(-1);
    out.signed(1);
    out.signed(-64);
    assert_eq!(
        out.0,
        [
            0xAC, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x01,
            0x02, 0x7F
        ]
    );
    let mut stream = In::new(&out.0, 0);
    assert_eq!(stream.varint(), Ok(300));
    assert_eq!(stream.varint(), Ok(0));
    assert_eq!(stream.varint(), Ok(u64::MAX));
    assert_eq!(stream.signed(), Ok(-1));
    assert_eq!(stream.signed(), Ok(1));
    assert_eq!(stream.signed(), Ok(-64));
    assert_eq!(stream.end(), Ok(()));
}
