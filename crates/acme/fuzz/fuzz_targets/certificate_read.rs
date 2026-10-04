//! Fuzz the reader of an issued certificate: any bytes in, four fields or an error out, and never
//! a panic.
//!
//! The certificate comes from an ACME authority, which is a host somebody else runs. So this is
//! code that meets bytes nobody here wrote, and it follows the rule of `dns-proto`.
//!
//! What this target holds the reader to:
//!
//! - It never panics, and a length past the input is an error.
//! - A time it reads lies between 1950 and the end of 9999, which are the bounds of the two time
//!   forms of RFC 5280 section 4.1.2.5.
//! - A key identifier and a serial number it reads are slices of the input.
//!
//! `docs/08-encrypted-transports/06-acme.md` has the fields.

#![no_main]

use acme::der::read_leaf;
use libfuzzer_sys::fuzz_target;

/// 1950-01-01T00:00:00Z, the first moment a UTCTime names.
const EARLIEST: i64 = -631_152_000;
/// 9999-12-31T23:59:59Z, the last moment a GeneralizedTime of four digits names.
const LATEST: i64 = 253_402_300_799;

fuzz_target!(|data: &[u8]| {
    let Ok(leaf) = read_leaf(data) else {
        return;
    };
    for time in [leaf.not_before, leaf.not_after] {
        assert!((EARLIEST..=LATEST).contains(&time), "a time of {time}");
    }
    let inside =
        |field: &[u8]| field.is_empty() || data.windows(field.len()).any(|part| part == field);
    assert!(
        inside(&leaf.serial),
        "a serial number that is not in the input"
    );
    if let Some(id) = &leaf.authority_key_id {
        assert!(inside(id), "a key identifier that is not in the input");
    }
});
