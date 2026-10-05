//! Fuzz the reader of a PROXY protocol header.
//!
//! The first octet chooses the carrier: bit 0 set is a datagram, clear is a stream. The rest is
//! what arrived. The target feeds the reader the way a transport does: as many octets as the last
//! call asked for. What this target holds the reader to:
//!
//! - It never panics.
//! - It never asks for an octet past 512 in total.
//! - It never asks for zero octets, so a transport always makes progress.
//! - A complete header names exactly the octets the reader was given, never one past the input.
//! - Where the feed ends, a read of all the octets at once gives the same header or the same
//!   refusal. Where the feed waits for octets the input does not hold, a read of the whole input
//!   gives no header.

#![no_main]

use libfuzzer_sys::fuzz_target;
use server::proxy::{Carrier, LONGEST, Read, read};

fuzz_target!(|data: &[u8]| {
    let Some((&control, input)) = data.split_first() else {
        return;
    };
    let carrier = if control & 1 == 0 {
        Carrier::Stream
    } else {
        Carrier::Datagram
    };

    let mut taken = 0;
    let fed = loop {
        match read(&input[..taken], carrier) {
            Ok(Read::Incomplete { more }) => {
                assert!(more > 0, "asked for no octets after {taken}");
                assert!(taken + more <= LONGEST, "asked past {LONGEST} octets");
                if taken + more > input.len() {
                    // The transport waits for octets that never come, then gives up. The octets
                    // it has cannot make a header, read in any way.
                    let whole = read(input, carrier);
                    assert!(
                        !matches!(whole, Ok(Read::Complete { .. })),
                        "the feed waits and the whole input gave {whole:?}"
                    );
                    return;
                }
                taken += more;
            }
            Ok(Read::Complete { header, length }) => {
                assert_eq!(length, taken, "a header that names octets it was not given");
                break Ok((header, length));
            }
            Err(refusal) => break Err(refusal),
        }
    };

    // A datagram arrives whole, so its reader sees every octet at once.
    let whole = read(input, carrier);
    match (&fed, whole) {
        (
            Ok((header, length)),
            Ok(Read::Complete {
                header: h,
                length: l,
            }),
        ) => {
            assert_eq!(
                (*header, *length),
                (h, l),
                "the whole input reads another header"
            );
        }
        (Ok(_), other) => panic!("the feed completed and the whole input gave {other:?}"),
        (Err(refusal), Err(other)) => {
            assert_eq!(*refusal, other, "another refusal for the whole input");
        }
        (Err(refusal), Ok(other)) => {
            panic!("the feed refused ({refusal}) and the whole input gave {other:?}")
        }
    }
});
