//! Fuzz the reader of the frames of a file of the log: any bytes in, and each frame is valid,
//! unsupported, a torn tail or corrupt, and never a panic.
//!
//! A file of the log is written by this server and read back at each start, and a damaged disk
//! can hold anything there. The target walks the input as a scan of a start does, with one budget
//! for the file: from a valid frame to the next, and from a corrupt frame to the intact frame that
//! its look ahead found.
//!
//! A mutation of a frame would almost always break its CRC, and the reader would stop there. So
//! the mutator writes the CRC of each frame again after each change, along the lengths of the
//! frames, and the inputs reach the zstd, the table of streams and the body.
//!
//! What it holds the reader to:
//!
//! - It answers, for every input, and the scan checks no more bytes than its budget.
//! - A valid body writes again, and the frame that it writes reads back to the same body. Only a
//!   body past a bound of the frame can fail to write again.
//! - A frame that is unsupported is of a later version.
//! - After a torn tail, or a corrupt frame with nothing after it, no place of the rest of the
//!   file reads. A corrupt frame that names the next intact frame names the first place after it
//!   that reads.

#![no_main]

use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};
use query_log::frame::{
    self, After, Before, Body, Budget, CRC_AT, Envelope, Kind, Read, Refusal, State, Unwritable,
};

/// Whether this build decodes the body of `kind`: a frame of a kind that it does not decode yet is
/// unsupported, as a frame of a later version is.
const fn decoded(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Head
            | Kind::Gap
            | Kind::Run
            | Kind::Mark
            | Kind::Rows
            | Kind::Counts
            | Kind::Seal
            | Kind::HourlyLists
            | Kind::DailyLists
    )
}

/// Whether any place of `file` from `from` up to `to` holds a frame that reads alone.
fn reads_between(file: &[u8], from: usize, to: usize) -> Option<usize> {
    let mut scratch = Vec::new();
    (from..to).find(|place| frame::read(file, *place, Before::default(), &mut scratch).is_ok())
}

fuzz_target!(|data: &[u8]| {
    let mut budget = Budget::of_file(data);
    let mut at = 0;
    let mut before = Before::default();
    for _ in 0..64 {
        if at >= data.len() {
            break;
        }
        let mut unpacked = Vec::new();
        match frame::state(data, at, before, &mut unpacked, &mut budget) {
            State::Valid { header, body } => {
                match frame::write(header.number, &body) {
                    Ok(again) => {
                        let mut second = Vec::new();
                        match frame::read(&again, 0, Before::default(), &mut second) {
                            Ok(Read::Valid { body: back, .. }) => assert_eq!(back, body),
                            other => panic!("a frame that write gave does not read: {other:?}"),
                        }
                    }
                    Err(Unwritable::Refused(
                        Refusal::UnpackedLength(_) | Refusal::BodyLength(_),
                    )) => {}
                    Err(error) => panic!("a valid body does not write again: {error}"),
                }
                before.number = Some(header.number);
                if let Body::Rows(_) = body {
                    before.last_id = Some(header.last_id);
                }
                at += header.frame_len();
            }
            State::Unsupported(envelope) => {
                assert!(
                    envelope.version > frame::VERSION
                        || Kind::of_code(envelope.kind).is_some_and(|kind| !decoded(kind))
                );
                break;
            }
            State::TornTail
            | State::Corrupt {
                after: After::Nothing,
                ..
            } => {
                assert_eq!(reads_between(data, at + 1, data.len()), None);
                break;
            }
            State::Corrupt {
                after: After::Frame(next),
                ..
            } => {
                assert!(next > at, "the look ahead went back");
                assert_eq!(reads_between(data, at + 1, next + 1), Some(next));
                at = next;
            }
            State::Corrupt {
                after: After::Unknown,
                ..
            } => break,
        }
    }
    assert!(budget.spent() <= data.len() * 4 + frame::MAX_FRAME);
});

fuzz_mutator!(
    |data: &mut [u8], size: usize, max_size: usize, _seed: u32| {
        let size = fuzzer_mutate(data, size, max_size);
        reseal(&mut data[..size]);
        size
    }
);

/// The CRC of each frame of `file` written again, from the first along their lengths, while
/// each envelope reads and fits.
fn reseal(file: &mut [u8]) {
    let mut at = 0;
    while let Some(rest) = file.get_mut(at..) {
        let Some(crc) = frame::crc_for(rest) else {
            return;
        };
        rest[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
        let Ok(envelope) = Envelope::parse(rest) else {
            return;
        };
        at += envelope.frame_len().max(1);
    }
}
