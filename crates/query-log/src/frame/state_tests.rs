//! The four states of a frame in its file (`frame.rs`): valid, unsupported, a torn tail and
//! corrupt, and the budget of the scan of a file.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn gap(number: u32) -> Vec<u8> {
    write(
        number,
        &Body::Gap(Gap {
            from_at: 1,
            to_at: 2,
            rows: None,
            cause: GapCause::Lost,
        }),
    )
    .unwrap()
}

/// A frame of version 2, of a kind that this build does not know, with a longer header.
fn later() -> Vec<u8> {
    let mut frame = gap(9);
    frame[4..6].copy_from_slice(&900u16.to_le_bytes());
    frame[6..8].copy_from_slice(&2u16.to_le_bytes());
    frame[8..12].copy_from_slice(&120u32.to_le_bytes());
    frame.splice(104..104, [0xAB; 16]);
    let crc = crc_for(&frame).unwrap();
    frame[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    frame
}

/// The state of the frame at `at`, with the kind of a valid one.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Valid(Kind),
    Unsupported(u16),
    TornTail,
    Corrupt(Refusal, After),
}

fn seen(file: &[u8], at: usize) -> Seen {
    let mut unpacked = Vec::new();
    match state(
        file,
        at,
        Before::default(),
        &mut unpacked,
        &mut Budget::of_file(file),
    ) {
        State::Valid { header, .. } => Seen::Valid(header.kind),
        State::Unsupported(envelope) => Seen::Unsupported(envelope.version),
        State::TornTail => Seen::TornTail,
        State::Corrupt { refusal, after } => Seen::Corrupt(refusal, after),
    }
}

/// A frame of a later version is unsupported where its envelope and its CRC hold, whatever its
/// kind and its header. With its CRC damaged it is a frame that does not read: the last one of a
/// file is a torn tail, and one before an intact frame is corrupt.
/// Break: drop the test of the version in `read`, and the frame of version 2 is corrupt.
#[test]
fn a_frame_of_a_later_version_is_unsupported() {
    let frame = later();
    assert_eq!(seen(&frame, 0), Seen::Unsupported(2));
    let mut damaged = frame.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert_eq!(seen(&damaged, 0), Seen::TornTail);
    let next = damaged.len();
    damaged.extend_from_slice(&gap(1));
    assert_eq!(
        seen(&damaged, 0),
        Seen::Corrupt(Refusal::Crc, After::Frame(next))
    );
}

/// An append that did not finish is a torn tail: a frame cut anywhere, a header cut before its
/// 32 bytes, or zeros to the end.
/// Break: drop the test of `Refusal::PastEnd` in `state`.
#[test]
fn an_append_that_did_not_finish_is_a_torn_tail() {
    let mut file = gap(0);
    let first = file.len();
    file.extend_from_slice(&gap(1));
    assert_eq!(seen(&file, first), Seen::Valid(Kind::Gap));
    for cut in [
        first + 1,
        first + 20,
        first + 31,
        first + 104,
        file.len() - 1,
    ] {
        assert_eq!(seen(&file[..cut], first), Seen::TornTail, "a cut at {cut}");
        assert_eq!(
            seen(&file[..cut], 0),
            Seen::Valid(Kind::Gap),
            "the frame before the cut"
        );
    }
    let mut zeros = gap(0);
    zeros.extend_from_slice(&[0; 4096]);
    assert_eq!(seen(&zeros, first), Seen::TornTail, "zeros to the end");
}

/// Zeros with a frame after them are corrupt, and so is a damaged length in the middle of a
/// file: the next intact frame is found after them.
/// Break: start the look ahead 300 bytes after the start of the frame, not at the byte after it.
#[test]
fn damage_before_an_intact_frame_is_corrupt() {
    let mut file = vec![0; 300];
    let next = file.len();
    file.extend_from_slice(&gap(4));
    assert_eq!(
        seen(&file, 0),
        Seen::Corrupt(Refusal::Magic, After::Frame(next)),
        "a header of zeros with a frame after it"
    );

    let mut file = gap(0);
    let next = file.len();
    file.extend_from_slice(&gap(1));
    file[12..16].copy_from_slice(&(1u32 << 20).to_le_bytes());
    assert_eq!(
        seen(&file, 0),
        Seen::Corrupt(Refusal::PastEnd, After::Frame(next)),
        "a length past the end of the file, with an intact frame after it"
    );
    file[12..16].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(
        seen(&file, 0),
        Seen::Corrupt(Refusal::Crc, After::Frame(next))
    );
}

/// A corrupt frame with only an unsupported frame after it stays corrupt: an unsupported frame
/// is intact, so nothing before it is ever cut.
#[test]
fn an_unsupported_frame_after_damage_keeps_it_corrupt() {
    let mut file = gap(0);
    file[110] ^= 0xff;
    let next = file.len();
    file.extend_from_slice(&later());
    assert_eq!(
        seen(&file, 0),
        Seen::Corrupt(Refusal::Crc, After::Frame(next))
    );
    assert_eq!(seen(&file, next), Seen::Unsupported(2));
}

/// A last frame of its full length whose CRC fails, with no intact frame after it, is a torn
/// tail: a cut of the power in the middle of its append leaves its pages in any state. With
/// zeros after it, the same. With other bytes after it, it is corrupt.
/// Break: drop the arm of `Refusal::Crc` in `state`.
#[test]
fn a_last_frame_of_its_full_length_whose_crc_fails_is_a_torn_tail() {
    let mut file = gap(0);
    let first = file.len();
    file.extend_from_slice(&gap(1));
    let last = file.len() - 1;
    file[last] ^= 1;
    assert_eq!(seen(&file, first), Seen::TornTail);
    assert_eq!(
        seen(&file, 0),
        Seen::Valid(Kind::Gap),
        "the frame before it"
    );
    let mut zeros = file.clone();
    zeros.extend_from_slice(&[0; 300]);
    assert_eq!(seen(&zeros, first), Seen::TornTail);
    let mut other = file.clone();
    other.extend_from_slice(&[0xEE; 300]);
    assert_eq!(
        seen(&other, first),
        Seen::Corrupt(Refusal::Crc, After::Nothing)
    );
}

/// A unit of the hostile file of the budget: a candidate that claims the rest of the file, with
/// a CRC that fails, then a gap frame that reads, then bytes that hold no magic.
fn hostile(units: usize, pad: usize) -> Vec<u8> {
    let frame = gap(0);
    let mut file = Vec::new();
    for _ in 0..units {
        file.extend_from_slice(&frame[..32]);
        file.extend_from_slice(&gap(0));
        file.resize(file.len() + pad, 0xEE);
    }
    // Each candidate claims the bytes from its end to the end of the file.
    let mut at = 0;
    let step = 32 + frame.len() + pad;
    while at < file.len() {
        let claim = (file.len() - at - 32).min(MAX_BODY) as u32;
        file[at + 8..at + 12].copy_from_slice(&32u32.to_le_bytes());
        file[at + 12..at + 16].copy_from_slice(&claim.to_le_bytes());
        at += step;
    }
    file
}

/// A scan of a file of many units, each with a candidate that claims the rest of the file and a
/// frame after it that reads, checks at most four times the file and one frame of the largest
/// size in all, the frame at each place included. It then ends with nothing known after it.
/// Break: give each call of `state` a budget of its own, and the scan checks each claim: more
/// than 50 times the file.
#[test]
fn a_scan_of_a_file_keeps_one_budget() {
    let file = hostile(200, 20 << 10);
    let mut budget = Budget::of_file(&file);
    let mut at = 0;
    let mut valid = 0;
    let mut end = None;
    while at < file.len() {
        let mut unpacked = Vec::new();
        match state(&file, at, Before::default(), &mut unpacked, &mut budget) {
            State::Valid { header, .. } => {
                valid += 1;
                at += header.frame_len();
            }
            State::Corrupt {
                after: After::Frame(next),
                ..
            } => at = next,
            other => {
                end = Some(format!("{other:?}"));
                break;
            }
        }
    }
    assert!(
        budget.spent() <= 4 * file.len() + MAX_FRAME,
        "{} bytes checked of a file of {}",
        budget.spent(),
        file.len()
    );
    assert!(
        valid > 2,
        "the scan read {valid} frames before its budget ran out"
    );
    assert_eq!(
        end.as_deref(),
        Some("Corrupt { refusal: Budget, after: Unknown }")
    );
}

/// A damaged frame whose look ahead uses the budget up is corrupt as `Refusal::Budget`, with
/// nothing known after it: not as its own refusal.
/// Break: give the refusal of the frame in place of `Refusal::Budget` where the look ahead runs out.
#[test]
fn a_look_ahead_that_uses_the_budget_up_gives_the_refusal_of_the_budget() {
    let mut file = gap(0);
    file[110] ^= 0xff;
    let mut candidate = gap(0)[..32].to_vec();
    candidate[8..12].copy_from_slice(&32u32.to_le_bytes());
    candidate[12..16].copy_from_slice(&(1u32 << 20).to_le_bytes());
    while file.len() < 4 << 20 {
        file.extend_from_slice(&candidate);
        file.resize(file.len() + (64 << 10) - 32, 0xEE);
    }
    assert_eq!(
        seen(&file, 0),
        Seen::Corrupt(Refusal::Budget, After::Unknown)
    );
}

/// A frame that reads costs the budget nothing. A frame that a look ahead found is charged once,
/// as a candidate, and not again when the scan reads it: a damaged frame and the frame after it
/// cost the damaged frame and one candidate.
/// Break: charge each frame that the scan reads.
#[test]
fn a_frame_that_reads_costs_the_budget_nothing() {
    let mut file = gap(0);
    file[110] ^= 0xff;
    let next = file.len();
    file.extend_from_slice(&gap(1));
    let mut budget = Budget::of_file(&file);
    let mut unpacked = Vec::new();
    assert_eq!(
        state(&file, 0, Before::default(), &mut unpacked, &mut budget),
        State::Corrupt {
            refusal: Refusal::Crc,
            after: After::Frame(next)
        }
    );
    let charged = next + gap(1).len() + 14;
    assert_eq!(
        budget.spent(),
        charged,
        "the damaged frame and one candidate"
    );
    let mut unpacked = Vec::new();
    assert!(matches!(
        state(&file, next, Before::default(), &mut unpacked, &mut budget),
        State::Valid { .. }
    ));
    assert_eq!(
        budget.spent(),
        charged,
        "the frame that the look ahead found"
    );
}

/// A frame of each kind of the log and of the rollups after a damaged frame is found by its look
/// ahead, and no cut crosses it: a gap that claims the whole file, then a counts frame or a
/// trailer part. The two frames are fixtures written by the encoder of each kind, so a stage that
/// does not decode a kind yet holds them too: a frame of a kind that a build does not decode is
/// intact, as a frame of a later version is.
#[test]
fn a_frame_of_each_kind_after_a_damaged_frame_is_found() {
    for (fixture, kind) in [
        (&include_bytes!("fixtures/counts.frame")[..], Kind::Counts),
        (
            &include_bytes!("fixtures/trailer-part.frame")[..],
            Kind::TrailerPart,
        ),
    ] {
        let mut file = gap(0);
        let next = file.len();
        file.extend_from_slice(fixture);
        let claim = (file.len() - HEADER_BYTES) as u32;
        file[12..16].copy_from_slice(&claim.to_le_bytes());
        assert_eq!(
            seen(&file, 0),
            Seen::Corrupt(Refusal::Crc, After::Frame(next))
        );
        assert_eq!(seen(&file, next), Seen::Valid(kind));
    }
}

/// A common file of one damaged frame costs its scan little more than the file: the frame, its
/// one candidate, and the frame after it.
#[test]
fn a_common_scan_spends_little_of_its_budget() {
    let mut common = gap(0);
    common[110] ^= 0xff;
    let next = common.len();
    common.extend_from_slice(&gap(1));
    let mut budget = Budget::of_file(&common);
    assert_eq!(look_ahead(&common, 1, &mut budget), After::Frame(next));
    assert_eq!(
        budget.spent(),
        gap(1).len() + 14,
        "one candidate: its frame and its unpacked body"
    );
}
