//! The seeds of the fuzz targets of the frames, written by the encoder, and what each reads as.
//!
//! - `log_frame_read`: a file of frames. One file of each kind, a segment of the kinds of the
//!   log, the same segment with a torn tail, frames before and after zeros, a frame of a later
//!   version, and a sealed segment with its trailer and its footer.
//! - `frame_body`: a header of version 1 and then an unpacked body, of each kind.
//! - `trailer_read`: the tail of a segment with plain bodies: bytes of frames, the trailer parts
//!   each as a header and its unpacked body, and the footer.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rand::SeedableRng;
use rand::rngs::StdRng;

use super::*;
use crate::OneIn;

/// Each seed: its target, its file name and its bytes.
pub(super) fn all() -> Vec<(&'static str, String, Vec<u8>)> {
    let mut rng = StdRng::seed_from_u64(0x7365_6564);
    let mut bodies = small_bodies();
    bodies.extend(super::rows_tests::seed_bodies(&mut rng));
    bodies.extend(super::counts_tests::seed_bodies(&mut rng));
    bodies.extend(super::trailer_tests::seed_bodies(&mut rng));
    let mut seeds = Vec::new();
    let mut segment = Vec::new();
    for (number, (label, body)) in bodies.iter().enumerate() {
        let frame = write(number as u32, body).unwrap();
        if body.kind().magic() == Magic::Log && body.kind() != Kind::TrailerPart {
            segment.extend_from_slice(&frame);
        }
        seeds.push(("log_frame_read", (*label).to_owned(), frame.clone()));
        seeds.push(("frame_body", (*label).to_owned(), plain(&frame)));
    }
    let torn = segment[..segment.len() - 9].to_vec();
    seeds.push(("log_frame_read", "torn-tail".to_owned(), torn));
    let gap = write(3, &bodies[1].1).unwrap();
    let mut zeros = vec![0; 300];
    zeros.extend_from_slice(&gap);
    seeds.push(("log_frame_read", "zeros-then-a-frame".to_owned(), zeros));
    let mut later = gap.clone();
    later[6] = 2;
    let crc = crc_for(&later).unwrap();
    later[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    seeds.push(("log_frame_read", "a-later-version".to_owned(), later));
    seeds.extend(super::trailer_tests::seed_segments(&mut rng, &segment));
    seeds
}

/// The head, a gap, a run, a mark and a start.
fn small_bodies() -> Vec<(&'static str, Body<'static>)> {
    vec![
        (
            "head",
            Body::Head(Head {
                store: [7; 16],
                segment: 41,
                opened_at: 1_764_633_600_000,
                bound: HeadBound::Open {
                    hour: 1_764_630_000_000,
                    policy: false,
                },
            }),
        ),
        (
            "head-empty",
            Body::Head(Head {
                store: [8; 16],
                segment: 1,
                opened_at: 1_764_633_600_000,
                bound: HeadBound::Empty,
            }),
        ),
        (
            "gap",
            Body::Gap(Gap {
                from_at: 1_764_633_600_000,
                to_at: 1_764_633_660_000,
                rows: None,
                cause: GapCause::Torn,
            }),
        ),
        (
            "run",
            Body::Run(Run {
                first_id: 1 << 30,
                one_in: OneIn::of(10),
            }),
        ),
        ("mark", Body::Mark(Mark::Day(1_764_633_600_000))),
        (
            "start",
            Body::Start(Begin {
                first_id: 1_806_000_000_000 << 10,
                at: 1_764_633_600_000,
            }),
        ),
    ]
}

/// The header of `frame` and its body unpacked: the input of `frame_body` and of the parts of
/// `trailer_read`.
pub(super) fn plain(frame: &[u8]) -> Vec<u8> {
    let header = Header::parse(frame).unwrap();
    let mut unpacked = Vec::new();
    wire::unpack(
        &frame[HEADER_BYTES..],
        header.unpacked_len as usize,
        &mut unpacked,
    )
    .unwrap();
    let mut plain = frame[..HEADER_BYTES].to_vec();
    plain.extend_from_slice(&unpacked);
    plain
}

/// What a seed of `target` reads as, in words: the state of each frame of a scan, the body of a
/// plain frame, or the parts and the join of a trailer. Two seeds that read the same give the
/// same words, whatever bytes zstd chose.
pub(super) fn meaning(target: &str, bytes: &[u8]) -> String {
    match target {
        "log_frame_read" => {
            let mut budget = Budget::of_file(bytes);
            let mut words = Vec::new();
            let mut at = 0;
            while at < bytes.len() {
                let mut unpacked = Vec::new();
                match state(bytes, at, Before::default(), &mut unpacked, &mut budget) {
                    State::Valid { header, body } => {
                        words.push(format!("{:?} {body:?}", header.number));
                        at += header.frame_len();
                    }
                    State::Unsupported(envelope) => {
                        words.push(format!(
                            "unsupported {} {}",
                            envelope.version, envelope.kind
                        ));
                        break;
                    }
                    State::Corrupt {
                        refusal,
                        after: After::Frame(next),
                    } => {
                        words.push(format!("corrupt {refusal:?} to {}", next - at));
                        at = next;
                    }
                    other => {
                        words.push(format!("{other:?}"));
                        break;
                    }
                }
            }
            words.join("\n")
        }
        "frame_body" => match Header::parse(bytes) {
            Ok(header) => format!("{:?}", decode_body(&header, &bytes[HEADER_BYTES..])),
            Err(refusal) => format!("{refusal:?}"),
        },
        _ => super::trailer_tests::meaning_of_a_tail(bytes),
    }
}
