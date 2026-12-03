//! Each rule of the envelope and of the table of a valid frame refuses its frame (`frame.rs`).
//! Every test changes one thing of a frame that reads, writes its CRC again so that the rule and
//! not the CRC refuses it, and holds the frame without the change as its control. The helpers
//! here serve the tests of the rules of each kind as well.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::wire::Out;
use super::*;

/// The frame of `header` and `streams` packed, with its lengths and its CRC.
pub(super) fn frame_of(mut header: Header, streams: &[Out]) -> Vec<u8> {
    let unpacked = wire::join(streams);
    let packed = wire::pack(&unpacked).unwrap();
    header.unpacked_len = unpacked.len() as u32;
    header.body_len = packed.len() as u32;
    header.frame(&packed)
}

/// The frame of `header` with `packed` as its body as it is.
fn frame_packed(mut header: Header, packed: &[u8], unpacked_len: usize) -> Vec<u8> {
    header.unpacked_len = unpacked_len as u32;
    header.body_len = packed.len() as u32;
    header.frame(packed)
}

/// The CRC of `frame` written again after a change.
pub(super) fn reseal(frame: &mut [u8]) {
    let crc = crc_for(frame).unwrap();
    frame[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
}

pub(super) fn refusal(frame: &[u8], before: Before) -> Result<Kind, Refusal> {
    let mut unpacked = Vec::new();
    match read(frame, 0, before, &mut unpacked)? {
        Read::Valid { body, .. } => Ok(body.kind()),
        Read::Unsupported(_) => panic!("a frame of version 1 is unsupported"),
    }
}

pub(super) fn of(frame: &[u8]) -> Result<Kind, Refusal> {
    refusal(frame, Before::default())
}

pub(super) fn stream(stream: u16, fault: Fault) -> Result<Kind, Refusal> {
    Err(Refusal::Stream { stream, fault })
}

fn gap_frame() -> Vec<u8> {
    write(
        3,
        &Body::Gap(Gap {
            from_at: 10,
            to_at: 20,
            rows: Some(5),
            cause: GapCause::Dropped,
        }),
    )
    .unwrap()
}

/// Break for each test below: drop the check that its comment names, and the change reads.
#[test]
fn the_control_reads() {
    assert_eq!(of(&gap_frame()), Ok(Kind::Gap));
}

/// The magic, and a kind of that magic.
#[test]
fn a_magic_and_a_kind_of_it() {
    let mut frame = gap_frame();
    frame[0..4].copy_from_slice(b"TQX1");
    assert_eq!(of(&frame), Err(Refusal::Magic));
    let mut frame = gap_frame();
    frame[0..4].copy_from_slice(b"TQR1");
    reseal(&mut frame);
    assert_eq!(
        of(&frame),
        Err(Refusal::Kind(4)),
        "a gap is no kind of a month file"
    );
    let mut frame = gap_frame();
    frame[4..6].copy_from_slice(&77u16.to_le_bytes());
    reseal(&mut frame);
    assert_eq!(of(&frame), Err(Refusal::Kind(77)));
}

/// A version that this build reads, and the length of the header of that version.
#[test]
fn a_version_and_the_length_of_its_header() {
    let mut frame = gap_frame();
    frame[6..8].copy_from_slice(&0u16.to_le_bytes());
    reseal(&mut frame);
    assert_eq!(of(&frame), Err(Refusal::Version(0)));
    let mut frame = gap_frame();
    frame[8..12].copy_from_slice(&105u32.to_le_bytes());
    frame.push(0);
    reseal(&mut frame);
    assert_eq!(of(&frame), Err(Refusal::HeaderLength(105)));
    for length in [31u32, 257] {
        let mut frame = gap_frame();
        frame[8..12].copy_from_slice(&length.to_le_bytes());
        assert_eq!(of(&frame), Err(Refusal::HeaderLength(length)));
    }
}

/// The lengths of the body and of the rows keep their bounds in every version, and a kind that
/// holds no row holds none.
#[test]
fn the_bounds_of_the_envelope() {
    let mut frame = gap_frame();
    frame[12..16].copy_from_slice(&((6 << 20) + 1u32).to_le_bytes());
    assert_eq!(of(&frame), Err(Refusal::BodyLength((6 << 20) + 1)));
    let mut frame = gap_frame();
    frame[16..20].copy_from_slice(&((5 << 20) + 1u32).to_le_bytes());
    assert_eq!(of(&frame), Err(Refusal::UnpackedLength((5 << 20) + 1)));
    let mut frame = gap_frame();
    frame[20..24].copy_from_slice(&4097u32.to_le_bytes());
    assert_eq!(of(&frame), Err(Refusal::Rows(4097)));
    let mut frame = gap_frame();
    frame[20..24].copy_from_slice(&1u32.to_le_bytes());
    reseal(&mut frame);
    assert_eq!(of(&frame), Err(Refusal::Rows(1)), "a gap holds no row");
}

/// A kind that holds no row holds 0 in each field of the rows of its header.
/// Break: drop the test of `Refusal::Zero` in `decode_body`.
#[test]
fn a_kind_with_no_rows_has_its_fields_of_rows_at_zero() {
    for at in [32, 40, 48, 56, 64, 68, 72, 103] {
        let mut frame = gap_frame();
        frame[at] = 1;
        reseal(&mut frame);
        assert_eq!(of(&frame), Err(Refusal::Zero), "a byte at {at}");
    }
}

/// The frame inside the file, and the CRC.
#[test]
fn inside_the_file_and_the_crc() {
    let frame = gap_frame();
    assert_eq!(of(&frame[..frame.len() - 1]), Err(Refusal::PastEnd));
    assert_eq!(of(&frame[..20]), Err(Refusal::PastEnd));
    let mut frame = gap_frame();
    *frame.last_mut().unwrap() ^= 1;
    assert_eq!(of(&frame), Err(Refusal::Crc));
    let mut frame = gap_frame();
    frame[40] ^= 1;
    assert_eq!(
        of(&frame),
        Err(Refusal::Crc),
        "a field of the header after the fixed bytes"
    );
}

/// A number past the number of the valid frame before it.
#[test]
fn a_number_past_the_one_before() {
    let frame = gap_frame();
    let before = |number| Before {
        number: Some(number),
        last_id: None,
    };
    assert_eq!(refusal(&frame, before(2)), Ok(Kind::Gap));
    assert_eq!(
        refusal(&frame, before(3)),
        Err(Refusal::Number {
            number: 3,
            before: 3
        })
    );
}

/// A zstd window of 4 MiB at most, one regular frame of zstd, and its stated size exactly. The
/// frames of zstd here are written by hand (RFC 8878 section 3.1.1): the magic, the descriptor,
/// a window or a size, and one raw block.
#[test]
fn the_window_and_the_size_of_zstd() {
    let unpacked = wire::join(&[small::encode_gap(&Gap {
        from_at: 0,
        to_at: 0,
        rows: None,
        cause: GapCause::Lost,
    })]);
    let header = Header::empty(Kind::Gap);
    let hand = |descriptor: &[u8], block_type: u32| {
        let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD];
        frame.extend_from_slice(descriptor);
        let block = ((unpacked.len() as u32) << 3) | (block_type << 1) | 1;
        frame.extend_from_slice(&block.to_le_bytes()[..3]);
        frame.extend_from_slice(&unpacked);
        frame
    };
    let size = unpacked.len() as u8;
    // A single segment, with its size in one byte.
    let sized = hand(&[0x20, size], 0);
    assert_eq!(
        of(&frame_packed(header, &sized, unpacked.len())),
        Ok(Kind::Gap)
    );
    // No size, and a window of 2^(10 + 13) bytes, then of 2^(10 + 12).
    assert_eq!(
        of(&frame_packed(
            header,
            &hand(&[0x00, 13 << 3], 0),
            unpacked.len()
        )),
        Err(Refusal::Window(8 << 20))
    );
    assert_eq!(
        of(&frame_packed(
            header,
            &hand(&[0x00, 12 << 3], 0),
            unpacked.len()
        )),
        Err(Refusal::Unpacked),
        "a window of 4 MiB and no size stated"
    );
    assert_eq!(
        of(&frame_packed(header, &sized, unpacked.len() - 1)),
        Err(Refusal::Unpacked),
        "another size stated"
    );
    let mut twice = sized.clone();
    twice.extend_from_slice(&sized);
    assert_eq!(
        of(&frame_packed(header, &twice, unpacked.len())),
        Err(Refusal::Packed)
    );
    let mut skippable = vec![0x50, 0x2A, 0x4D, 0x18, 1, 0, 0, 0, 0];
    skippable.extend_from_slice(&sized);
    assert_eq!(
        of(&frame_packed(header, &skippable, unpacked.len())),
        Err(Refusal::Packed)
    );
    assert_eq!(
        of(&frame_packed(
            header,
            &hand(&[0x20, size], 3),
            unpacked.len()
        )),
        Err(Refusal::Packed),
        "a block of the reserved type"
    );
}

/// The table of streams: its count of the kind, each stream inside the body, none that overlap,
/// and the streams and the table the whole body.
#[test]
fn the_table_of_streams() {
    let gap = small::encode_gap(&Gap {
        from_at: 0,
        to_at: 1,
        rows: None,
        cause: GapCause::Torn,
    });
    let good = wire::join(&[gap]);
    let header = Header::empty(Kind::Gap);
    let frame = |body: &[u8]| frame_packed(header, &wire::pack(body).unwrap(), body.len());
    assert_eq!(of(&frame(&good)), Ok(Kind::Gap));
    let mut two = good.clone();
    two[0] = 2;
    assert_eq!(
        of(&frame(&two)),
        Err(Refusal::Table),
        "a count that is not the kind's"
    );
    let mut shifted = good.clone();
    shifted[2] = 11;
    assert_eq!(
        of(&frame(&shifted)),
        Err(Refusal::Table),
        "a gap after the table"
    );
    let mut overlap = good.clone();
    overlap[2] = 9;
    assert_eq!(
        of(&frame(&overlap)),
        Err(Refusal::Table),
        "a stream over the table"
    );
    overlap[6] = 5;
    assert_eq!(
        of(&frame(&overlap)),
        Err(Refusal::Table),
        "a stream over the table that ends at the end of the body"
    );
    let mut long = good.clone();
    long[6] += 1;
    assert_eq!(
        of(&frame(&long)),
        Err(Refusal::Table),
        "a stream past the body"
    );
    let mut extra = good.clone();
    extra.push(0);
    assert_eq!(
        of(&frame(&extra)),
        Err(Refusal::Table),
        "a byte that no stream holds"
    );
    assert_eq!(
        of(&frame(&good[..3])),
        Err(Refusal::Table),
        "a table cut short"
    );
}
