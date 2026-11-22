//! The input of the fuzz target `frame_read`, and the oracle that its run is held to: a second
//! reader of the frames of a whole stream, written apart from `http3_quic::frames`.
//!
//! The first octet picks the stream: a request stream where it is even, a unidirectional stream
//! where it is odd. The second octet cuts each read to at most its value, 0 for no cut. The rest is
//! the stream, ended by its last octet.

use http3_quic::frames::{Breach, Kind, Reader, Room, Took};

const CHUNK: usize = Reader::CHUNK;
const DATA_MOST: u64 = Reader::DATA_MOST;
const FRAME_MOST: u64 = Reader::FRAME_MOST;
const HEAD_MOST: usize = Reader::HEAD_MOST;
const HEADERS_MOST: u64 = Reader::HEADERS_MOST;
const RAW_MOST: usize = Reader::RAW_MOST;

/// One piece that the glue hands to `h3`, with where it starts in the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hand {
    start: usize,
    octets: Vec<u8>,
}

/// What a whole stream must give: the pieces handed whole (every unit but a part of DATA), the
/// ranges of the payload of each DATA frame, where the octets that go on stop, and the breach.
#[derive(Debug, Default)]
struct Expected {
    whole: Vec<(usize, usize)>,
    data: Vec<(usize, usize)>,
    stop: usize,
    breach: Option<Breach>,
    empty_data: u64,
}

/// A varint at `at` of `stream`: its value and its end, or `None` where the stream ends in it.
fn varint(stream: &[u8], at: usize) -> Option<(u64, usize)> {
    let first = *stream.get(at)?;
    let size = 1_usize << (first >> 6);
    let octets = stream.get(at..at + size)?;
    let mut value = u64::from(first & 0x3f);
    for octet in &octets[1..] {
        value = (value << 8) | u64::from(*octet);
    }
    Some((value, at + size))
}

/// The second reader: the units of a whole stream, by the rules of the frame reader.
fn expect(kind: Kind, stream: &[u8]) -> Expected {
    let mut expected = Expected::default();
    let mut at = 0;
    let mut control = false;
    if kind == Kind::Unidirectional {
        let Some((value, end)) = varint(stream, 0) else {
            expected.whole.push((0, stream.len()));
            expected.stop = stream.len();
            return expected;
        };
        expected.whole.push((0, end));
        if value != 0 {
            let life = stream.len() - end;
            if life > RAW_MOST {
                expected.breach = Some(Breach::Raw);
                expected.data.push((end, end + RAW_MOST));
                expected.stop = end + RAW_MOST;
            } else {
                expected.data.push((end, stream.len()));
                expected.stop = stream.len();
            }
            return expected;
        }
        control = true;
        at = end;
    }
    loop {
        if at == stream.len() {
            expected.stop = at;
            return expected;
        }
        let cut = |expected: &mut Expected, from: usize| {
            expected.whole.push((from, stream.len()));
            expected.stop = stream.len();
        };
        let Some((frame, after_type)) = varint(stream, at) else {
            cut(&mut expected, at);
            return expected;
        };
        if frame == 0x41 {
            expected.breach = Some(Breach::WebTransport);
            expected.stop = at;
            return expected;
        }
        let Some((length, payload)) = varint(stream, after_type) else {
            cut(&mut expected, at);
            return expected;
        };
        let one_varint = matches!(frame, 0x3 | 0x7 | 0xd);
        if one_varint && !matches!(length, 1 | 2 | 4 | 8) {
            expected.breach = Some(Breach::Shape { frame, length });
            expected.stop = at;
            return expected;
        }
        let data = !control && frame == 0;
        let most = if data {
            DATA_MOST
        } else if !control && frame == 1 {
            HEADERS_MOST
        } else {
            FRAME_MOST
        };
        if length > most {
            expected.breach = Some(Breach::Long { frame, length });
            expected.stop = at;
            return expected;
        }
        if one_varint
            && let Some(first) = stream.get(payload)
            && 1_u64 << (first >> 6) != length
        {
            expected.breach = Some(Breach::Shape { frame, length });
            expected.stop = at;
            return expected;
        }
        let end = usize::try_from(length)
            .ok()
            .and_then(|length| payload.checked_add(length))
            .filter(|end| *end <= stream.len());
        if data {
            expected.whole.push((at, payload));
            if length == 0 {
                expected.empty_data += 1;
            }
            let end = end.unwrap_or(stream.len());
            if end > payload {
                expected.data.push((payload, end));
            }
            at = end;
        } else if let Some(end) = end {
            expected.whole.push((at, end));
            at = end;
        } else {
            cut(&mut expected, at);
            return expected;
        }
    }
}

/// Run the reader over the input the glue's way, and hold it to the oracle.
///
/// # Errors
///
/// What differs from the oracle.
pub fn check(input: &[u8]) -> Result<(), String> {
    let [choice, cut, stream @ ..] = input else {
        return Ok(());
    };
    let kind = if choice % 2 == 0 {
        Kind::Request
    } else {
        Kind::Unidirectional
    };
    let cut = if *cut == 0 {
        usize::MAX
    } else {
        usize::from(*cut)
    };
    let mut reader = Reader::new(kind);
    let mut hands: Vec<Hand> = Vec::new();
    let mut gathered: Vec<u8> = Vec::new();
    let mut start = 0;
    let mut at = 0;
    let breach = loop {
        let room = match reader.room() {
            Err(breach) => break Some(breach),
            Ok(Room::Ended) => break None,
            Ok(Room::Read(room)) => room,
        };
        if room == 0 || room > CHUNK.max(usize::try_from(HEADERS_MOST).unwrap_or(CHUNK)) {
            return Err(format!("a read of {room} octets"));
        }
        if at == stream.len() {
            reader.ended();
            if !gathered.is_empty() {
                hands.push(Hand {
                    start,
                    octets: std::mem::take(&mut gathered),
                });
            }
            continue;
        }
        let size = room.min(cut).min(stream.len() - at);
        let octets = &stream[at..at + size];
        at += size;
        match reader.took(octets) {
            Ok(Took::Hand) => {
                gathered.extend_from_slice(octets);
                hands.push(Hand {
                    start,
                    octets: std::mem::take(&mut gathered),
                });
                start = at;
            }
            Ok(Took::Gather) => {
                gathered.extend_from_slice(octets);
                if gathered.len() > HEAD_MOST + usize::try_from(HEADERS_MOST).unwrap_or(0) {
                    return Err(format!("the glue gathered {} octets", gathered.len()));
                }
                if reader.gathered() != gathered.len() {
                    return Err(String::from("the count of what was gathered is wrong"));
                }
            }
            Err(breach) => break Some(breach),
        }
    };
    if reader.room() != breach.map_or(Ok(Room::Ended), Err) {
        return Err(String::from(
            "the reader did not keep its end or its breach",
        ));
    }
    let expected = expect(kind, stream);
    if breach != expected.breach {
        return Err(format!("breach {breach:?}, expected {:?}", expected.breach));
    }
    if reader.empty_data() != expected.empty_data {
        return Err(format!(
            "{} empty DATA frames, expected {}",
            reader.empty_data(),
            expected.empty_data
        ));
    }
    let handed: usize = hands.iter().map(|hand| hand.octets.len()).sum();
    let mut position = 0;
    for hand in &hands {
        if hand.start != position
            || hand.octets != stream[hand.start..hand.start + hand.octets.len()]
        {
            return Err(format!("a piece at {} is not the stream there", hand.start));
        }
        position += hand.octets.len();
        let end = hand.start + hand.octets.len();
        let whole = expected.whole.contains(&(hand.start, end));
        let in_data = expected
            .data
            .iter()
            .any(|(from, to)| *from <= hand.start && end <= *to);
        if !whole && !in_data {
            return Err(format!("the piece {}..{end} crosses a frame", hand.start));
        }
    }
    if handed != expected.stop {
        return Err(format!(
            "{handed} octets went on, expected {}",
            expected.stop
        ));
    }
    for (from, to) in &expected.whole {
        if from < to && *to <= expected.stop && !hands.iter().any(|hand| hand.start == *from) {
            return Err(format!("the unit {from}..{to} was not handed whole"));
        }
    }
    Ok(())
}
