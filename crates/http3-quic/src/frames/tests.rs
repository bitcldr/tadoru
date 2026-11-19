#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// What the glue does with a stream, read by read.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    /// Octets handed to `h3` in one piece.
    Hand(Vec<u8>),
    Breach(Breach),
    End,
}

/// Drive a reader of `kind` over `input`, the glue's way: each read takes at most what the reader
/// allows and at most `cut(at)` octets where it starts at offset `at`, and the octets gathered go
/// on at [`Took::Hand`].
fn drive(kind: Kind, input: &[u8], cut: &dyn Fn(usize) -> usize) -> (Vec<Event>, Reader) {
    let mut reader = Reader::new(kind);
    let mut events = Vec::new();
    let mut gathered = Vec::new();
    let mut at = 0;
    for read in 0.. {
        assert!(read < 1_000_000, "the reader never ends");
        match reader.room() {
            Err(breach) => {
                events.push(Event::Breach(breach));
                break;
            }
            Ok(Room::Ended) => {
                events.push(Event::End);
                break;
            }
            Ok(Room::Read(room)) => {
                assert!(room >= 1, "a read of nothing");
                if at == input.len() {
                    reader.ended();
                    if !gathered.is_empty() {
                        events.push(Event::Hand(std::mem::take(&mut gathered)));
                    }
                    continue;
                }
                let size = room.min(cut(at).max(1)).min(input.len() - at);
                let octets = &input[at..at + size];
                at += size;
                match reader.took(octets) {
                    Ok(Took::Hand) => {
                        gathered.extend_from_slice(octets);
                        events.push(Event::Hand(std::mem::take(&mut gathered)));
                    }
                    Ok(Took::Gather) => {
                        gathered.extend_from_slice(octets);
                        assert_eq!(reader.gathered(), gathered.len());
                    }
                    Err(breach) => {
                        events.push(Event::Breach(breach));
                        assert_eq!(reader.gathered(), 0);
                        break;
                    }
                }
            }
        }
    }
    (events, reader)
}

/// A request stream of six frames, with varints of one, two and eight octets.
fn request() -> Vec<u8> {
    let mut input = Vec::new();
    // 0..5: HEADERS of 3.
    input.extend([0x01, 0x03, 0xa1, 0xa2, 0xa3]);
    // 5..8: the head of DATA of 5, its length in two octets. 8..13: its payload.
    input.extend([0x00, 0x40, 0x05, 1, 2, 3, 4, 5]);
    // 13..15: an empty DATA frame.
    input.extend([0x00, 0x00]);
    // 15..26: an unknown frame 0x21 of 2, its length in eight octets.
    input.extend([0x21, 0xc0, 0, 0, 0, 0, 0, 0, 0x02, 0xb1, 0xb2]);
    // 26..35: the type 0x21 in eight octets, with no payload.
    input.extend([0xc0, 0, 0, 0, 0, 0, 0, 0x21, 0x00]);
    // 35..38: HEADERS of 1, the trailers.
    input.extend([0x01, 0x01, 0xc1]);
    input
}

/// The cuts of the reads that every split test takes, each from the offset where a read starts:
/// each size from 1 to 12, one cut at each offset, and 200 sequences of a fixed generator.
fn cuts(length: usize) -> Vec<Box<dyn Fn(usize) -> usize>> {
    let mut cuts: Vec<Box<dyn Fn(usize) -> usize>> = Vec::new();
    for size in 1..=12 {
        cuts.push(Box::new(move |_| size));
    }
    for split in 1..length {
        cuts.push(Box::new(
            move |at| {
                if at < split { split - at } else { usize::MAX }
            },
        ));
    }
    for seed in 0..200_u64 {
        cuts.push(Box::new(move |at| {
            let mixed = (seed + 1)
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(
                    u64::try_from(at)
                        .unwrap()
                        .wrapping_mul(1_442_695_040_888_963_407),
                );
            usize::try_from(mixed >> 61).unwrap() + 1
        }));
    }
    cuts
}

/// The cut at each offset changes the reads where a payload is split: the sweep is not one
/// sequence many times (review H3-X-004).
#[test]
fn a_cut_at_each_offset_gives_reads_of_its_own() {
    let input = request();
    let mut seen = std::collections::BTreeSet::new();
    for split in 1..input.len() {
        let (events, _) = drive(Kind::Request, &input, &move |at| {
            if at < split { split - at } else { usize::MAX }
        });
        seen.insert(format!("{events:?}"));
    }
    // The cuts inside the payload of DATA, 8..13, each give their own parts: 9 to 12 split it.
    assert!(seen.len() >= 5, "{} sequences", seen.len());
}

#[test]
fn every_split_hands_each_frame_whole_and_data_in_parts_within_it() {
    let input = request();
    for cut in cuts(input.len()) {
        let (events, reader) = drive(Kind::Request, &input, &*cut);
        let mut hands = Vec::new();
        let mut data = Vec::new();
        for event in &events[..events.len() - 1] {
            let Event::Hand(octets) = event else {
                panic!("{events:?}");
            };
            let start = hands.iter().chain(&data).map(Vec::len).sum::<usize>();
            if (8..13).contains(&start) {
                assert!(
                    start + octets.len() <= 13,
                    "a part of DATA past its frame: {events:?}"
                );
                data.push(octets.clone());
            } else {
                hands.push(octets.clone());
            }
        }
        assert_eq!(events.last(), Some(&Event::End));
        assert_eq!(
            hands,
            [
                input[0..5].to_vec(),
                input[5..8].to_vec(),
                input[13..15].to_vec(),
                input[15..26].to_vec(),
                input[26..35].to_vec(),
                input[35..38].to_vec(),
            ]
        );
        assert_eq!(data.concat(), [1, 2, 3, 4, 5]);
        assert_eq!(reader.empty_data(), 1);
    }
}

/// The head of a frame of `frame` and `length`, with the length in four octets.
fn head(frame: u8, length: u32) -> Vec<u8> {
    assert!(length < 1 << 30);
    let [a, b, c, d] = length.to_be_bytes();
    vec![frame, 0x80 | a, b, c, d]
}

fn breach_of(kind: Kind, input: &[u8]) -> Option<Breach> {
    let (events, _) = drive(kind, input, &|_| usize::MAX);
    events.iter().find_map(|event| match event {
        Event::Breach(breach) => Some(*breach),
        _ => None,
    })
}

#[test]
fn headers_take_17_kib_and_no_more() {
    let mut whole = head(0x01, 17 * 1024);
    whole.extend(vec![7; 17 * 1024]);
    let (events, _) = drive(Kind::Request, &whole, &|_| 1000);
    assert_eq!(events, [Event::Hand(whole.clone()), Event::End]);

    let long = head(0x01, 17 * 1024 + 1);
    let (events, _) = drive(Kind::Request, &long, &|_| usize::MAX);
    let breach = Breach::Long {
        frame: 0x01,
        length: 17 * 1024 + 1,
    };
    assert_eq!(
        events,
        [Event::Breach(breach)],
        "nothing of the head goes on"
    );
    assert_eq!(breach.code(), 0x107);
}

#[test]
fn another_frame_takes_16_kib_and_data_has_no_bound() {
    let mut whole = head(0x21, 16 * 1024);
    whole.extend(vec![7; 16 * 1024]);
    assert_eq!(breach_of(Kind::Request, &whole), None);
    for frame in [0x02, 0x04, 0x05, 0x21] {
        assert_eq!(
            breach_of(Kind::Request, &head(frame, 16 * 1024 + 1)),
            Some(Breach::Long {
                frame: u64::from(frame),
                length: 16 * 1024 + 1
            }),
            "{frame:#x}"
        );
    }
    // A DATA frame of 1 GiB, its length in eight octets: its head goes on alone.
    let data = [0x00, 0xc0, 0, 0, 0, 0x40, 0, 0, 0];
    let (events, _) = drive(Kind::Request, &data, &|_| usize::MAX);
    assert_eq!(events, [Event::Hand(data.to_vec()), Event::End]);
}

#[test]
fn the_control_stream_takes_16_kib_for_every_frame() {
    for frame in [0x00, 0x01, 0x04, 0x21] {
        let mut input = vec![0x00];
        input.extend(head(frame, 16 * 1024 + 1));
        assert_eq!(
            breach_of(Kind::Unidirectional, &input),
            Some(Breach::Long {
                frame: u64::from(frame),
                length: 16 * 1024 + 1
            }),
            "{frame:#x}"
        );
    }
    let mut settings = vec![0x00];
    settings.extend(head(0x04, 16 * 1024));
    settings.extend(vec![0; 16 * 1024]);
    let (events, _) = drive(Kind::Unidirectional, &settings, &|_| 4096);
    assert_eq!(
        events,
        [
            Event::Hand(vec![0x00]),
            Event::Hand(settings[1..].to_vec()),
            Event::End
        ]
    );
}

#[test]
fn a_frame_of_one_varint_holds_exactly_one() {
    for frame in [0x03_u8, 0x07, 0x0d] {
        for kind in [Kind::Request, Kind::Unidirectional] {
            let lead: &[u8] = if kind == Kind::Request { &[] } else { &[0x00] };
            let with = |payload: &[u8], length: u8| {
                let mut input = lead.to_vec();
                input.extend([frame, length]);
                input.extend(payload);
                breach_of(kind, &input)
            };
            assert_eq!(with(&[0x00], 1), None);
            assert_eq!(with(&[0x40, 0x05], 2), None);
            assert_eq!(with(&[0x80, 0, 0, 5], 4), None);
            assert_eq!(with(&[0xc0, 0, 0, 0, 0, 0, 0, 5], 8), None);
            let shape = |length| {
                Some(Breach::Shape {
                    frame: u64::from(frame),
                    length,
                })
            };
            // A padded frame whose padding holds the head of a frame of 1 GiB.
            assert_eq!(
                with(&[0x00, 0x21, 0xc0, 0, 0, 0, 0x40, 0, 0, 0], 10),
                shape(10)
            );
            assert_eq!(with(&[0x00, 0x00], 2), shape(2));
            assert_eq!(with(&[0x40, 0x05, 0x00], 3), shape(3));
            assert_eq!(with(&[], 0), shape(0));
        }
    }
    assert_eq!(
        Breach::Shape {
            frame: 7,
            length: 2
        }
        .code(),
        0x106
    );
}

#[test]
fn a_padded_frame_breaches_before_its_payload_goes_on() {
    // On the control stream: SETTINGS, then a MAX_PUSH_ID of 10 whose padding is a head.
    let mut input = vec![0x00, 0x04, 0x00];
    input.extend([0x0d, 0x0a, 0x00, 0x21, 0xc0, 0, 0, 0, 0x40, 0, 0, 0]);
    for size in 1..=4 {
        let (events, _) = drive(Kind::Unidirectional, &input, &|_| size);
        assert_eq!(
            events,
            [
                Event::Hand(vec![0x00]),
                Event::Hand(vec![0x04, 0x00]),
                Event::Breach(Breach::Shape {
                    frame: 0x0d,
                    length: 10
                })
            ],
            "{size}"
        );
    }
}

#[test]
fn the_type_of_a_webtransport_stream_is_refused_before_it_goes_on() {
    let (events, _) = drive(Kind::Request, &[0x40, 0x41, 0x00], &|_| usize::MAX);
    assert_eq!(events, [Event::Breach(Breach::WebTransport)]);
    assert_eq!(Breach::WebTransport.code(), 0x106);
}

#[test]
fn a_raw_stream_takes_16_kib_in_its_life() {
    for kind in [0x02_u8, 0x03, 0x01, 0x21] {
        let mut input = vec![kind];
        input.extend(vec![0; 16 * 1024]);
        let (events, _) = drive(Kind::Unidirectional, &input, &|_| 1000);
        assert_eq!(events.first(), Some(&Event::Hand(vec![kind])));
        assert_eq!(events.last(), Some(&Event::End), "{kind:#x}");
        input.push(0);
        assert_eq!(
            breach_of(Kind::Unidirectional, &input),
            Some(Breach::Raw),
            "{kind:#x}"
        );
    }
    assert_eq!(Breach::Raw.code(), 0x107);
}

#[test]
fn data_past_4_gib_is_refused_on_every_target() {
    let at_most = [0x00, 0xc0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(breach_of(Kind::Request, &at_most), None);
    let past = [0x00, 0xc0, 0, 0, 0x01, 0, 0, 0, 0];
    assert_eq!(
        breach_of(Kind::Request, &past),
        Some(Breach::Long {
            frame: 0,
            length: 1 << 32
        })
    );
}

#[test]
fn more_octets_than_the_room_are_refused() {
    let mut reader = Reader::new(Kind::Request);
    assert_eq!(reader.room(), Ok(Room::Read(1)));
    assert_eq!(reader.took(&[0x01, 0x00]), Err(Breach::Overread));
    assert_eq!(reader.room(), Err(Breach::Overread));
    assert_eq!(Breach::Overread.code(), 0x102);
}

#[test]
fn a_second_headers_frame_is_trailing() {
    let mut reader = Reader::new(Kind::Request);
    assert_eq!(reader.took(&[0x01]), Ok(Took::Gather));
    assert_eq!(reader.took(&[0x01]), Ok(Took::Gather));
    assert!(!reader.trailing(), "the head is no trailer");
    assert_eq!(reader.took(&[0xa1]), Ok(Took::Hand));
    for octet in [0x00, 0x01, 0x42] {
        reader.took(&[octet]).unwrap();
    }
    assert!(!reader.trailing(), "DATA is no trailer");
    assert_eq!(reader.took(&[0x01]), Ok(Took::Gather));
    assert_eq!(reader.took(&[0x01]), Ok(Took::Gather));
    assert!(reader.trailing(), "the second HEADERS frame is");
    let mut control = Reader::new(Kind::Unidirectional);
    for octet in [0x00, 0x01, 0x01, 0xa1, 0x01, 0x01, 0xa1] {
        let _ = control.took(&[octet]);
    }
    assert!(!control.trailing(), "the control stream has none");
}

#[test]
fn a_breach_stays() {
    let mut reader = Reader::new(Kind::Request);
    let long = head(0x01, 17 * 1024 + 1);
    let mut breach = None;
    for octet in &long {
        if let Err(found) = reader.took(std::slice::from_ref(octet)) {
            breach = Some(found);
            break;
        }
    }
    let breach = breach.unwrap();
    assert_eq!(reader.room(), Err(breach));
    assert_eq!(reader.took(&[0]), Err(breach));
    reader.ended();
    assert_eq!(reader.room(), Err(breach));
}

#[test]
fn an_end_inside_a_frame_hands_what_was_gathered() {
    let (events, _) = drive(Kind::Request, &[0x01, 0x05, 0xa1, 0xa2], &|_| usize::MAX);
    assert_eq!(
        events,
        [Event::Hand(vec![0x01, 0x05, 0xa1, 0xa2]), Event::End]
    );
}

#[test]
fn a_read_never_asks_past_the_head_or_the_frame() {
    let mut reader = Reader::new(Kind::Request);
    assert_eq!(reader.room(), Ok(Room::Read(1)));
    assert_eq!(reader.took(&[0xc0]), Ok(Took::Gather));
    assert_eq!(
        reader.room(),
        Ok(Room::Read(7)),
        "the rest of a type of eight octets"
    );
    assert_eq!(reader.took(&[0, 0, 0, 0, 0, 0, 0x21]), Ok(Took::Gather));
    assert_eq!(reader.room(), Ok(Room::Read(1)));
    assert_eq!(reader.took(&[0x40]), Ok(Took::Gather));
    assert_eq!(reader.room(), Ok(Room::Read(1)));
    assert_eq!(reader.took(&[0x03]), Ok(Took::Gather));
    assert_eq!(
        reader.room(),
        Ok(Room::Read(3)),
        "the payload of the frame and no more"
    );
    assert_eq!(reader.took(&[1, 2, 3]), Ok(Took::Hand));
    assert_eq!(reader.gathered(), 0);

    // DATA goes on in parts of at most 16 KiB.
    let mut data = Reader::new(Kind::Request);
    assert_eq!(data.took(&[0x00]), Ok(Took::Gather));
    assert_eq!(data.room(), Ok(Room::Read(1)));
    assert_eq!(data.took(&[0x80]), Ok(Took::Gather));
    assert_eq!(data.took(&[0x01, 0x00, 0x00]), Ok(Took::Hand));
    assert_eq!(data.room(), Ok(Room::Read(Reader::CHUNK)));
}
