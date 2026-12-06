//! The rows of a frame (`rows.rs`): the round trip of random rows of every column, at the
//! longest columns too, and each rule of a body of rows refusing its frame.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tadoru_core::{ClientName, GroupName, Transport};

use super::body_tests::{frame_of, of, refusal, reseal, stream};
use super::tests::{pick, round_trip, text_of};
use super::wire::{In, Out};
use super::*;
use crate::{
    BlockOrigin, Kind as Request, MAX_CHAIN_TEXT, MAX_NAME_TEXT, MAX_PATH_TEXT, MAX_ROW_CODES,
    MAX_ROW_TEXT, MAX_RULE_TEXT, PolicyState, Source,
};

/// A text of 0 to `most` bytes, or of exactly `most` where `longest`.
pub(super) fn some_text(rng: &mut StdRng, most: usize, longest: bool) -> Option<String> {
    match longest {
        true => Some(text_of(rng, most)),
        false => rng.random_bool(0.7).then(|| {
            let length = rng.random_range(0..=most.min(24));
            text_of(rng, length)
        }),
    }
}

fn address(rng: &mut StdRng) -> IpAddr {
    match rng.random_bool(0.5) {
        true => IpAddr::V4(Ipv4Addr::from(rng.random::<u32>())),
        false => IpAddr::V6(Ipv6Addr::from(rng.random::<u128>())),
    }
}

/// The owned texts of a row, so a test can lend them to a [`Row`].
#[derive(Clone, Default)]
pub(super) struct Texts {
    name: Option<String>,
    client_name: Option<String>,
    client_group: Option<String>,
    columns: [Option<String>; 7],
}

/// The texts of `count` rows: each column at its bound where `longest`, else short texts from a
/// small pool, so the dictionaries hold repeats.
pub(super) fn texts(rng: &mut StdRng, count: usize, longest: bool) -> Vec<Texts> {
    let bounds = [
        MAX_ROW_TEXT,
        MAX_ROW_TEXT,
        MAX_RULE_TEXT,
        MAX_NAME_TEXT,
        MAX_CHAIN_TEXT,
        MAX_PATH_TEXT,
        GroupName::MAX,
    ];
    let pool: Vec<Texts> = (0..8)
        .map(|_| Texts {
            name: some_text(rng, MAX_NAME_TEXT, longest),
            client_name: some_text(rng, ClientName::MAX, longest),
            client_group: some_text(rng, GroupName::MAX, longest),
            columns: bounds.map(|bound| some_text(rng, bound, longest)),
        })
        .collect();
    (0..count)
        .map(|_| match longest {
            true => Texts {
                name: some_text(rng, MAX_NAME_TEXT, true),
                client_name: some_text(rng, ClientName::MAX, true),
                client_group: some_text(rng, GroupName::MAX, true),
                columns: bounds.map(|bound| some_text(rng, bound, true)),
            },
            false => pool[rng.random_range(0..pool.len())].clone(),
        })
        .collect()
}

/// Rows of `texts`, with the ids from `first_id` and every other column at random.
pub(super) fn rows<'t>(rng: &mut StdRng, first_id: u64, texts: &'t [Texts]) -> Vec<Row<'t>> {
    let base: i64 = rng.random_range(-1_000_000_000..2_000_000_000_000);
    texts
        .iter()
        .enumerate()
        .map(|(place, text)| {
            let client = rng.random_bool(0.8).then(|| Client {
                address: rng.random_bool(0.9).then(|| address(rng)),
                name: text.client_name.as_deref(),
                group: text.client_group.as_deref(),
            });
            let [
                upstream,
                block_list,
                block_rule,
                block_name,
                chain,
                path,
                block_group,
            ] = text.columns.each_ref().map(Option::as_deref);
            Row {
                id: first_id + place as u64,
                at: base + rng.random_range(-60_000..60_000),
                elapsed_us: match rng.random_range(0..5) {
                    0 => u32::MAX,
                    _ => rng.random_range(0..10_000_000),
                },
                qtype: rng.random(),
                rcode: rng.random(),
                answers: rng.random(),
                source: pick(rng, &Source::ALL),
                dnssec: rng.random_bool(0.8).then(|| {
                    pick(
                        rng,
                        &[
                            Dnssec::Unchecked,
                            Dnssec::Secure,
                            Dnssec::Insecure,
                            Dnssec::Bogus,
                            Dnssec::Indeterminate,
                        ],
                    )
                }),
                policy: pick(rng, &PolicyState::ALL),
                block_origin: rng.random_bool(0.5).then(|| {
                    pick(
                        rng,
                        &[
                            BlockOrigin::Source,
                            BlockOrigin::Baseline,
                            BlockOrigin::Group,
                            BlockOrigin::Regex,
                            BlockOrigin::Canary,
                            BlockOrigin::PrivateRelay,
                        ],
                    )
                }),
                kind: pick(rng, &[Request::Query, Request::Update]),
                authoritative: pick(rng, &[None, Some(false), Some(true)]),
                extended_errors: rng.random_bool(0.6).then(|| {
                    let count = match rng.random_bool(0.1) {
                        true => MAX_ROW_CODES,
                        false => rng.random_range(0..4),
                    };
                    (0..count).map(|_| rng.random()).collect()
                }),
                transport: rng.random_bool(0.8).then(|| {
                    pick(
                        rng,
                        &[
                            Transport::Udp,
                            Transport::Tcp,
                            Transport::Tls,
                            Transport::Https,
                            Transport::Quic,
                            Transport::Http3,
                        ],
                    )
                }),
                name: text.name.as_deref(),
                client,
                via: rng.random_bool(0.2).then(|| address(rng)),
                upstream,
                block_list,
                block_rule,
                block_name,
                chain,
                path,
                block_group,
            }
        })
        .collect()
}

/// A frame of 20 rows that reads, and its streams and header for a change.
fn rows_frame(change: impl FnOnce(&mut Vec<Out>, &mut Header)) -> Vec<u8> {
    let mut rng = StdRng::seed_from_u64(0x7275_6c65);
    let texts = texts(&mut rng, 20, false);
    let mut rows = rows(&mut rng, 500, &texts);
    rows[0].name = Some("first.example");
    rows[1].block_rule = Some("rule");
    let (mut streams, mut header) = rows::encode(&rows);
    change(&mut streams, &mut header);
    frame_of(header, &streams)
}

/// Random rows of every column, with short texts that repeat, write and read back to themselves.
/// Break: write no word of `dnssec` in its stream, and the rows read back differ.
#[test]
fn random_rows_read_back_to_themselves() {
    let mut rng = StdRng::seed_from_u64(0x7172_6f77);
    for round in 0..40 {
        let count = match round {
            0 => MAX_ROWS,
            1 => 1,
            _ => rng.random_range(1..600),
        };
        let texts = texts(&mut rng, count, false);
        let first_id = rng.random_range(1..MAX_ID - MAX_ROWS as u64);
        let rows = rows(&mut rng, first_id, &texts);
        round_trip(rng.random(), &Body::Rows(rows));
    }
}

/// Rows with every text at the bound of its column, each text its own, read back whole: no text
/// is cut, and the frame stays within its bounds, up to an unpacked body of 4 to 5 MiB.
#[test]
fn rows_at_the_longest_columns_read_back_to_themselves() {
    let mut rng = StdRng::seed_from_u64(0x6c6f_6e67);
    for count in [1, 40, 285] {
        let texts = texts(&mut rng, count, true);
        let rows = rows(&mut rng, 1 << 40, &texts);
        assert!(
            rows.iter()
                .all(|row| row.path.map(str::len) == Some(MAX_PATH_TEXT)),
            "the generator gave a path shorter than its bound"
        );
        let frame = write(9, &Body::Rows(rows.clone())).unwrap();
        let unpacked = Header::parse(&frame).unwrap().unpacked_len as usize;
        if count == 285 {
            assert!(
                (4 << 20..=MAX_UNPACKED).contains(&unpacked),
                "{unpacked} bytes unpacked"
            );
        }
        round_trip(9, &Body::Rows(rows));
    }
}

/// Rows whose texts do not fit 5 MiB are refused by `write`, and their body by `decode_body`,
/// with no panic: 700 rows of their own paths of 8,192 bytes.
#[test]
fn rows_past_the_bound_of_a_body_are_refused() {
    let mut rng = StdRng::seed_from_u64(0x6269_6767);
    let texts = texts(&mut rng, 700, true);
    let rows = rows(&mut rng, 1, &texts);
    let (streams, mut header) = rows::encode(&rows);
    let unpacked = wire::join(&streams);
    assert!(unpacked.len() > MAX_UNPACKED);
    assert!(matches!(
        write(0, &Body::Rows(rows)),
        Err(Unwritable::Refused(Refusal::UnpackedLength(_)))
    ));
    header.unpacked_len = unpacked.len() as u32;
    assert_eq!(
        decode_body(&header, &unpacked),
        Err(Refusal::UnpackedLength(unpacked.len() as u32))
    );
}

/// A row of one client sets two bits of the client bloom, and the bloom holds that client.
#[test]
fn the_client_bloom_holds_the_client_of_each_row() {
    let mut rng = StdRng::seed_from_u64(0x626c_6f6f);
    let texts = texts(&mut rng, 300, false);
    let rows = rows(&mut rng, 1, &texts);
    let frame = write(0, &Body::Rows(rows.clone())).unwrap();
    let header = Header::parse(&frame).unwrap();
    for address in rows
        .iter()
        .filter_map(|row| row.client.and_then(|client| client.address))
    {
        assert!(header.client_holds(address));
    }
    let ones: u32 = header
        .client_bloom
        .iter()
        .map(|byte| byte.count_ones())
        .sum();
    assert!(
        ones > 0 && ones < 256,
        "a bloom of {ones} bits holds nothing or everything"
    );
}

/// A frame of rows holds 1 to 4,096 rows.
#[test]
fn a_frame_of_rows_holds_one_row_at_least() {
    assert_eq!(of(&rows_frame(|_, _| {})), Ok(Kind::Rows));
    let frame = rows_frame(|_, header| header.rows = 0);
    assert_eq!(of(&frame), Err(Refusal::Rows(0)));
}

/// Each stream holds as many values as the frame has rows, and no byte more.
#[test]
fn a_value_for_each_row() {
    let frame = rows_frame(|streams, _| {
        streams[3].0.pop();
    });
    assert_eq!(of(&frame), stream(3, Fault::Short));
    let frame = rows_frame(|streams, _| streams[5].0.push(0));
    assert_eq!(of(&frame), stream(5, Fault::Left));
    let frame = rows_frame(|streams, _| streams[24].0.push(0));
    assert_eq!(
        of(&frame),
        stream(24, Fault::Left),
        "a byte after the last name"
    );
}

/// A varint of 10 bytes at most that does not overflow 64 bits, in its shortest form, and within
/// the bound of its column.
#[test]
fn the_varints() {
    let first = |bytes: &'static [u8]| {
        move |streams: &mut Vec<Out>, _: &mut Header| {
            let mut reader = wire::In::new(&streams[5].0, 5);
            reader.varint().unwrap();
            let rest = streams[5].0[streams[5].0.len() - reader.left()..].to_vec();
            streams[5].0 = bytes.to_vec();
            streams[5].0.extend_from_slice(&rest);
        }
    };
    // The answers of the first row.
    assert_eq!(of(&rows_frame(first(&[0x05]))), Ok(Kind::Rows));
    let eleven = &[
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
    ];
    assert_eq!(of(&rows_frame(first(eleven))), stream(5, Fault::Overflow));
    let past = &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
    assert_eq!(of(&rows_frame(first(past))), stream(5, Fault::Overflow));
    assert_eq!(
        of(&rows_frame(first(&[0x85, 0x00]))),
        stream(5, Fault::NotShortest)
    );
    assert_eq!(
        of(&rows_frame(first(&[0x80, 0x80, 0x80, 0x80, 0x10]))),
        stream(5, Fault::Bound),
        "answers past u32"
    );
}

/// Each index into a dictionary is below its size, and each text keeps its bound and is UTF-8.
#[test]
fn the_dictionaries() {
    let names = |streams: &mut Vec<Out>| {
        let mut stream = wire::In::new(&streams[24].0, 24);
        stream.varint().unwrap()
    };
    let frame = rows_frame(|streams, _| {
        let size = names(streams);
        let rest = streams[14].0[1..].to_vec();
        streams[14].0 = Out::default().0;
        streams[14].varint(size + 1);
        streams[14].0.extend_from_slice(&rest);
    });
    assert_eq!(
        of(&frame),
        stream(14, Fault::Index),
        "the index past the last name"
    );
    let frame = rows_frame(|streams, _| {
        let size = names(streams);
        let rest = streams[14].0[1..].to_vec();
        streams[14].0 = Out::default().0;
        streams[14].varint(size);
        streams[14].0.extend_from_slice(&rest);
    });
    assert_eq!(of(&frame), Ok(Kind::Rows), "the index of the last name");

    let mut rng = StdRng::seed_from_u64(1);
    let texts = texts(&mut rng, 3, false);
    let long_rule = "r".repeat(MAX_RULE_TEXT + 1);
    let long_name = "n".repeat(MAX_NAME_TEXT + 1);
    let mut rows = rows(&mut rng, 1, &texts);
    rows[2].block_rule = Some(&long_rule[1..]);
    assert!(
        write(0, &Body::Rows(rows.clone())).is_ok(),
        "a rule at its bound"
    );
    rows[2].block_rule = Some(&long_rule);
    assert!(matches!(
        write(0, &Body::Rows(rows.clone())),
        Err(Unwritable::Refused(Refusal::Stream {
            stream: 19,
            fault: Fault::Bound
        }))
    ));
    rows[2].block_rule = None;
    rows[1].name = Some(&long_name);
    assert!(matches!(
        write(0, &Body::Rows(rows.clone())),
        Err(Unwritable::Refused(Refusal::Stream {
            stream: 24,
            fault: Fault::Bound
        }))
    ));

    let frame = rows_frame(|streams, _| {
        let text = streams[24]
            .0
            .iter()
            .rposition(|byte| byte.is_ascii_lowercase())
            .unwrap();
        streams[24].0[text] = 0xff;
    });
    assert_eq!(of(&frame), stream(24, Fault::Text));
}

/// The ids rise by one from the first id of the header to its last, and the first id is past
/// the last id of the rows before.
#[test]
fn the_ids() {
    let frame = rows_frame(|streams, _| streams[0].0[3] = 2);
    assert_eq!(of(&frame), Err(Refusal::Ids), "a hole in the ids");
    let frame = rows_frame(|streams, _| streams[0].0[0] = 1);
    assert_eq!(
        of(&frame),
        Err(Refusal::Ids),
        "the first row past the first id"
    );
    let frame = rows_frame(|_, header| header.last_id += 1);
    assert_eq!(of(&frame), Err(Refusal::Ids), "a last id past the last row");
    let frame = rows_frame(|_, _| {});
    let before = |last_id| Before {
        number: None,
        last_id: Some(last_id),
    };
    assert_eq!(refusal(&frame, before(499)), Ok(Kind::Rows));
    assert_eq!(
        refusal(&frame, before(500)),
        Err(Refusal::FirstId {
            first: 500,
            before: 500
        })
    );
}

/// An id is 1 or more, and below 2^53, so the `id` of an answer stays exact in JavaScript.
/// Break: drop the test of `MAX_ID` in `rows::decode`.
#[test]
fn the_ids_stay_below_two_to_the_fifty_three() {
    let mut rng = StdRng::seed_from_u64(4);
    let texts = texts(&mut rng, 3, false);
    let ids = |first_id| {
        let rows = rows(&mut rng.clone(), first_id, &texts);
        write(0, &Body::Rows(rows)).map(|_| ())
    };
    assert!(ids(1).is_ok());
    assert!(ids(MAX_ID - 3).is_ok(), "a last id of 2^53 - 1");
    assert!(matches!(ids(0), Err(Unwritable::Refused(Refusal::Ids))));
    assert!(matches!(
        ids(MAX_ID - 2),
        Err(Unwritable::Refused(Refusal::Ids))
    ));
}

/// Each `at` and each `elapsed_us` is inside the ranges of the header, and the client bloom holds
/// each client. A row below the least `at` is refused with the header kept: its first delta of
/// time is written one past the least `at`, and the others keep their times.
#[test]
fn the_ranges_of_the_header() {
    assert_eq!(
        of(&rows_frame(|_, header| header.max_at -= 1)),
        Err(Refusal::At)
    );
    let below = rows_frame(|streams, header| {
        let mut reader = wire::In::new(&streams[1].0, 1);
        let mut ats = Vec::new();
        let mut at = header.min_at;
        for _ in 0..header.rows {
            at += reader.signed().unwrap();
            ats.push(at);
        }
        ats[0] = header.min_at - 1;
        let mut out = Out::default();
        let mut previous = header.min_at;
        for at in ats {
            out.signed(at - previous);
            previous = at;
        }
        streams[1] = out;
    });
    assert_eq!(of(&below), Err(Refusal::At), "a row below the least time");
    assert_eq!(
        of(&rows_frame(|_, header| header.max_elapsed_us -= 1)),
        Err(Refusal::Elapsed)
    );
    assert_eq!(
        of(&rows_frame(|_, header| header.min_elapsed_us += 1)),
        Err(Refusal::Elapsed)
    );
    assert_eq!(
        of(&rows_frame(
            |_, header| header.client_bloom = [0; BLOOM_BYTES]
        )),
        Err(Refusal::Bloom)
    );
    let mut frame = rows_frame(|_, _| {});
    reseal(&mut frame);
    assert_eq!(of(&frame), Ok(Kind::Rows));
}

/// Each code is one that the version knows, and a column that cannot be empty refuses 0.
#[test]
fn the_codes() {
    for (column, code, refused) in [
        (6, 7, false),
        (6, 8, true),
        (6, 0, true),
        (7, 0, false),
        (7, 6, true),
        (8, 5, true),
        (9, 7, true),
        (10, 0, true),
        (10, 3, true),
        (11, 3, true),
        (13, 7, true),
    ] {
        let frame = rows_frame(|streams, _| streams[column].0[0] = code);
        let expected = match refused {
            true => stream(column as u16, Fault::Code),
            false => Ok(Kind::Rows),
        };
        assert_eq!(of(&frame), expected, "code {code} of stream {column}");
    }
    let frame = rows_frame(|streams, _| streams[16].0[0] = 5);
    assert_eq!(
        of(&frame),
        stream(16, Fault::Code),
        "an address of family 5"
    );
}

/// A count read from a stream is held to the bytes left before anything is allocated, so a
/// small body that claims many values allocates nothing.
#[test]
fn a_count_past_the_bytes_left_is_refused() {
    let frame = rows_frame(|streams, _| {
        streams[24].0 = Out::default().0;
        streams[24].varint(15);
    });
    assert_eq!(of(&frame), stream(24, Fault::Short));
    let frame = rows_frame(|streams, _| {
        streams[26].0 = Out::default().0;
        streams[26].varint(u64::MAX);
    });
    assert_eq!(of(&frame), stream(26, Fault::Bound));
}

/// The bodies of rows of the seeds of the fuzz targets.
pub(super) fn seed_bodies(rng: &mut StdRng) -> Vec<(&'static str, Body<'static>)> {
    // The seeds hold their texts for the whole run of the test.
    let texts: &'static [Texts] = Box::leak(texts(rng, 40, false).into_boxed_slice());
    vec![("rows", Body::Rows(rows(rng, 1 << 30, texts)))]
}

/// A count is held to the bytes left in its stream before anything is allocated, because each
/// value takes one byte at least: a stream of three bytes cannot hold 500 values.
/// Break: drop the test of the bytes left in `In::count`.
#[test]
fn a_count_is_held_to_the_bytes_left() {
    let mut out = Out::default();
    out.varint(500);
    out.bytes(&[1, 2]);
    assert_eq!(
        In::new(&out.0, 3).count(1000),
        Err(Refusal::Stream {
            stream: 3,
            fault: Fault::Short
        })
    );
    let mut out = Out::default();
    out.varint(2);
    out.bytes(&[1, 2]);
    assert_eq!(In::new(&out.0, 3).count(1000), Ok(2));
}

/// A file of many frames of rows that pack well reads to its end: a frame that reads costs the
/// budget of the scan nothing, whatever its unpacked size. Each frame holds 4,096 rows alike,
/// about 98 KB unpacked from about 150 bytes.
#[test]
fn a_file_of_frames_that_pack_well_reads_to_its_end() {
    let mut rng = StdRng::seed_from_u64(8);
    let texts = vec![Texts::default(); MAX_ROWS];
    let alike = rows(&mut rng, 1, &texts[..1]).remove(0);
    let mut file = Vec::new();
    for frame in 0..120u64 {
        let rows: Vec<Row<'_>> = (0..MAX_ROWS as u64)
            .map(|place| Row {
                id: 1 + frame * MAX_ROWS as u64 + place,
                ..alike.clone()
            })
            .collect();
        file.extend_from_slice(&write(frame as u32, &Body::Rows(rows)).unwrap());
    }
    let first = Header::parse(&file).unwrap();
    assert!(
        first.frame_len() < 1000 && first.unpacked_len > 90_000,
        "a frame of {} bytes unpacks to {}",
        first.frame_len(),
        first.unpacked_len
    );
    let mut budget = Budget::of_file(&file);
    let mut at = 0;
    let mut before = Before::default();
    let mut valid = 0;
    while at < file.len() {
        let mut unpacked = Vec::new();
        match state(&file, at, before, &mut unpacked, &mut budget) {
            State::Valid { header, .. } => {
                valid += 1;
                before = Before {
                    number: Some(header.number),
                    last_id: Some(header.last_id),
                };
                at += header.frame_len();
            }
            other => panic!("frame {valid} is {other:?}"),
        }
    }
    assert_eq!(valid, 120);
    assert_eq!(budget.spent(), 0);
}

/// The dictionary of clients that a read takes before the rows decode is the set of the clients
/// of the rows. A frame that the check does not want gives no rows and no refusal, and the same
/// frame that it wants reads whole. Break: take the dictionary from stream 24 for stream 25.
#[test]
fn the_dictionary_of_clients_is_the_clients_of_the_rows() {
    use std::cell::Cell;
    use std::collections::HashSet;
    let mut rng = StdRng::seed_from_u64(0x636c_6965);
    for round in 0..40 {
        let count = match round {
            0 => MAX_ROWS,
            1 => 1,
            _ => rng.random_range(1..400),
        };
        let texts = texts(&mut rng, count, false);
        let rows = rows(&mut rng, 1, &texts);
        let frame = write(3, &Body::Rows(rows.clone())).unwrap();
        let expected: HashSet<Client<'_>> = rows.iter().filter_map(|row| row.client).collect();
        let asked = Cell::new(false);
        let mut unpacked = Vec::new();
        let read = read_where(
            &frame,
            0,
            Before::default(),
            &mut unpacked,
            &|header, body| {
                let clients = clients_of(header, body).unwrap();
                assert_eq!(clients.len(), expected.len(), "one entry for each client");
                let held: HashSet<Client<'_>> = clients.iter().copied().collect();
                assert_eq!(held, expected);
                asked.set(true);
                false
            },
        )
        .unwrap();
        assert!(read.is_none(), "a frame that is not wanted gives no rows");
        assert!(asked.get(), "the check ran");
        let mut unpacked = Vec::new();
        match read_where(&frame, 0, Before::default(), &mut unpacked, &|_, _| true).unwrap() {
            Some(Read::Valid {
                body: Body::Rows(read),
                ..
            }) => assert_eq!(read, rows),
            other => panic!("{other:?}"),
        }
    }
}
