//! The trailer of a sealed segment (`trailer.rs`): the round trip of random parts, at their
//! bounds too, each rule of a part refusing its frame, the join of the parts, and the footer.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::tests::{pick, round_trip, text_of};
use super::*;
use crate::MAX_NAME_TEXT;
use crate::bands::BANDS;

/// `count` entries of an index that holds together: numbers, places and ids that rise.
pub(super) fn entries(rng: &mut StdRng, count: usize) -> Vec<IndexEntry> {
    let mut number = rng.random_range(0..1000u32);
    let mut next_id = rng.random_range(1..1u64 << 40);
    let mut offset = rng.random_range(0..1_000_000u64);
    (0..count)
        .map(|_| {
            number += rng.random_range(1..4);
            let length = rng.random_range(MIN_FRAME as u32..100_000);
            let entry_offset = offset;
            offset += u64::from(length) + rng.random_range(0..64);
            let kind = pick(
                rng,
                &[
                    Kind::Head,
                    Kind::Rows,
                    Kind::Counts,
                    Kind::Gap,
                    Kind::Run,
                    Kind::HourlyLists,
                ],
            );
            let mut entry = IndexEntry {
                kind,
                number,
                offset: entry_offset,
                length,
                first_id: 0,
                last_id: 0,
                min_at: 0,
                max_at: 0,
                min_elapsed_us: 0,
                max_elapsed_us: 0,
                rows: 0,
                with_name: 0,
                with_client: 0,
                name_bloom: [0; NAME_BLOOM_BYTES],
                client_bloom: [0; BLOOM_BYTES],
                bands: [0; BANDS],
            };
            if kind == Kind::Rows {
                let rows = rng.random_range(1..=MAX_ROWS as u32);
                entry.rows = rows;
                entry.first_id = next_id + rng.random_range(0..1000);
                entry.last_id = entry.first_id + u64::from(rows) - 1;
                next_id = entry.last_id + 1;
                entry.min_at = rng.random_range(-1_000_000..1 << 41);
                entry.max_at = entry.min_at + rng.random_range(0..86_400_000);
                entry.min_elapsed_us = rng.random_range(0..1000);
                entry.max_elapsed_us = entry.min_elapsed_us + rng.random_range(0..1_000_000);
                entry.with_name = rng.random_range(0..=rows);
                entry.with_client = rng.random_range(0..=rows);
                entry.name_bloom = std::array::from_fn(|_| rng.random());
                entry.client_bloom = rng.random();
                entry.bands[rng.random_range(0..BANDS)] = rows;
            }
            entry
        })
        .collect()
}

/// Names of exactly `length` bytes, sorted and distinct.
fn names(rng: &mut StdRng, count: usize, length: usize) -> Vec<String> {
    let mut names: Vec<String> = (0..count)
        .map(|place| {
            let prefix = format!("{place:06}.");
            prefix.clone() + &text_of(rng, length - prefix.len())
        })
        .collect();
    names.sort();
    assert!(names.iter().all(|name| name.len() == length));
    names
}

/// Random trailer parts write and read back to themselves, with names of the longest length
/// and 2,048 entries, the most of a trailer. One entry more is refused.
#[test]
fn random_trailer_parts_read_back_to_themselves() {
    let mut rng = StdRng::seed_from_u64(0x7472_6169);
    for round in 0..10 {
        let longest = round % 3 == 0;
        let names = match longest {
            true => names(&mut rng, 1024, MAX_NAME_TEXT),
            false => {
                let count = rng.random_range(0..300);
                let length = rng.random_range(8..64);
                names(&mut rng, count, length)
            }
        };
        let entry_count = match longest {
            true => trailer::MAX_ENTRIES,
            false => rng.random_range(0..20),
        };
        round_trip(
            rng.random(),
            &Body::TrailerPart(TrailerPart {
                first_name: rng.random_range(0..100_000),
                names: names.iter().map(String::as_str).collect(),
                entries: entries(&mut rng, entry_count),
            }),
        );
    }
    let more = TrailerPart {
        first_name: 0,
        names: Vec::new(),
        entries: entries(&mut rng, trailer::MAX_ENTRIES + 1),
    };
    assert!(matches!(
        write(0, &Body::TrailerPart(more)),
        Err(Unwritable::Refused(Refusal::Stream {
            stream: 0,
            fault: Fault::Bound
        }))
    ));
}

/// The trailer: entries of the kinds of the log before the trailer, rising, with rows that add up,
/// and the join of the parts with names that rise across them and a footer that names them.
#[test]
fn the_trailer() {
    let mut rng = StdRng::seed_from_u64(3);
    let entries = entries(&mut rng, 6);
    let part = |names: Vec<&'static str>, first_name, entries: Vec<IndexEntry>| TrailerPart {
        first_name,
        names,
        entries,
    };
    let written = |part: &TrailerPart<'_>| write(0, &Body::TrailerPart(part.clone())).map(|_| ());
    let shown = |result: Result<(), Unwritable>| format!("{result:?}");
    let refused = |stream: u16, fault: Fault| {
        format!(
            "{:?}",
            Err::<(), _>(Unwritable::Refused(Refusal::Stream { stream, fault }))
        )
    };
    assert_eq!(
        shown(written(&part(vec!["a", "b"], 0, entries.clone()))),
        "Ok(())"
    );
    assert_eq!(
        shown(written(&part(vec!["b", "a"], 0, vec![]))),
        refused(1, Fault::Order)
    );
    let mut swapped = entries.clone();
    swapped.swap(0, 1);
    assert_eq!(
        shown(written(&part(vec![], 0, swapped))),
        refused(3, Fault::Order)
    );
    let mut trailer = entries.clone();
    trailer[0].kind = Kind::TrailerPart;
    assert_eq!(
        shown(written(&part(vec![], 0, trailer))),
        refused(2, Fault::Code)
    );
    let mut wrong = entries.clone();
    let rows = wrong
        .iter()
        .position(|entry| entry.kind == Kind::Rows)
        .unwrap_or(0);
    wrong[rows].kind = Kind::Rows;
    wrong[rows].rows = 2;
    wrong[rows].first_id = 10;
    wrong[rows].last_id = 12;
    wrong[rows].with_name = 0;
    wrong[rows].with_client = 0;
    wrong[rows].bands = [0; crate::bands::BANDS];
    wrong[rows].bands[0] = 2;
    assert_eq!(
        shown(written(&part(vec![], 0, wrong.clone()))),
        refused(3, Fault::Bound)
    );
    wrong[rows].last_id = 11;
    assert_eq!(shown(written(&part(vec![], 0, wrong.clone()))), "Ok(())");
    wrong[rows].bands[0] = 1;
    assert_eq!(
        shown(written(&part(vec![], 0, wrong))),
        refused(3, Fault::Bound)
    );

    let end = entries
        .last()
        .map_or(0, |last| last.offset + u64::from(last.length));
    let footer = Footer {
        offset: end,
        parts: 2,
        damaged: false,
    };
    let joined = |parts: Vec<TrailerPart<'static>>, footer: &Footer| {
        Trailer::join(footer, parts).map(|trailer| trailer.names)
    };
    let halves = || {
        (
            part(vec!["a", "b"], 0, entries[..3].to_vec()),
            part(vec!["c"], 2, entries[3..].to_vec()),
        )
    };
    let (first, second) = halves();
    assert_eq!(
        joined(vec![first, second], &footer),
        Ok(vec!["a", "b", "c"])
    );
    let (first, mut second) = halves();
    second.first_name = 1;
    assert!(
        joined(vec![first, second], &footer).is_err(),
        "a part over the names before"
    );
    let (first, mut second) = halves();
    second.names = vec!["b"];
    assert!(
        joined(vec![first, second], &footer).is_err(),
        "a name that does not rise"
    );
    let (first, second) = halves();
    assert!(
        joined(vec![second, first], &footer).is_err(),
        "the parts out of their order"
    );
    let (first, second) = halves();
    assert_eq!(
        joined(
            vec![first, second],
            &Footer {
                offset: end - 1,
                ..footer
            }
        ),
        Err(Refusal::PastEnd),
        "a frame of the index over the trailer"
    );
    let (first, _) = halves();
    assert_eq!(
        joined(vec![first], &footer),
        Err(Refusal::Rows(1)),
        "a part missing"
    );
    let (first, mut second) = halves();
    second.entries[0].offset = first.entries[2].offset;
    second.entries[0].number = first.entries[2].number + 1;
    assert!(
        joined(vec![first, second], &footer).is_err(),
        "two frames at one place"
    );

    let bytes = footer.encode();
    assert_eq!(Footer::parse(&bytes), Ok(footer));
    // The bytes of the frames, then room for the parts, then the footer.
    let mut file = vec![0; end as usize + 200];
    file.extend_from_slice(&bytes);
    assert_eq!(Footer::read(&file), Ok(footer));
    let mut damaged = file.clone();
    let at = damaged.len() - 30;
    damaged[at] ^= 1;
    assert_eq!(Footer::read(&damaged), Err(Refusal::Crc));
    let mut zero = bytes;
    zero[20] = 1;
    assert_eq!(Footer::parse(&zero), Err(Refusal::Zero));
    // The mark of damage is one byte of zero or one, and reads back.
    let marked = Footer {
        damaged: true,
        ..footer
    };
    assert_eq!(Footer::parse(&marked.encode()), Ok(marked));
    let mut two = marked.encode();
    two[14] = 2;
    assert_eq!(Footer::parse(&two), Err(Refusal::Zero));
    let none = Footer { parts: 0, ..footer }.encode();
    assert_eq!(Footer::parse(&none), Err(Refusal::Rows(0)));
    assert_eq!(
        Footer::read(&bytes),
        Err(Refusal::PastEnd),
        "a first part past the start"
    );
}

/// An entry holds at least the smallest frame of the version, and a kind with no rows holds no
/// client bloom.
/// Break: hold an entry to the 32 bytes of the envelope in `fixed`.
#[test]
fn an_entry_holds_the_smallest_frame_at_least() {
    let mut rng = StdRng::seed_from_u64(6);
    let mut entries = entries(&mut rng, 1);
    let written = |entries: &[IndexEntry]| {
        write(
            0,
            &Body::TrailerPart(TrailerPart {
                first_name: 0,
                names: Vec::new(),
                entries: entries.to_vec(),
            }),
        )
        .map(|_| ())
    };
    let bound = |result: Result<(), Unwritable>| {
        matches!(
            result,
            Err(Unwritable::Refused(Refusal::Stream {
                stream: 3,
                fault: Fault::Bound
            }))
        )
    };
    entries[0].length = MIN_FRAME as u32;
    assert!(written(&entries).is_ok(), "the smallest frame");
    entries[0].length = MIN_FRAME as u32 - 1;
    assert!(bound(written(&entries)));
    entries[0].length = FIXED_BYTES as u32;
    assert!(bound(written(&entries)));
    entries[0].length = MIN_FRAME as u32;
    entries[0].kind = Kind::Gap;
    entries[0].rows = 0;
    entries[0].first_id = 0;
    entries[0].last_id = 0;
    entries[0].min_at = 0;
    entries[0].max_at = 0;
    entries[0].min_elapsed_us = 0;
    entries[0].max_elapsed_us = 0;
    entries[0].with_name = 0;
    entries[0].with_client = 0;
    entries[0].name_bloom = [0; NAME_BLOOM_BYTES];
    entries[0].bands = [0; BANDS];
    entries[0].client_bloom = [0; BLOOM_BYTES];
    assert!(written(&entries).is_ok(), "a gap");
    entries[0].client_bloom[3] = 1;
    assert!(bound(written(&entries)), "a gap with a client bloom");
}

/// The ids of the frames of rows rise across the entries of the index, over every part and past
/// an entry of another kind, as a scan of the frames holds them.
/// Break: drop the test of the last id in `Trailer::join`.
#[test]
fn the_ids_of_the_rows_rise_across_the_trailer() {
    let entry = |kind: Kind, number: u32, first_id: u64| {
        let mut entry = entries(&mut StdRng::seed_from_u64(7), 1).remove(0);
        entry.kind = kind;
        entry.number = number;
        entry.offset = u64::from(number) * 1000;
        entry.length = MIN_FRAME as u32;
        entry.rows = u32::from(kind == Kind::Rows) * 10;
        entry.first_id = first_id;
        entry.last_id = first_id + u64::from(entry.rows).saturating_sub(1);
        entry.bands = [0; BANDS];
        entry.bands[0] = entry.rows;
        entry.with_name = 0;
        entry.with_client = 0;
        if kind != Kind::Rows {
            entry.first_id = 0;
            entry.last_id = 0;
            entry.min_at = 0;
            entry.max_at = 0;
            entry.min_elapsed_us = 0;
            entry.max_elapsed_us = 0;
            entry.name_bloom = [0; NAME_BLOOM_BYTES];
            entry.client_bloom = [0; BLOOM_BYTES];
        } else {
            entry.max_at = entry.min_at;
            entry.max_elapsed_us = entry.min_elapsed_us;
        }
        entry
    };
    let footer = Footer {
        offset: 10_000,
        parts: 2,
        damaged: false,
    };
    let join = |first: Vec<IndexEntry>, second: Vec<IndexEntry>| {
        let part = |entries| TrailerPart {
            first_name: 0,
            names: Vec::new(),
            entries,
        };
        Trailer::join(&footer, [part(first), part(second)]).map(|trailer| trailer.entries.len())
    };
    let order = Err(Refusal::Stream {
        stream: 6,
        fault: Fault::Order,
    });
    let rows = |number, first| entry(Kind::Rows, number, first);
    let counts = |number| entry(Kind::Counts, number, 0);
    assert_eq!(
        join(vec![rows(1, 100), counts(2)], vec![rows(3, 110)]),
        Ok(3)
    );
    assert_eq!(
        join(vec![rows(1, 100), counts(2)], vec![rows(3, 100)]),
        order,
        "the same ids twice, with a counts frame between"
    );
    assert_eq!(
        join(vec![rows(1, 100), counts(2)], vec![rows(3, 105)]),
        order,
        "ids that overlap"
    );
    assert_eq!(
        join(vec![rows(1, 200)], vec![counts(2), rows(3, 100)]),
        order,
        "ids that go back"
    );
}

/// The trailer part of the seeds of the fuzz targets.
pub(super) fn seed_bodies(rng: &mut StdRng) -> Vec<(&'static str, Body<'static>)> {
    vec![(
        "trailer-part",
        Body::TrailerPart(TrailerPart {
            first_name: 0,
            names: vec!["a.example", "b.example", "c.example.org"],
            entries: entries(rng, 6),
        }),
    )]
}

/// The seeds of a sealed segment: the frames of `segment`, two trailer parts whose entries name
/// places in it, and the footer. `log_frame_read` takes it as it is in a file, and `trailer_read`
/// takes the parts as plain frames.
pub(super) fn seed_segments(
    rng: &mut StdRng,
    segment: &[u8],
) -> Vec<(&'static str, String, Vec<u8>)> {
    let end = segment.len() as u64;
    let mut index = entries(rng, 6);
    let step = end / 6;
    for (place, entry) in index.iter_mut().enumerate() {
        entry.number = place as u32;
        entry.offset = step * place as u64;
        entry.length = (step as u32).max(MIN_FRAME as u32);
    }
    let parts = [
        TrailerPart {
            first_name: 0,
            names: vec!["a.example", "b.example"],
            entries: index[..3].to_vec(),
        },
        TrailerPart {
            first_name: 2,
            names: vec!["c.example.org"],
            entries: index[3..].to_vec(),
        },
    ];
    let footer = Footer {
        offset: end,
        parts: parts.len() as u32,
        damaged: false,
    };
    let mut sealed = segment.to_vec();
    let mut tail = segment.to_vec();
    for (number, part) in parts.iter().enumerate() {
        let frame = write(100 + number as u32, &Body::TrailerPart(part.clone())).unwrap();
        sealed.extend_from_slice(&frame);
        tail.extend_from_slice(&super::seeds::plain(&frame));
    }
    sealed.extend_from_slice(&footer.encode());
    tail.extend_from_slice(&footer.encode());
    assert!(
        Trailer::join(&footer, parts).is_ok(),
        "the trailer of the seed holds together"
    );
    vec![
        ("log_frame_read", "sealed-segment".to_owned(), sealed),
        ("trailer_read", "two-parts".to_owned(), tail),
    ]
}

/// What a tail of `trailer_read` reads as, in words: its footer, its parts and their join, read
/// as the fuzz target reads them.
pub(super) fn meaning_of_a_tail(bytes: &[u8]) -> String {
    let start = bytes.len() - FOOTER_BYTES;
    let footer = Footer::parse(bytes[start..].try_into().unwrap()).unwrap();
    let mut at = footer.offset as usize;
    let mut parts = Vec::new();
    for _ in 0..footer.parts {
        let header = Header::parse(&bytes[at..]).unwrap();
        let end = at + HEADER_BYTES + header.unpacked_len as usize;
        match decode_body(&header, &bytes[at + HEADER_BYTES..end]).unwrap() {
            Body::TrailerPart(part) => parts.push(part),
            other => panic!("a part of a tail is {other:?}"),
        }
        at = end;
    }
    format!("{footer:?} {:?}", Trailer::join(&footer, parts))
}

/// The fixtures of the tests of the states, a counts frame and a trailer part, written by the
/// encoder where somebody asks for the seeds: `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p query-log
/// seeds`. Without the variable, each must still read as the body that the encoder writes. A
/// stage that does not decode their kinds yet holds them as they are.
#[test]
fn seeds_of_the_fixtures_of_the_later_kinds() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/frame/fixtures");
    let mut rng = StdRng::seed_from_u64(0x6669_7874);
    let mut bodies = super::counts_tests::seed_bodies(&mut rng);
    bodies.extend(seed_bodies(&mut rng));
    for (label, body) in bodies {
        if !matches!(label, "counts" | "trailer-part") {
            continue;
        }
        let path = dir.join(format!("{label}.frame"));
        let frame = write(0, &body).unwrap();
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, &frame).unwrap();
        }
        let on_disk =
            std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let mut unpacked = Vec::new();
        match read(&on_disk, 0, Before::default(), &mut unpacked) {
            Ok(Read::Valid { body: read, .. }) => assert_eq!(read, body, "{}", path.display()),
            other => panic!("{} reads as {other:?}", path.display()),
        }
    }
}
