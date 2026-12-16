//! The frames (`frame.rs`): their bytes against literals written by hand, the round trip of the
//! small kinds, the bounds of the envelope and of a body, and the seeds of the fuzz targets. The
//! helpers here serve the tests of each kind as well.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::wire::{Crc, In, Out};
use super::*;
use crate::{HOUR_MS, OneIn};

/// A text of exactly `bytes` bytes, with letters of two bytes among those of one, so a bound
/// counts bytes and not letters.
pub(super) fn text_of(rng: &mut StdRng, bytes: usize) -> String {
    let mut text = String::with_capacity(bytes);
    while text.len() < bytes {
        match bytes - text.len() >= 2 && rng.random_bool(0.2) {
            true => text.push('é'),
            false => text.push(char::from(b'a' + rng.random_range(0..26))),
        }
    }
    text
}

pub(super) fn pick<T: Copy>(rng: &mut StdRng, from: &[T]) -> T {
    from[rng.random_range(0..from.len())]
}

/// The body read back from `frame`, written from `body` as number `number`.
pub(super) fn round_trip(number: u32, body: &Body<'_>) {
    let frame = write(number, body).unwrap();
    let mut unpacked = Vec::new();
    match read(&frame, 0, Before::default(), &mut unpacked).unwrap() {
        Read::Valid { header, body: read } => {
            assert_eq!(header.number, number);
            assert_eq!(header.kind, body.kind());
            assert_eq!(header.frame_len(), frame.len());
            assert_eq!(&read, body);
        }
        Read::Unsupported(envelope) => panic!("a frame of this build is unsupported: {envelope:?}"),
    }
}

/// A random head, gap, run, mark and start write and read back to themselves.
#[test]
fn random_small_bodies_read_back_to_themselves() {
    let mut rng = StdRng::seed_from_u64(0x6b69_6e64);
    for _ in 0..200 {
        round_trip(
            rng.random(),
            &Body::Head(Head {
                store: rng.random(),
                segment: rng.random(),
                opened_at: rng.random(),
                bound: match rng.random_range(0..4) {
                    0 => HeadBound::Unknown,
                    1 => HeadBound::Empty,
                    code => HeadBound::Open {
                        hour: rng.random_range(i64::MIN / HOUR_MS..=i64::MAX / HOUR_MS) * HOUR_MS,
                        policy: code == 3,
                    },
                },
            }),
        );
        let from_at: i64 = rng.random_range(i64::MIN / 2..i64::MAX / 2);
        round_trip(
            rng.random(),
            &Body::Gap(Gap {
                from_at,
                to_at: from_at + rng.random_range(0..i64::MAX / 2),
                rows: rng
                    .random_bool(0.5)
                    .then(|| rng.random_range(0..u64::MAX - 1)),
                cause: pick(
                    &mut rng,
                    &[GapCause::Torn, GapCause::Lost, GapCause::Dropped],
                ),
            }),
        );
        round_trip(
            rng.random(),
            &Body::Run(Run {
                first_id: rng.random(),
                one_in: OneIn::of(rng.random_range(1..=u32::MAX)),
            }),
        );
        let mark = match rng.random_bool(0.5) {
            true => Mark::Day(rng.random_range(-100_000..100_000i64) * 86_400_000),
            false => Mark::Month {
                year: rng.random(),
                month: rng.random_range(1..=12),
            },
        };
        round_trip(rng.random(), &Body::Mark(mark));
        round_trip(
            rng.random(),
            &Body::Start(Begin {
                first_id: rng.random_range(1..MAX_ID),
                at: rng.random(),
            }),
        );
    }
}

/// The first id of a start is an id that a row can take: 1 or more, and below 2^53.
/// Break: drop the test of the bound in `decode_begin`.
#[test]
fn a_start_whose_first_id_no_row_can_take_is_refused() {
    let start = |first_id| write(0, &Body::Start(Begin { first_id, at: 7 }));
    assert!(start(1).is_ok());
    assert!(start(MAX_ID - 1).is_ok());
    for first_id in [0, MAX_ID, u64::MAX] {
        assert!(
            matches!(
                start(first_id),
                Err(Unwritable::Refused(Refusal::Stream { .. }))
            ),
            "{first_id}"
        );
    }
}

/// A body that reads back as another is refused, not written: a count of a gap past the largest
/// that its column holds.
/// Break: drop the compare of the body read back in `write`.
#[test]
fn a_value_that_its_column_cannot_hold_is_not_written() {
    let gap = |rows| {
        write(
            0,
            &Body::Gap(Gap {
                from_at: 0,
                to_at: 1,
                rows,
                cause: GapCause::Dropped,
            }),
        )
    };
    assert!(gap(Some(u64::MAX - 1)).is_ok());
    assert!(matches!(gap(Some(u64::MAX)), Err(Unwritable::Differs)));
}

/// `decode_body` takes a body of exactly the length that its header states, and of 5 MiB at
/// most, before it reads a stream.
/// Break: drop either test at the start of `decode_body`.
#[test]
fn a_body_of_another_length_is_refused() {
    let unpacked = wire::join(&[small::encode_gap(&Gap {
        from_at: 0,
        to_at: 1,
        rows: None,
        cause: GapCause::Torn,
    })]);
    let mut header = Header::empty(Kind::Gap);
    header.unpacked_len = unpacked.len() as u32;
    assert!(decode_body(&header, &unpacked).is_ok());
    let mut longer = unpacked.clone();
    longer.push(0);
    assert_eq!(decode_body(&header, &longer), Err(Refusal::Unpacked));
    assert_eq!(decode_body(&header, &unpacked[1..]), Err(Refusal::Unpacked));
    let big = vec![0; MAX_UNPACKED + 1];
    header.unpacked_len = big.len() as u32;
    assert_eq!(
        decode_body(&header, &big),
        Err(Refusal::UnpackedLength(MAX_UNPACKED as u32 + 1))
    );
    header.unpacked_len = MAX_UNPACKED as u32;
    assert_eq!(
        decode_body(&header, &big[1..]),
        Err(Refusal::Table),
        "5 MiB exactly passes its bound and reads its table"
    );
}

/// The bounds of the envelope hold at their value, and refuse one more: the body at 6 MiB, the
/// unpacked body at 5 MiB, the rows at 4,096, and the header at 256 bytes.
/// Break: write `<` for `<=` in a bound of `Envelope::parse`.
#[test]
fn the_bounds_of_the_envelope_hold_at_their_value() {
    let frame = write(
        0,
        &Body::Gap(Gap {
            from_at: 0,
            to_at: 1,
            rows: None,
            cause: GapCause::Torn,
        }),
    )
    .unwrap();
    let with = |at: usize, value: u32| {
        let mut bytes = frame[..32].to_vec();
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        Envelope::parse(&bytes)
    };
    for (at, bound, refusal) in [
        (
            12,
            MAX_BODY as u32,
            Refusal::BodyLength(MAX_BODY as u32 + 1),
        ),
        (
            16,
            MAX_UNPACKED as u32,
            Refusal::UnpackedLength(MAX_UNPACKED as u32 + 1),
        ),
        (20, MAX_ROWS as u32, Refusal::Rows(MAX_ROWS as u32 + 1)),
        (
            8,
            MAX_HEADER as u32,
            Refusal::HeaderLength(MAX_HEADER as u32 + 1),
        ),
    ] {
        assert!(with(at, bound).is_ok(), "the bound at {at}");
        assert_eq!(with(at, bound + 1), Err(refusal));
    }
    // A frame of a later version with a header of 256 bytes is unsupported, so it reads.
    let mut later = frame.clone();
    later[6..8].copy_from_slice(&2u16.to_le_bytes());
    later[8..12].copy_from_slice(&(MAX_HEADER as u32).to_le_bytes());
    later.splice(
        HEADER_BYTES..HEADER_BYTES,
        vec![0; MAX_HEADER - HEADER_BYTES],
    );
    let crc = crc_for(&later).unwrap();
    later[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    let mut unpacked = Vec::new();
    assert!(matches!(
        read(&later, 0, Before::default(), &mut unpacked),
        Ok(Read::Unsupported(envelope)) if envelope.header_len == MAX_HEADER as u32
    ));
}

/// The CRC is CRC-32 of IEEE 802.3: the check value of its catalogue for "123456789".
/// Break: start the register at 0 in place of all ones.
#[test]
fn the_crc_gives_the_check_value_of_crc_32() {
    assert_eq!(Crc::new().add(b"123456789").value(), 0xCBF4_3926);
    assert_eq!(Crc::new().add(b"1234").add(b"56789").value(), 0xCBF4_3926);
}

/// The largest value of a column that can be empty has no room for its 1, and is written as the
/// one below it: the compare of `write` then refuses its body.
#[test]
fn the_largest_value_of_a_column_that_can_be_empty_is_written_as_the_one_below() {
    let mut largest = Out::default();
    largest.some(Some(u64::MAX));
    let mut below = Out::default();
    below.some(Some(u64::MAX - 1));
    assert_eq!(largest.0, below.0);
    let mut none = Out::default();
    none.some(None);
    assert_eq!(none.0, [0]);
}

/// The varints are LEB128: seven bits a byte, the low group first, and the zigzag of a signed
/// value puts its sign in bit 0.
#[test]
fn varints_take_the_bytes_of_leb128() {
    let mut out = Out::default();
    out.varint(300);
    out.varint(0);
    out.varint(u64::MAX);
    out.signed(-1);
    out.signed(1);
    out.signed(-64);
    assert_eq!(
        out.0,
        [
            0xAC, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x01,
            0x02, 0x7F
        ]
    );
    let mut stream = In::new(&out.0, 0);
    assert_eq!(stream.varint(), Ok(300));
    assert_eq!(stream.varint(), Ok(0));
    assert_eq!(stream.varint(), Ok(u64::MAX));
    assert_eq!(stream.signed(), Ok(-1));
    assert_eq!(stream.signed(), Ok(1));
    assert_eq!(stream.signed(), Ok(-64));
    assert_eq!(stream.end(), Ok(()));
}

/// The first 32 bytes of a gap frame of number 7, and its unpacked body, byte by byte.
/// Break: write the kind before the magic, or the number as big endian.
#[test]
fn a_frame_has_the_bytes_of_its_layout() {
    let gap = Gap {
        from_at: 0,
        to_at: 0,
        rows: None,
        cause: GapCause::Torn,
    };
    let frame = write(7, &Body::Gap(gap)).unwrap();
    let body_len = (frame.len() - 104) as u32;
    assert_eq!(&frame[0..4], b"TQL1");
    assert_eq!(&frame[4..6], [4, 0], "the kind of a gap");
    assert_eq!(&frame[6..8], [1, 0], "version 1");
    assert_eq!(&frame[8..12], [104, 0, 0, 0], "the length of the header");
    assert_eq!(&frame[12..16], body_len.to_le_bytes());
    assert_eq!(
        &frame[16..20],
        [14, 0, 0, 0],
        "the table of one stream and four bytes"
    );
    assert_eq!(&frame[20..24], [0, 0, 0, 0], "no row");
    assert_eq!(&frame[28..32], [7, 0, 0, 0], "the number");
    assert!(frame[32..104].iter().all(|byte| *byte == 0));
    let crc = Crc::new().add(&frame[..24]).add(&frame[28..]).value();
    assert_eq!(&frame[24..28], crc.to_le_bytes());
    let mut unpacked = Vec::new();
    wire::unpack(&frame[104..], 14, &mut unpacked).unwrap();
    assert_eq!(
        unpacked,
        [1, 0, 10, 0, 0, 0, 4, 0, 0, 0, 0x00, 0x00, 0x00, 0x01],
        "one stream at 10 of 4 bytes: from 0, to 0, no count, torn"
    );
    let rollup = write(0, &Body::Mark(Mark::Day(0))).unwrap();
    assert_eq!(&rollup[0..8], [b'T', b'Q', b'R', b'1', 10, 0, 1, 0]);
}

/// Where somebody asks for them, the seeds of the fuzz targets, written by the encoder:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p query-log seeds`. Without the variable, each seed on
/// the disk must still read as what the encoder writes now, so a change of the form refreshes
/// them. The test compares what each seed reads as, not its bytes: a new build of zstd can pack
/// the same body in other bytes.
#[test]
fn seeds_for_the_frame_targets() {
    let fuzz = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds");
    let seeds = super::seeds::all();
    let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
    for (target, label, bytes) in &seeds {
        let path = fuzz.join(target).join(label);
        if write {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, bytes).unwrap();
        }
        let on_disk =
            std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(
            super::seeds::meaning(target, &on_disk),
            super::seeds::meaning(target, bytes),
            "{} does not read as what the encoder writes",
            path.display()
        );
    }
    assert!(seeds.len() >= 7, "only {} seeds", seeds.len());
}

/// A request of a job, with `who` of `bytes` bytes.
fn job_request(rng: &mut StdRng, number: u32, bytes: usize) -> Request {
    Request {
        who: text_of(rng, bytes),
        at: rng.random_range(-1_000_000..1_000_000_000_000),
        number,
        column: pick(rng, &[crate::Column::Name, crate::Column::Client]),
        purge: rng.random_bool(0.5),
    }
}

/// A cursor of step 4, or none.
fn job_cursor(rng: &mut StdRng) -> Option<Cursor> {
    rng.random_bool(0.5).then(|| Cursor {
        phase: pick(rng, &[Phase::Segments, Phase::Months]),
        number: rng.random(),
        name_rows: rng.random(),
        client_rows: rng.random(),
    })
}

/// A random job, with each part some or none.
fn random_job(rng: &mut StdRng) -> Job {
    let requests = rng.random_range(0..=JOB_REQUESTS);
    let requests = (0..requests)
        .map(|number| {
            let bytes = rng.random_range(1..=WHO_BYTES);
            job_request(rng, u32::try_from(number).unwrap(), bytes)
        })
        .collect();
    let names = rng.random_range(0..=DELETED_NAMES);
    let deleted = (0..names)
        .map(|_| {
            let bytes = rng.random_range(1..64);
            text_of(rng, bytes)
        })
        .collect();
    let boundary = rng.random_bool(0.5).then(|| Boundary {
        line: rng.random(),
        due: rng.random_bool(0.5).then(|| JobDue {
            hour: rng.random(),
            covers: rng.random_bool(0.5).then(|| Position {
                segment: rng.random(),
                frame: rng.random(),
            }),
        }),
        segment: rng.random(),
    });
    let next = rng.random_bool(0.5).then(|| Next {
        id: rng.random_range(1..1 << JOB_ID_BITS),
        requests: (0..rng.random_range(0..4))
            .map(|number| job_request(rng, number, 8))
            .collect(),
    });
    Job {
        id: rng.random_range(1..1 << JOB_ID_BITS),
        started_at: rng.random(),
        requests,
        deleted,
        boundary,
        cursor: job_cursor(rng),
        in_work: job_cursor(rng),
        starts: rng.random(),
        next,
        room: rng.random_bool(0.5).then(|| JobRoom {
            before: rng
                .random_bool(0.5)
                .then(|| rng.random_range(0..u64::MAX - 1)),
            spent: rng.random(),
            files: [
                rng.random_bool(0.5)
                    .then(|| (rng.random_range(0..=9_999), rng.random_range(1..=12))),
                rng.random_bool(0.5)
                    .then(|| (rng.random_range(0..=9_999), rng.random_range(1..=12))),
            ],
        }),
        split: (0..rng.random_range(0..3u64))
            .map(|n| {
                let count = rng.random_range(1..=4);
                let day = rng.random_range(0..1_000_000_000_000);
                crate::frame::Split {
                    segment: n * 100 + 1,
                    first: n * 100 + 50,
                    count,
                    rolled_at: rng.random(),
                    day,
                    slots: (0..count)
                        .map(|slot| rng.random_bool(0.5).then_some(n as u32 * 10 + slot + 1))
                        .collect(),
                }
            })
            .collect(),
        gone: (0..rng.random_range(0..4u64))
            .map(|n| {
                let first = n * 1_000 + rng.random_range(1..500);
                let one = rng.random_range(-1_000_000i64..1_000_000) * HOUR_MS;
                let two = rng.random_range(-1_000_000i64..1_000_000) * HOUR_MS;
                let hours = rng.random_bool(0.8).then_some((one.min(two), one.max(two)));
                crate::frame::Gone {
                    first,
                    last: first + rng.random_range(0..100),
                    hours,
                    unknown: hours.is_none() || rng.random_bool(0.3),
                }
            })
            .collect(),
    }
}

/// A random job file writes and reads back to itself, in one frame of its own magic.
#[test]
fn random_jobs_read_back_to_themselves() {
    let mut rng = StdRng::seed_from_u64(0x7a0b);
    for _ in 0..64 {
        let job = random_job(&mut rng);
        round_trip(0, &Body::Job(Box::new(job)));
    }
    let frame = write(0, &Body::Job(Box::new(random_job(&mut rng)))).unwrap();
    assert_eq!(frame[..4], *b"TQJ1");
}

/// Whether the job `job` writes, and its frame reads back.
fn job_reads(job: Job) -> bool {
    let Ok(frame) = write(0, &Body::Job(Box::new(job))) else {
        return false;
    };
    let mut unpacked = Vec::new();
    matches!(
        read(&frame, 0, Before::default(), &mut unpacked),
        Ok(Read::Valid { .. })
    )
}

/// A job past a bound does not read: 65 requests, a `who` that is empty or of 1,025 bytes, an
/// id of 64 bits, 258 deleted names, and deleted names of more than 64 KiB in all, though each is
/// in its own bound. Break: no bound on the bytes of all the names.
#[test]
fn a_job_past_its_bounds_does_not_read() {
    let mut rng = StdRng::seed_from_u64(0x7a0c);
    let mut base = random_job(&mut rng);
    base.requests.truncate(1);
    base.next = None;
    assert!(job_reads(base.clone()));
    let mut job = base.clone();
    job.requests = (0..=JOB_REQUESTS)
        .map(|number| job_request(&mut rng, u32::try_from(number).unwrap(), 4))
        .collect();
    assert!(!job_reads(job));
    for bytes in [0, WHO_BYTES + 1] {
        let mut job = base.clone();
        job.requests = vec![job_request(&mut rng, 0, bytes)];
        assert!(!job_reads(job), "a who of {bytes} bytes");
    }
    let mut job = base.clone();
    job.id = 1 << JOB_ID_BITS;
    assert!(!job_reads(job));
    let mut job = base.clone();
    job.deleted = (0..=DELETED_NAMES)
        .map(|n| format!("set-aside/{n}"))
        .collect();
    assert!(!job_reads(job));
    // 17 names of 4,000 bytes: each in the bound of a name, 68,000 bytes in all.
    let long = |n: usize| format!("set-aside/{n:02}{}", "x".repeat(3_988));
    let mut job = base.clone();
    job.deleted = (0..16).map(long).collect();
    assert!(job_reads(job.clone()), "16 names, 64,000 bytes");
    job.deleted.push(long(16));
    assert!(!job_reads(job));
    let mut job = base;
    job.deleted = vec!["x".repeat(DELETED_BYTES)];
    assert!(!job_reads(job), "one name past the bound of a name");
}

/// The room of a job in memory mode reads back, with no U and with the largest U and spent. A
/// job with no room writes the bytes of the form before the room, so a job file of the disk keeps
/// its bytes. A tail of the room of another kind does not read. Break: write the room tail always,
/// or read a tail of any kind.
#[test]
fn a_job_keeps_its_room_and_a_job_of_the_disk_its_bytes() {
    let mut rng = StdRng::seed_from_u64(0x7a0e);
    let mut job = random_job(&mut rng);
    job.room = None;
    job.split = Vec::new();
    job.gone = Vec::new();
    let plain = job::encode_job(&job).0;
    for room in [
        JobRoom::default(),
        JobRoom {
            before: Some(u64::MAX - 1),
            spent: u64::MAX,
            files: [Some((9_999, 12)), Some((0, 1))],
        },
        JobRoom {
            before: Some(17_707_008),
            spent: 40_960,
            files: [Some((2026, 12)), None],
        },
    ] {
        let mut roomy = job.clone();
        roomy.room = Some(room);
        let bytes = job::encode_job(&roomy).0;
        assert_eq!(bytes[..plain.len()], plain[..]);
        assert!(bytes.len() > plain.len());
        assert_eq!(job::decode_job(In::new(&bytes, 0)), Ok(roomy));
    }
    assert_eq!(job::decode_job(In::new(&plain, 0)), Ok(job.clone()));
    let mut other = plain.clone();
    other.extend([2, 0, 0]);
    assert!(job::decode_job(In::new(&other, 0)).is_err());
    let mut short = plain;
    short.push(1);
    assert!(
        job::decode_job(In::new(&short, 0)).is_err(),
        "a tail cut short"
    );
}

/// A job of another form, or with a byte after its end, does not read.
#[test]
fn a_job_of_another_form_does_not_read() {
    let mut rng = StdRng::seed_from_u64(0x7a0d);
    let mut job = random_job(&mut rng);
    job.requests.truncate(1);
    let bytes = job::encode_job(&job).0;
    assert_eq!(job::decode_job(In::new(&bytes, 0)), Ok(job));
    assert_eq!(bytes[0], JOB_FORM);
    let mut later = bytes.clone();
    later[0] = JOB_FORM + 1;
    assert!(job::decode_job(In::new(&later, 0)).is_err());
    let mut longer = bytes;
    longer.push(0);
    assert!(job::decode_job(In::new(&longer, 0)).is_err());
}
