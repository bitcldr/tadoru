//! The fields at the end of a job file: the splits of tag 2 after the room, which name the segments
//! of step 4 that one trailer cannot hold, with the numbers and the slots of their parts, and the
//! gone segments of tag 3 after them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::job::{self, Gone, Job, JobRoom, Split};
use super::wire::In;
use super::{JOB_SPLITS, SPLIT_PARTS};

/// A job of one request, with no room and no split.
fn plain() -> Job {
    Job {
        id: 7,
        started_at: 1_796_256_000_000,
        requests: vec![super::Request {
            who: "admin".to_owned(),
            at: 1_796_256_000_000,
            number: 1,
            column: crate::Column::Name,
            purge: false,
        }],
        deleted: Vec::new(),
        boundary: None,
        cursor: None,
        in_work: None,
        starts: 0,
        next: None,
        room: None,
        split: Vec::new(),
        gone: Vec::new(),
    }
}

fn split(segment: u64, first: u64, count: u32, slots: &[Option<u32>]) -> Split {
    Split {
        segment,
        first,
        count,
        rolled_at: 1_796_256_000_000,
        day: 1_796_256_000_000,
        slots: slots.to_vec(),
    }
}

fn bytes(job: &Job) -> Vec<u8> {
    job::encode_job(job).0
}

fn reads(bytes: &[u8]) -> Result<Job, super::Refusal> {
    job::decode_job(In::new(bytes, 0))
}

/// A job with splits reads back to itself, with no room and with a room, and a job with no split
/// keeps the bytes of the form before the splits. Break: the decode drops the field of tag 2.
#[test]
fn a_job_keeps_its_splits_and_a_job_with_none_its_bytes() {
    let job = plain();
    let before = bytes(&job);
    assert_eq!(reads(&before), Ok(job.clone()));
    let mut split_only = job.clone();
    split_only.split = vec![
        split(3, 9, 2, &[Some(4), None]),
        split(5, 11, 1, &[Some(5)]),
    ];
    let with = bytes(&split_only);
    assert_eq!(with[..before.len()], before[..]);
    assert_eq!(reads(&with), Ok(split_only.clone()));
    let mut both = split_only;
    both.room = Some(JobRoom::default());
    assert_eq!(reads(&bytes(&both)), Ok(both.clone()));
    let mut room_only = both;
    room_only.split = Vec::new();
    assert_eq!(reads(&bytes(&room_only)), Ok(room_only));
}

/// A tail of a tag that this build does not know, the tags out of their order, and a tag twice do
/// not read. Break: the decode passes a tag that it does not know over.
#[test]
fn a_tail_of_an_unknown_tag_or_out_of_order_does_not_read() {
    let mut job = plain();
    job.split = vec![split(3, 9, 1, &[None])];
    let with = bytes(&job);
    let mut unknown = bytes(&plain());
    unknown.extend([4, 0]);
    assert!(reads(&unknown).is_err());
    // The split before the room.
    let mut roomy = plain();
    roomy.room = Some(JobRoom::default());
    let room_tail = bytes(&roomy)[bytes(&plain()).len()..].to_vec();
    let mut swapped = with.clone();
    swapped.extend(&room_tail);
    assert!(reads(&swapped).is_err(), "the room after the splits");
    let split_tail = with[bytes(&plain()).len()..].to_vec();
    let mut twice = with;
    twice.extend(&split_tail);
    assert!(reads(&twice).is_err(), "the splits twice");
}

/// A split out of its bounds does not read: no number, a reserve at or before its segment, a
/// reserve that overflows the numbers, too many numbers, two splits whose numbers meet or of one
/// segment, two parts at one slot of one day, a slot 0, and too many splits. Break: the decode
/// takes a reserve that overflows the numbers.
#[test]
fn a_split_past_its_bounds_does_not_read() {
    let with = |splits: Vec<Split>| {
        let mut job = plain();
        job.split = splits;
        reads(&bytes(&job))
    };
    assert!(with(vec![split(3, 9, 1, &[None])]).is_ok());
    assert!(with(vec![split(3, 9, 0, &[])]).is_err(), "no number");
    assert!(
        with(vec![split(9, 9, 1, &[None])]).is_err(),
        "at its segment"
    );
    assert!(
        with(vec![split(3, u64::MAX, 1, &[None])]).is_err(),
        "a reserve that overflows"
    );
    assert!(
        with(vec![split(
            3,
            9,
            SPLIT_PARTS + 1,
            &vec![None; SPLIT_PARTS as usize + 1]
        )])
        .is_err(),
        "too many numbers"
    );
    assert!(
        with(vec![
            split(3, 9, 2, &[None, None]),
            split(4, 10, 1, &[None])
        ])
        .is_err(),
        "numbers that meet"
    );
    assert!(
        with(vec![split(3, 9, 1, &[None]), split(3, 20, 1, &[None])]).is_err(),
        "one segment twice"
    );
    assert!(
        with(vec![split(3, 9, 2, &[Some(4), Some(4)])]).is_err(),
        "one slot twice"
    );
    assert!(
        with(vec![
            split(3, 9, 1, &[Some(4)]),
            split(5, 12, 1, &[Some(4)])
        ])
        .is_err(),
        "one slot of one day in two splits"
    );
    assert!(with(vec![split(3, 9, 1, &[Some(0)])]).is_err(), "slot 0");
    let many = (0..=JOB_SPLITS as u64)
        .map(|n| split(n * 10 + 1, n * 10 + 5, 1, &[None]))
        .collect();
    assert!(with(many).is_err(), "too many splits");
}

/// The hour of each case of the gone files.
const HOUR: i64 = 3_600_000;

fn gone(first: u64, last: u64, hours: Option<(i64, i64)>, unknown: bool) -> Gone {
    Gone {
        first,
        last,
        hours,
        unknown,
    }
}

/// A job with gone files reads back to itself, alone and after a room and splits: an entry with
/// hours, one with `unknown`, and one with both. The bytes of the form before it stay in front. A
/// job with none keeps the bytes of today. Breaks: write tag 3 before tag 2, and write tag 3 for
/// every job.
#[test]
fn a_job_keeps_its_gone_files_and_a_job_with_none_its_bytes() {
    let job = plain();
    let before = bytes(&job);
    // The bytes of a job of one request of today: the form, the id, the start, the request, no
    // name, no boundary, no cursor, no file in work, no start and no next job.
    let mut today = vec![1, 7];
    today.extend(&before[2..before.len() - 6]);
    today.extend([0, 0, 0, 0, 0, 0]);
    assert_eq!(before, today);
    let mut alone = job.clone();
    alone.gone = vec![gone(2, 2, Some((10 * HOUR, 12 * HOUR)), false)];
    let with = bytes(&alone);
    assert_eq!(with[..before.len()], before[..]);
    assert_eq!(reads(&with), Ok(alone.clone()));
    let mut all = alone;
    all.room = Some(JobRoom::default());
    all.split = vec![split(3, 9, 1, &[None])];
    all.gone = vec![
        gone(2, 2, Some((10 * HOUR, 12 * HOUR)), false),
        gone(4, 4, None, true),
        gone(6, 8, Some((-3 * HOUR, HOUR)), true),
    ];
    assert_eq!(reads(&bytes(&all)), Ok(all.clone()));
    let mut no_gone = all;
    no_gone.gone = Vec::new();
    assert_eq!(reads(&bytes(&no_gone)), Ok(no_gone));
}

/// Gone files out of their bounds do not read: no entry, too many entries, a last before its
/// first, two entries out of their order or that meet, a byte of flags of 0 or 4, a latest hour
/// before the least, an hour that is not at the start of an hour or past the bound, and tag 3
/// twice or before tag 2. Break: drop the check of the order of the entries.
#[test]
fn gone_files_past_their_bounds_do_not_read() {
    let with = |list: Vec<Gone>| {
        let mut job = plain();
        job.gone = list;
        reads(&bytes(&job))
    };
    let fine = gone(3, 5, Some((HOUR, 2 * HOUR)), false);
    assert!(with(vec![fine]).is_ok());
    let edge = job::GONE_HOUR_BOUND;
    assert!(with(vec![gone(3, 3, Some((-edge, edge)), false)]).is_ok());
    assert!(
        with(vec![gone(3, 3, Some((-edge, edge + HOUR)), false)]).is_err(),
        "an hour past the bound"
    );
    assert!(
        with(vec![gone(3, 3, Some((-edge - HOUR, edge)), false)]).is_err(),
        "an hour before the bound"
    );
    assert!(
        with(vec![gone(5, 3, None, true)]).is_err(),
        "the last before the first"
    );
    assert!(
        with(vec![gone(4, 4, None, true), gone(2, 2, None, true)]).is_err(),
        "out of order"
    );
    assert!(
        with(vec![gone(2, 4, None, true), gone(4, 6, None, true)]).is_err(),
        "two that meet"
    );
    assert!(
        with(
            (1..=job::GONE_KEPT as u64 + 1)
                .map(|n| gone(n, n, None, true))
                .collect()
        )
        .is_err(),
        "too many"
    );
    assert!(
        with(vec![gone(3, 3, Some((2 * HOUR, HOUR)), false)]).is_err(),
        "the latest before the least"
    );
    assert!(
        with(vec![gone(3, 3, Some((HOUR + 1, 2 * HOUR)), false)]).is_err(),
        "a least not at an hour"
    );
    let mut job = plain();
    job.gone = vec![gone(3, 3, None, true)];
    let one = bytes(&job);
    let mut flags = one.clone();
    *flags.last_mut().unwrap() = 0;
    assert!(reads(&flags).is_err(), "flags of 0");
    *flags.last_mut().unwrap() = 4;
    assert!(reads(&flags).is_err(), "flags of 4");
    let tail = one[bytes(&plain()).len()..].to_vec();
    let mut none = bytes(&plain());
    none.extend([3, 0]);
    assert!(reads(&none).is_err(), "no entry");
    let mut twice = one.clone();
    twice.extend(&tail);
    assert!(reads(&twice).is_err(), "tag 3 twice");
    let mut splits = plain();
    splits.split = vec![split(3, 9, 1, &[None])];
    let split_tail = bytes(&splits)[bytes(&plain()).len()..].to_vec();
    let mut swapped = one;
    swapped.extend(&split_tail);
    assert!(reads(&swapped).is_err(), "tag 3 before tag 2");
}

/// The list: a new file takes its own entry in the order of the numbers, a file again merges into
/// its entry, the least and the latest hours and `unknown` join, and the entry past the bound
/// merges the two of the largest numbers. Breaks: merge every file into one entry, and pass the
/// bound.
#[test]
fn the_list_of_gone_files_keeps_one_entry_for_each_file_up_to_its_bound() {
    let mut list = Vec::new();
    Gone::add(&mut list, gone(4, 4, Some((10 * HOUR, 11 * HOUR)), false));
    Gone::add(&mut list, gone(2, 2, Some((12 * HOUR, 13 * HOUR)), false));
    assert_eq!(
        list,
        vec![
            gone(2, 2, Some((12 * HOUR, 13 * HOUR)), false),
            gone(4, 4, Some((10 * HOUR, 11 * HOUR)), false)
        ]
    );
    Gone::add(&mut list, gone(4, 4, Some((9 * HOUR, 9 * HOUR)), true));
    assert_eq!(list[1], gone(4, 4, Some((9 * HOUR, 11 * HOUR)), true));
    Gone::add(&mut list, gone(2, 2, None, false));
    assert_eq!(list[0], gone(2, 2, Some((12 * HOUR, 13 * HOUR)), false));
    let mut many = Vec::new();
    for n in 1..=job::GONE_KEPT as u64 + 1 {
        let hour = n as i64 * HOUR;
        Gone::add(&mut many, gone(n * 2, n * 2, Some((hour, hour)), false));
    }
    assert_eq!(many.len(), job::GONE_KEPT);
    let kept = job::GONE_KEPT as u64;
    assert_eq!(
        many[job::GONE_KEPT - 2],
        gone(
            2 * (kept - 1),
            2 * (kept - 1),
            Some(((kept as i64 - 1) * HOUR, (kept as i64 - 1) * HOUR)),
            false
        )
    );
    assert_eq!(
        many[job::GONE_KEPT - 1],
        gone(
            2 * kept,
            2 * (kept + 1),
            Some((kept as i64 * HOUR, (kept as i64 + 1) * HOUR)),
            false
        )
    );
    // A file inside the range merges into it.
    Gone::add(&mut many, gone(2 * kept + 1, 2 * kept + 1, None, true));
    assert_eq!(many.len(), job::GONE_KEPT);
    assert!(many[job::GONE_KEPT - 1].unknown);
}
