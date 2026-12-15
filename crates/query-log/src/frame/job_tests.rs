//! The splits of a job file: the field of tag 2 after the room, which names the segments of step 4
//! that one trailer cannot hold, with the numbers and the slots of their parts.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::job::{self, Job, JobRoom, Split};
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
    unknown.extend([3, 0]);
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
