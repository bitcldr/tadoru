//! The counts of the last hour of an upstream. The numbers of the minutes and of the slots are
//! written out here, and not taken from the code.

#![allow(clippy::unwrap_used)]

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::AtomicUsize;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tadoru_core::bands::Band;

use super::*;

const MINUTE: Duration = Duration::from_secs(60);

fn ms(millis: u64) -> Attempt {
    Attempt::Answered(Duration::from_millis(millis))
}

/// The answered, failed and dropped attempts of a read at `now`.
fn counts(recent: &Recent, now: Instant) -> (u64, u64, u64) {
    let read = recent.read(now);
    assert_eq!(read.asked(), read.answered + read.failed + read.dropped);
    (read.answered, read.failed, read.dropped)
}

/// Each way that an attempt ends has a count of its own, and the times hold the answered ones
/// alone. Breaks: count a failure in a band; count a dropped attempt as failed; leave one of them
/// out of `asked`.
#[test]
fn each_end_of_an_attempt_has_its_own_count() {
    let start = Instant::now();
    let recent = Recent::new(start);
    let empty = recent.read(start);
    assert_eq!((empty.asked(), empty.times.percentile(50)), (0, None));

    for attempt in [ms(15), ms(15), ms(50), Attempt::Failed, Attempt::Failed] {
        recent.record(attempt, start);
    }
    for _ in 0..4 {
        recent.record(Attempt::Dropped, start);
    }
    let read = recent.read(start);
    assert_eq!((read.answered, read.failed, read.dropped), (3, 2, 4));
    assert_eq!(read.asked(), 9);
    assert_eq!(read.times.total(), 3);
    let band = |from_us, to_us| {
        Some(Band {
            from_us,
            to_us: Some(to_us),
        })
    };
    assert_eq!(read.times.percentile(50), band(13_300, 17_800));
    assert_eq!(read.times.percentile(95), band(42_200, 56_200));
}

/// The longest time there is falls in the last band, and one of no length in the first.
#[test]
fn the_longest_and_the_shortest_time_have_a_band() {
    let start = Instant::now();
    let recent = Recent::new(start);
    recent.record(Attempt::Answered(Duration::ZERO), start);
    recent.record(Attempt::Answered(Duration::MAX), start);
    let times = recent.read(start).times;
    assert_eq!(times.total(), 2);
    assert_eq!(times.percentile(50).unwrap().from_us, 0);
    assert_eq!(times.percentile(100).unwrap().to_us, None);
}

/// A sample counts for the hour after its 5 minutes, and not one moment more. Its place then takes
/// new samples from nothing. Breaks: read 12 slots or 14; add to a count of 65 minutes before; count
/// a word of any minutes in a read.
#[test]
fn a_sample_leaves_at_the_end_of_its_hour() {
    let start = Instant::now();
    let recent = Recent::new(start);
    for attempt in [ms(1), Attempt::Failed, Attempt::Dropped] {
        recent.record(attempt, start + 4 * MINUTE);
    }
    let last = start + 65 * MINUTE - Duration::from_nanos(1);
    assert_eq!(counts(&recent, last), (1, 1, 1));
    assert_eq!(counts(&recent, start + 65 * MINUTE), (0, 0, 0));
    recent.record(Attempt::Failed, start + 65 * MINUTE);
    assert_eq!(counts(&recent, start + 65 * MINUTE), (0, 1, 0));
    // Much later, with no writer between.
    assert_eq!(counts(&recent, start + 6000 * MINUTE), (0, 0, 0));
}

/// The counts cover the time since the start, and then the last 60 to 65 minutes. Break: give the
/// start of the open slot.
#[test]
fn the_figures_say_since_when_they_count() {
    let start = Instant::now();
    let recent = Recent::new(start);
    let since = |minutes: u32| recent.read(start + minutes * MINUTE).since - start;
    assert_eq!(since(0), Duration::ZERO);
    assert_eq!(since(64), Duration::ZERO);
    assert_eq!(since(65), 5 * MINUTE);
    assert_eq!(since(134), 70 * MINUTE);
    assert_eq!(since(135), 75 * MINUTE);
}

/// A writer that comes 65 minutes late takes nothing from the samples that are there. Break: start
/// again at 1 for any other number of the minutes.
#[test]
fn a_late_writer_puts_no_old_number_back() {
    let start = Instant::now();
    let recent = Recent::new(start);
    let now = start + 66 * MINUTE;
    recent.record(Attempt::Failed, now);
    recent.record(Attempt::Failed, now);
    recent.record(Attempt::Failed, start + MINUTE);
    assert_eq!(counts(&recent, now), (0, 2, 0));
    // A writer that is late by one slot has a word of its own, so its sample counts.
    recent.record(Attempt::Failed, start + 64 * MINUTE);
    assert_eq!(counts(&recent, now), (0, 3, 0));
}

/// A full count stays full, and stays in its 5 minutes. 65 minutes later its word starts again at 1.
/// Breaks: add 1 to the whole word; leave a full word as it is for later minutes too.
#[test]
fn a_full_count_stops_and_keeps_its_minutes() {
    let start = Instant::now();
    let recent = Recent::new(start);
    // The slot of the minutes 10 to 15, one sample before it is full.
    let now = start + 11 * MINUTE;
    let word = &recent.slots[2][43];
    word.store(0x0000_0002_ffff_fffe, Ordering::Relaxed);
    for _ in 0..3 {
        recent.record(Attempt::Dropped, now);
        assert_eq!(word.load(Ordering::Relaxed), 0x0000_0002_ffff_ffff);
        assert_eq!(counts(&recent, now), (0, 0, 4_294_967_295));
    }
    recent.record(Attempt::Dropped, now + 65 * MINUTE);
    assert_eq!(word.load(Ordering::Relaxed), 0x0000_000f_0000_0001);
    assert_eq!(counts(&recent, now + 65 * MINUTE), (0, 0, 1));
    // Slots that are all full add up past 32 bits.
    for (minutes, slot) in recent.slots.iter().enumerate() {
        slot[43].store(((minutes as u64) << 32) | 0xffff_ffff, Ordering::Relaxed);
    }
    let end = start + 64 * MINUTE;
    assert_eq!(counts(&recent, end), (0, 0, 13 * 4_294_967_295));
}

/// The counts are those of a plain list of the samples, for any order of their times and at any
/// time of a read. A sample counts where its 5 minutes are the open ones or one of the 12 before,
/// unless the list has a sample of the same count 65 minutes, or a multiple of that, after it.
/// Breaks: each one of the tests above, and a swap of two bands.
#[test]
fn the_counts_are_those_of_a_plain_list() {
    // The edges between the times that the samples use, in microseconds.
    let edges = [0, 100, 1_000, 13_300, 237_000, 10_000_000];
    let kind = |attempt: Attempt| match attempt {
        Attempt::Answered(took) => {
            let micros = took.as_micros();
            edges.iter().filter(|edge| **edge <= micros).count()
        }
        Attempt::Failed => 10,
        Attempt::Dropped => 11,
    };
    let (mut left, mut replaced) = (0, 0);
    for seed in 0..60 {
        let mut random = StdRng::seed_from_u64(seed);
        let start = Instant::now();
        let recent = Recent::new(start);
        let mut list: Vec<(u64, Attempt)> = Vec::new();
        // From a run inside the first hour to one of many hours.
        let span = random.random_range(600..40_000);
        for _ in 0..150 {
            let mut time = || {
                let second = random.random_range(0..span);
                // Half of the times are on the edge of a slot.
                if random.random() {
                    second / 300 * 300
                } else {
                    second
                }
            };
            let (at, read_at) = (time(), time());
            let attempt = match random.random_range(0..8) {
                6 => Attempt::Failed,
                7 => Attempt::Dropped,
                // One band for each of these times, at its lower edge.
                index => Attempt::Answered(Duration::from_micros(
                    [0, 100, 1_000, 13_300, 237_000, 10_000_000][index],
                )),
            };
            recent.record(attempt, start + Duration::from_secs(at));
            list.push((at, attempt));

            let read = recent.read(start + Duration::from_secs(read_at));
            let mut expected = (0, 0, 0);
            let mut times = [0_u64; 7];
            for (at, attempt) in &list {
                let slot = at / 300;
                if slot > read_at / 300 || slot + 12 < read_at / 300 {
                    left += 1;
                    continue;
                }
                let later = list.iter().any(|(other, of)| {
                    let other = other / 300;
                    kind(*of) == kind(*attempt) && other > slot && (other - slot).is_multiple_of(13)
                });
                if later {
                    replaced += 1;
                    continue;
                }
                match attempt {
                    Attempt::Answered(_) => {
                        expected.0 += 1;
                        times[kind(*attempt)] += 1;
                    }
                    Attempt::Failed => expected.1 += 1,
                    Attempt::Dropped => expected.2 += 1,
                }
            }
            assert_eq!(
                (read.answered, read.failed, read.dropped),
                expected,
                "{seed}"
            );
            // The bands 0, 1, 9, 18, 28 and 41 start at the times above.
            let mut bands = [0; 42];
            for (index, band) in [0, 1, 9, 18, 28, 41].into_iter().enumerate() {
                bands[band] = times[index + 1];
            }
            assert_eq!(read.times, Sums::from(bands), "{seed}");
        }
    }
    // Both ways to not count came up.
    assert!(left > 1000 && replaced > 100, "{left} {replaced}");
}

/// Where threads meet: each goes on once all of them came. They spin, so they go on at the same
/// moment, and a thread that waits longer than a minute panics.
struct Meeting {
    threads: usize,
    came: AtomicUsize,
}

impl Meeting {
    /// Wait for every thread to come to the meeting `number`, from 1 on.
    fn wait(&self, number: usize) {
        let deadline = std::time::Instant::now() + MINUTE;
        self.came.fetch_add(1, Ordering::AcqRel);
        let mut spins = 0_u64;
        while self.came.load(Ordering::Acquire) < self.threads * number {
            spins += 1;
            if spins.is_multiple_of(1_000) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "a thread did not come"
                );
                std::thread::yield_now();
            }
            std::hint::spin_loop();
        }
    }
}

/// Threads that meet at the turn of a slot lose no sample, and a late one among them takes none
/// away. Each round is the next 5 minutes, so from the 14th on each word turns under all of them at
/// once. Breaks: a load and a store in place of the compare-and-swap, for each write or for the first
/// one of a slot alone; a late writer that puts back its number.
#[test]
fn many_threads_lose_no_sample_at_the_turn_of_a_slot() {
    const THREADS: u64 = 8;
    const ROUNDS: u32 = 400;
    const EACH: u64 = 20;
    let start = Instant::now();
    let recent = Recent::new(start);
    let meeting = Meeting {
        threads: THREADS as usize,
        came: AtomicUsize::new(0),
    };
    let record = |thread: u64, round: u32, now: Instant| {
        for _ in 0..EACH {
            for attempt in [ms(15), Attempt::Failed, Attempt::Dropped] {
                recent.record(attempt, now);
                if thread.is_multiple_of(2) && round >= 13 {
                    recent.record(attempt, now - 65 * MINUTE);
                }
            }
        }
    };
    // A thread that panics still comes to each meeting, so the others end. The panic goes on after
    // the join, and so do the checks.
    let work = |thread: u64| {
        let mut read = Vec::new();
        let mut panicked: Option<Box<dyn Any + Send>> = None;
        for round in 0..ROUNDS {
            let now = start + 5 * round * MINUTE;
            let meetings = 2 * round as usize;
            meeting.wait(meetings + 1);
            let done = catch_unwind(AssertUnwindSafe(|| record(thread, round, now)));
            // Every thread is done with this round, and none starts the next one.
            meeting.wait(meetings + 2);
            let seen = catch_unwind(AssertUnwindSafe(|| {
                if thread == 0 {
                    read.push((round, recent.read(now)));
                }
            }));
            panicked = panicked.or(done.err()).or(seen.err());
        }
        match panicked {
            Some(panic) => Err(panic),
            None => Ok(read),
        }
    };
    let ends: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|thread| {
                let work = &work;
                scope.spawn(move || work(thread))
            })
            .collect();
        threads.into_iter().map(|thread| thread.join()).collect()
    });
    let mut read = Vec::new();
    for end in ends {
        match end {
            Ok(Ok(of_thread)) => read.extend(of_thread),
            Ok(Err(panic)) | Err(panic) => resume_unwind(panic),
        }
    }
    assert_eq!(read.len(), ROUNDS as usize);
    for (round, read) in read {
        let all = THREADS * EACH * u64::from(round + 1).min(13);
        let counts = (read.answered, read.failed, read.dropped);
        assert_eq!(counts, (all, all, all), "{round}");
    }
}
