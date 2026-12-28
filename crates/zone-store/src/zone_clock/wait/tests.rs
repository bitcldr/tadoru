#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use tadoru_core::Clock;

use super::super::{Ask, Reading, Reliance, Sample, SharedClock, ZoneClock};
use super::Evidence::{Confirms, OldAgain, Silent};
use super::*;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const RESTORE: Option<[u8; 16]> = Some([7; 16]);

/// A look in the boot `boot`, `raw` after it began, with a clock that lets a wait end.
fn look(boot: u8, raw: Duration) -> WaitLook {
    WaitLook::new(BootId::from_bytes([boot; 16]), raw, Ok(()))
}

/// The wait after a restart of the server, which reads its row.
fn read_again(wait: Wait) -> Wait {
    Wait::from_stored(&wait.stored()).unwrap()
}

/// 1,000 seconds between two looks of one boot count as 999, for a crystal that is fast. A restart
/// of the server in between changes nothing.
#[test]
fn an_interval_counts_less_one_part_in_a_thousand() {
    for restart in [false, true] {
        let mut wait = Wait::begin(None, &look(1, HOUR));
        if restart {
            wait = read_again(wait);
        }
        let seconds = Duration::from_secs;
        assert_eq!(
            wait.look(None, &look(1, HOUR + seconds(1000)), Confirms),
            Looked::Counted(seconds(999))
        );
        assert_eq!(wait.proved(), seconds(999));
    }
}

/// An age is the whole raw time, also where a wait gets less for it. Another boot and a look that came
/// later have none, and so has a boot with no id.
/// Breaks: the age is the credit of a wait. The boot is not compared.
#[test]
fn the_age_of_a_look_is_the_raw_time_of_its_boot() {
    let before = look(1, HOUR);
    for passed in [Duration::ZERO, Duration::from_nanos(1), HOUR, 9 * DAY] {
        assert_eq!(look(1, HOUR + passed).since(&before), Some(passed));
    }
    assert_eq!(look(2, 2 * HOUR).since(&before), None);
    assert_eq!(before.since(&look(1, 2 * HOUR)), None);
    assert_eq!(look(0, HOUR).since(&look(0, HOUR)), None);
}

/// What comes off rounds up. A crystal that is fast by one part in a thousand reads two true
/// intervals of 500 ns as 500 and 501, and the wait has no more than the 1,000 ns that passed.
#[test]
fn the_credit_of_an_interval_rounds_down() {
    let nanos = Duration::from_nanos;
    let mut wait = Wait::begin(None, &look(1, HOUR));
    wait.look(None, &look(1, HOUR + nanos(500)), Confirms);
    wait.look(None, &look(1, HOUR + nanos(1001)), Confirms);
    assert_eq!(wait.proved(), nanos(999));
}

/// The old thing shows while the clock of the server is stopped: the sum is zero, over a restart
/// too, and the next look that confirms begins the wait.
#[test]
fn the_old_thing_seen_with_no_clock_takes_the_whole_sum() {
    let mut wait = Wait::begin(RESTORE, &look(1, HOUR));
    wait.look(RESTORE, &look(1, HOUR + 1000 * MINUTE), Confirms);
    wait.start_again();
    assert_eq!(wait.stored().proved_ms, 0);
    wait = read_again(wait);
    assert_eq!(
        wait.look(RESTORE, &look(1, HOUR + 2000 * MINUTE), Confirms),
        Looked::Nothing(Why::NoEndBefore)
    );
    assert_eq!(wait.proved(), Duration::ZERO);
    wait.look(RESTORE, &look(1, HOUR + 3000 * MINUTE), Confirms);
    assert_eq!(wait.proved(), 999 * MINUTE);
}

/// The time between two boots counts zero, and the sum of the boot before stays.
#[test]
fn a_boot_costs_a_wait_the_time_between_and_no_more() {
    let mut wait = Wait::begin(RESTORE, &look(1, HOUR));
    wait.look(RESTORE, &look(1, HOUR + 1000 * MINUTE), Confirms);
    assert_eq!(wait.proved(), 999 * MINUTE);
    wait = read_again(wait);
    // The clock of the new boot is far past the last look of the old one.
    assert_eq!(
        wait.look(RESTORE, &look(2, 30 * DAY), Confirms),
        Looked::Nothing(Why::NoEndBefore)
    );
    assert_eq!(wait.proved(), 999 * MINUTE);
    wait.look(RESTORE, &look(2, 30 * DAY + 1000 * MINUTE), Confirms);
    assert_eq!(wait.proved(), 1998 * MINUTE);
}

/// An interval needs a look that confirms at each end. After a silent one the next look that
/// confirms adds zero, over a restart of the server too, and the one after it counts from there. The
/// same holds for a silent look with no clock to go with it.
#[test]
fn a_silent_look_takes_both_intervals_beside_it() {
    for (restart, cut) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut wait = Wait::begin(None, &look(1, HOUR));
        wait.look(None, &look(1, HOUR + 1000 * MINUTE), Confirms);
        let context = format!("restart {restart}, cut {cut}");
        match cut {
            true => wait.cut(),
            false => assert_eq!(
                wait.look(None, &look(1, HOUR + 2000 * MINUTE), Silent),
                Looked::Nothing(Why::Silent),
                "{context}"
            ),
        }
        if restart {
            wait = read_again(wait);
        }
        assert_eq!(
            wait.look(None, &look(1, HOUR + 3000 * MINUTE), Confirms),
            Looked::Nothing(Why::NoEndBefore),
            "{context}"
        );
        assert_eq!(wait.proved(), 999 * MINUTE, "{context}");
        wait.look(None, &look(1, HOUR + 4000 * MINUTE), Confirms);
        assert_eq!(wait.proved(), 1998 * MINUTE, "{context}");
    }
}

/// Where the old thing shows again, the sum is zero, and the next look that confirms begins the wait.
#[test]
fn the_old_thing_seen_again_takes_the_whole_sum() {
    let mut wait = Wait::begin(None, &look(1, HOUR));
    wait.look(None, &look(1, HOUR + 1000 * MINUTE), Confirms);
    assert_eq!(
        wait.look(None, &look(1, HOUR + 2000 * MINUTE), OldAgain),
        Looked::StartedAgain
    );
    wait = read_again(wait);
    assert_eq!(wait.proved(), Duration::ZERO);
    assert_eq!(
        wait.look(None, &look(1, HOUR + 3000 * MINUTE), Confirms),
        Looked::Nothing(Why::NoEndBefore)
    );
    wait.look(None, &look(1, HOUR + 4000 * MINUTE), Confirms);
    assert_eq!(wait.proved(), 999 * MINUTE);
}

/// Another restore id begins the wait again, also from none, and a silent look at that moment leaves
/// it with no end to count from.
#[test]
fn a_restore_begins_the_wait_again() {
    for (before, after) in [(None, RESTORE), (RESTORE, None), (RESTORE, Some([8; 16]))] {
        for evidence in [Confirms, Silent] {
            let mut wait = Wait::begin(before, &look(1, HOUR));
            wait.look(before, &look(1, HOUR + 1000 * MINUTE), Confirms);
            assert_eq!(
                wait.look(after, &look(1, HOUR + 2000 * MINUTE), evidence),
                Looked::StartedAgain
            );
            assert_eq!(wait.proved(), Duration::ZERO);
            wait.look(after, &look(1, HOUR + 3000 * MINUTE), Confirms);
            let expected = match evidence {
                Confirms => 999 * MINUTE,
                _ => Duration::ZERO,
            };
            assert_eq!(wait.proved(), expected, "{before:?} {after:?} {evidence:?}");
        }
    }
}

/// A clock of the same boot that went back adds nothing, and the next look counts from it.
#[test]
fn a_clock_that_went_back_adds_nothing() {
    let mut wait = Wait::begin(None, &look(1, DAY));
    assert_eq!(
        wait.look(None, &look(1, HOUR), Confirms),
        Looked::Nothing(Why::WentBack)
    );
    wait.look(None, &look(1, HOUR + 1000 * MINUTE), Confirms);
    assert_eq!(wait.proved(), 999 * MINUTE);
}

/// The end of a wait needs its time, evidence that confirms at that moment and a clock that lets it
/// end. Each refusal keeps what the look added.
#[test]
fn a_wait_ends_with_its_time_its_evidence_and_its_clock() {
    let needed = 999 * MINUTE;
    let second = Duration::from_secs(1);
    let end = HOUR + 1000 * MINUTE;
    let wait = Wait::begin(None, &look(1, HOUR));

    let mut short = wait;
    let refused = short.ends(needed, None, &look(1, end - 1000 * second), Confirms);
    let left = 999 * second;
    assert_eq!(refused, Err(NotYet::Short { left }));
    assert_eq!(short.ends(needed, None, &look(1, end), Confirms), Ok(()));

    let mut whole = wait;
    assert_eq!(whole.ends(needed, None, &look(1, end), Confirms), Ok(()));
    for evidence in [Silent, OldAgain] {
        assert_eq!(
            whole.ends(needed, None, &look(1, end + MINUTE), evidence),
            Err(NotYet::NotConfirmed)
        );
    }
    assert_eq!(whole.proved(), Duration::ZERO, "the old thing was seen");

    let mut held = wait;
    let blocked = WaitBlocked::Outage;
    let closed = WaitLook::new(BootId::from_bytes([1; 16]), end, Err(blocked));
    assert_eq!(
        held.ends(needed, None, &closed, Confirms),
        Err(NotYet::Clock(blocked))
    );
    assert_eq!(held.proved(), needed, "a hold stops the end, not the time");

    let mut restored = wait;
    assert_eq!(
        restored.ends(needed, RESTORE, &look(1, end), Confirms),
        Err(NotYet::Short { left: needed })
    );
}

/// The row rounds against the wait: 1.0009 seconds proved read as 1 second, and a look 5.0001
/// seconds after the boot reads as 5.001. So 1,000 restarts add nothing.
#[test]
fn a_row_never_adds_time() {
    let wait = Wait {
        proved: Duration::from_micros(1_000_900),
        restore: RESTORE,
        boot_id: BootId::from_bytes([1; 16]),
        raw: Duration::from_micros(5_000_100),
    };
    let row = StoredWait {
        proved_ms: 1_000,
        restore_id: RESTORE,
        boot_id: [1; 16],
        boot_ms: 5_001,
    };
    assert_eq!(wait.stored(), row);
    assert_eq!(read_again(wait).stored(), row);

    let mut wait = Wait::begin(None, &look(1, HOUR));
    let mut raw = HOUR;
    for _ in 0..1000 {
        raw += Duration::from_micros(1_300);
        wait.look(None, &look(1, raw), Confirms);
        wait = read_again(wait);
        assert!(wait.proved() <= raw - HOUR);
    }
}

/// A number that no wait writes does not read. The largest one does, and adds no overflow.
#[test]
fn a_row_out_of_range_does_not_read() {
    const LARGEST_MS: u64 = 9_223_372_036_854_775_807;
    let row = StoredWait {
        proved_ms: LARGEST_MS,
        restore_id: None,
        boot_id: [1; 16],
        boot_ms: 0,
    };
    let mut wait = Wait::from_stored(&row).unwrap();
    wait.look(None, &look(1, Duration::MAX), Confirms);
    assert_eq!(wait.stored().proved_ms, LARGEST_MS);
    assert_eq!(wait.stored().boot_ms, LARGEST_MS);
    for (proved_ms, boot_ms) in [(LARGEST_MS + 1, 0), (0, LARGEST_MS + 1)] {
        let row = StoredWait {
            proved_ms,
            boot_ms,
            ..row
        };
        assert_eq!(Wait::from_stored(&row), Err(WaitUnread));
    }
}

/// A host of the model: what its clocks read, and the time that truly passed.
#[derive(Debug, Clone, Copy)]
struct Host {
    truth: Duration,
    /// The same without the suspends, which a wait does not count.
    awake: Duration,
    wall: SystemTime,
    boot: Duration,
    raw: Duration,
    boots: u8,
    /// The raw clock runs fast by this many parts in 100,000.
    fast: u32,
    gate: Clock,
}

impl Host {
    fn pass(&mut self, by: Duration) {
        self.truth += by;
        self.awake += by;
        self.wall += by;
        self.boot += by;
        self.raw += by + by / 100_000 * self.fast;
    }
}

/// The age of the last look of a row is the raw time since it, and never less: the row rounds the
/// time of its look up, so the age rounds up.
/// Breaks: take the credit of the wait, or take nothing for the rounding. Count a row of another
/// boot, or one with no last look.
#[test]
fn the_age_of_a_row_is_never_less_than_the_true_one() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Mutex::new(Host {
        truth: Duration::ZERO,
        awake: Duration::ZERO,
        wall: UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        boot: Duration::from_secs(3_610),
        raw: Duration::from_secs(3_610),
        boots: 1,
        fast: 0,
        gate: Clock::Synchronized,
    }));
    let clock = serve(dir.path(), &host);
    let boot = [host.lock().unwrap().boots; 16];
    let hour = Duration::from_secs(3_600);
    let ms = Duration::from_millis(1);
    assert_eq!(clock.age_of_row(boot, 10_000), Some(hour + ms));
    assert_eq!(clock.age_of_row(boot, 10_001), Some(hour));
    assert_eq!(clock.age_of_row([boot[0] ^ 1; 16], 10_000), None);
    assert_eq!(clock.age_of_row([0; 16], 10_000), None);
    // A look after now is none.
    assert_eq!(clock.age_of_row(boot, 3_610_002), None);
}

/// The clock of a server that starts on `host` now, in its boot of now.
fn serve(dir: &std::path::Path, host: &Arc<Mutex<Host>>) -> SharedClock {
    let now = *host.lock().unwrap();
    let at = Reading::new(now.wall, now.boot);
    let (clock, _) = ZoneClock::start(dir, at, Reliance::Nothing);
    let (sampler, judge, raw) = (Arc::clone(host), Arc::clone(host), Arc::clone(host));
    SharedClock::new(
        clock,
        move || {
            let now = *sampler.lock().unwrap();
            Sample::Coherent(Reading::new(now.wall, now.boot))
        },
        move |_| judge.lock().unwrap().gate,
    )
    .with_boot_for_tests([now.boots; 16], move || raw.lock().unwrap().raw)
}

/// Generated runs of steps of the wall, gates, suspends, restarts, boots, ticks, resumes and looks,
/// against the time that truly passed. The proved time never passes it. After a silent look, a boot
/// or a start again it counts from the next look that confirms alone. No wait ends in a hold.
#[test]
fn proved_time_never_passes_the_true_time() {
    use rand::{Rng, SeedableRng};

    // Looks that counted, starts again, boots, ends, refused ends of a whole sum.
    let mut seen = [0u32; 5];
    for seed in 0..64u64 {
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(Mutex::new(Host {
            truth: Duration::ZERO,
            awake: Duration::ZERO,
            wall: UNIX_EPOCH + Duration::from_secs(1_798_070_400),
            boot: HOUR,
            raw: HOUR,
            boots: 1,
            fast: rng.random_range(0..=100),
            gate: Clock::Synchronized,
        }));
        let mut clock = serve(dir.path(), &host);
        let moment = |clock: &SharedClock| clock.with_signing_time(Ask::default(), |now| now);
        let mut wait = Wait::begin(None, &moment(&clock).unwrap().wait);
        // The model: the most and the least that the wait can have proved, and the last end that
        // confirmed.
        let (mut most, mut awake) = (Duration::ZERO, Duration::ZERO);
        let mut end = Some((1, Duration::ZERO, Duration::ZERO));
        for op in 0..120 {
            let context = format!("seed {seed} op {op}");
            host.lock()
                .unwrap()
                .pass([MINUTE, 20 * MINUTE, 2 * HOUR][rng.random_range(0..3)]);
            match rng.random_range(0..12) {
                0 => host.lock().unwrap().wall += DAY * rng.random_range(1..20),
                1 => host.lock().unwrap().wall -= HOUR * rng.random_range(1..9),
                2 => {
                    // A suspend, whose length the host takes from a wrong battery clock.
                    let mut host = host.lock().unwrap();
                    host.truth += HOUR;
                    host.boot += 5 * DAY;
                    host.wall += 5 * DAY;
                }
                3 => {
                    host.lock().unwrap().gate = [
                        Clock::Wrong,
                        Clock::Unconfirmed,
                        Clock::Assumed,
                        Clock::Synchronized,
                    ][rng.random_range(0..4)];
                }
                4 | 5 => {
                    drop(clock);
                    if rng.random_bool(0.5) {
                        let mut host = host.lock().unwrap();
                        host.boots += 1;
                        (host.boot, host.raw) = (MINUTE, 40 * DAY);
                        seen[2] += 1;
                    }
                    clock = serve(dir.path(), &host);
                    wait = read_again(wait);
                }
                6 => {
                    let _ = clock.resume();
                }
                7 => {
                    clock.tick().unwrap();
                }
                _ => {
                    let evidence = [Confirms, Confirms, Confirms, Confirms, Silent, OldAgain]
                        [rng.random_range(0..6)];
                    let now = *host.lock().unwrap();
                    let look = moment(&clock).unwrap().wait;
                    let ended = wait.ends(DAY, None, &look, evidence);
                    match evidence {
                        Confirms => {
                            if let Some((boots, truth, before)) = end
                                && boots == now.boots
                            {
                                most += now.truth - truth;
                                awake += now.awake - before;
                                seen[0] += 1;
                            }
                            end = Some((now.boots, now.truth, now.awake));
                        }
                        Silent => end = None,
                        OldAgain => {
                            (most, awake, end) = (Duration::ZERO, Duration::ZERO, None);
                            seen[1] += 1;
                        }
                    }
                    if ended.is_ok() {
                        assert_eq!(evidence, Confirms, "{context}");
                        assert_eq!(clock.held(), Some(false), "{context}");
                        assert!(most >= DAY, "{context}");
                        seen[3] += 1;
                    } else if evidence == Confirms && wait.proved() >= DAY {
                        assert!(look.end().is_err(), "{context}");
                        seen[4] += 1;
                    }
                }
            }
            assert!(wait.proved() <= most, "{context}: {wait:?} over {most:?}");
            // At least all but one part in 500 of the time awake, less the rounding of each restart.
            let least = (awake - awake / 500).saturating_sub(Duration::from_secs(1));
            assert!(
                wait.proved() >= least,
                "{context}: {wait:?} under {least:?}"
            );
        }
    }
    assert!(seen.iter().all(|&count| count > 0), "{seen:?}");
}
