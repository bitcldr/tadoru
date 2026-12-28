//! Random runs of a zone against a model that holds the true time of each record: a time that the
//! server shows is the true one, and a time that it can know is shown.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::super::Payload;
use super::super::tests::{ZONE_META, ZONE_RECORDS, by_hand, command as named, replace};
use super::proof_tests::{cut, remake, rolled_back};
use super::start_tests::{example, known, ready};
use super::*;
use crate::command::journal::updates::tests::{add, command, restarted, update};
use settings::live::Live;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// A generator, xorshift, so each seed gives one run.
struct Draws(u64);

impl Draws {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }

    fn one_in(&mut self, bound: u64) -> bool {
        self.below(bound) == 0
    }
}

/// The kinds of step, by their number.
const STEPS: [&str; 12] = [
    "an update that adds",
    "an update that deletes",
    "an edit of the records",
    "a setting",
    "an edit of zone.toml",
    "a checkpoint",
    "a prune of the journal",
    "a drop and a zone made again",
    "a restart",
    "a cut",
    "a remake",
    "a rollback",
];

/// The kinds that a run draws from, each as often as it stands here. A drop leaves a zone that takes
/// no update until a checkpoint or a cut, so it is rare. A run with failures also draws the last
/// three of [`STEPS`], which take a change back.
const DRAWN: [usize; 18] = [0, 0, 0, 0, 0, 1, 1, 1, 2, 3, 3, 4, 5, 5, 5, 6, 7, 8];

/// A record of the zone but its SOA, with what a row says of it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Record {
    identity: zone::RecordIdentity,
    ttl: dns_proto::Ttl,
    off: bool,
}

/// What `live` serves of the zone: its records, and whether it is stopped. The SOA is left out,
/// because each change moves its serial.
fn served(live: &Live) -> (Vec<Record>, bool) {
    let snapshot = live.snapshot();
    let Some(zone) = snapshot.zones.iter().find(|zone| zone.id() == &example()) else {
        return (Vec::new(), false);
    };
    let soa: BTreeSet<[u8; 32]> = zone
        .holds()
        .filter(|record| record.record_type() == dns_proto::RecordType::SOA)
        .map(|record| zone::RecordIdentity::of(record).octets())
        .collect();
    let records = zone
        .record_times_whole()
        .set()
        .iter()
        .filter(|set| !soa.contains(&set.identity.octets()))
        .map(|set| Record {
            identity: set.identity,
            ttl: set.ttl,
            off: set.off,
        })
        .collect();
    (records, zone.stopped().is_some())
}

/// The true time of each record of the zone, and which of them the server must show.
#[derive(Default)]
struct Model {
    /// The time of the last change of each record, or `None` where nothing says it: the records
    /// from before the store opened, and those that a cut or a remake brought back.
    times: BTreeMap<[u8; 32], (Record, Option<i64>)>,
    /// The records whose time the server must show.
    sure: BTreeSet<[u8; 32]>,
}

impl Model {
    /// The zone holds `records` after a step at `at`. The records that the step changed must show
    /// that time where `sure` says so.
    fn holds(&mut self, records: &[Record], at: Option<i64>, sure: bool) {
        let mut times = BTreeMap::new();
        for record in records {
            let digest = record.identity.octets();
            match self.times.get(&digest) {
                Some((was, time)) if was == record => {
                    times.insert(digest, (*record, *time));
                }
                _ => {
                    times.insert(digest, (*record, at));
                    self.sure.remove(&digest);
                    if sure && at.is_some() {
                        self.sure.insert(digest);
                    }
                }
            }
        }
        self.sure.retain(|digest| times.contains_key(digest));
        self.times = times;
    }

    /// Hold what `manager` shows against the true times. Gives how many times it shows.
    fn check(&self, manager: &ConfigManager, case: &str) -> usize {
        let view = manager.zones().zone_view().unwrap();
        let rows = view.times_of(&example());
        let mut shown = 0;
        for (digest, (record, time)) in &self.times {
            let seen = rows
                .and_then(|rows| rows.modified_at(record.identity, record.ttl, record.off))
                .map(UnixSeconds::value);
            shown += usize::from(seen.is_some());
            if seen.is_some() {
                assert_eq!(seen, *time, "{case}: a time that is not the true one");
            }
            if self.sure.contains(digest) {
                assert_eq!(seen, *time, "{case}: a time that must show");
            }
        }
        shown
    }
}

/// The rows of every zone in the store on the disk.
type Stored = BTreeMap<String, state::record_times::ZoneTimes>;

fn opened(dir: &tempfile::TempDir) -> TimesStart {
    state::state_file::open_at_start(&dir.path().join("state"), &mut |_| {})
        .unwrap()
        .record_times()
        .unwrap()
}

/// Put `rows` in the store in place of what it holds, as a power cut leaves the store at an
/// earlier state while the ledger and the journals are ahead of it.
fn lose_writes(dir: &tempfile::TempDir, rows: &Stored) {
    let TimesStart { store, zones, .. } = opened(dir);
    for zone in zones.keys() {
        store.delete_zone(zone).unwrap();
    }
    for (zone, times) in rows {
        let list: Vec<TimedRow> = times.rows.iter().map(|(d, t)| (*d, *t)).collect();
        store
            .write(zone, TimesWrite::Whole { rows: &list }, &times.point)
            .unwrap();
    }
}

fn file(name: &str) -> PathBuf {
    PathBuf::from(format!("zones/example-test/{name}"))
}

/// One step of kind `kind` in the running server, named `name`, at `now`. Whether it landed.
fn online(
    manager: &ConfigManager,
    dir: &tempfile::TempDir,
    kind: usize,
    name: &str,
    now: i64,
    label: u64,
) -> bool {
    let at = UnixSeconds::new(now);
    let submit = |name: &str, payload| manager.submit(named(name, payload), at).is_ok();
    let setting = |name: &str, value: i64| {
        let set = Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: String::from("max_retries"),
            value: (value % 7).to_string(),
        };
        submit(name, set)
    };
    match kind {
        0 => {
            let last = u8::try_from(label + 1).unwrap();
            let adds = add(&format!("l{label}"), last);
            manager
                .zones()
                .submit_update(command(name, adds), at)
                .is_ok()
        }
        1 => {
            let owner = [&b"\x02l"[..], label.to_string().as_bytes()].concat();
            let deletes = update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], &owner);
            manager
                .zones()
                .submit_update(command(name, deletes), at)
                .is_ok()
        }
        2 => {
            let path = dir.path().join("config").join(file("records.zone"));
            // A rollback can take the zone away.
            let Ok(text) = std::fs::read_to_string(path) else {
                return false;
            };
            let line = format!("e{now} IN A 192.0.2.{}\n", label + 100);
            submit(
                name,
                replace("zones/example-test/records.zone", &format!("{text}{line}")),
            )
        }
        3 => setting(name, now),
        4 => submit(
            name,
            replace(
                "zones/example-test/zone.toml",
                &format!("{ZONE_META}# edit {now}\n"),
            ),
        ),
        5 => matches!(
            manager.zones().checkpoint(
                &example(),
                (
                    by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server()
                ),
                at
            ),
            Ok(crate::Checkpointed::Made(_))
        ),
        6 => {
            use crate::command::prune::journal_prune::DUE_AT_ONE;
            // A prune drops the frames that no kept revision needs, so the files take the frames and
            // the kept revisions move on first.
            let _ = manager.zones().checkpoint(
                &example(),
                (
                    by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                at,
            );
            for turn in 0..=crate::generation::KEEP {
                let value = now + i64::try_from(turn).unwrap();
                setting(&format!("{name}-{turn}"), value);
            }
            DUE_AT_ONE.with(|due| due.set(true));
            let ran = manager
                .zones()
                .run_one_due_prune(std::time::Instant::now(), false);
            DUE_AT_ONE.with(|due| due.set(false));
            matches!(ran, Some((_, Ok(crate::command::Pruned::Done { .. }))))
        }
        _ => {
            submit(
                &format!("{name}-drop"),
                Payload::Batch(vec![
                    Payload::DeleteFile {
                        path: file("zone.toml"),
                    },
                    Payload::DeleteFile {
                        path: file("records.zone"),
                    },
                ]),
            );
            let made = Payload::Batch(vec![
                Payload::CreateFile {
                    path: file("zone.toml"),
                    content: ZONE_META.into(),
                },
                Payload::CreateFile {
                    path: file("records.zone"),
                    content: ZONE_RECORDS.into(),
                },
            ]);
            submit(&format!("{name}-make"), made)
        }
    }
}

/// What the runs did, so a run where nothing lands cannot pass.
#[derive(Default)]
struct Seen {
    landed: [usize; STEPS.len()],
    /// The times shown after a step, in the runs with no failure and in the others.
    shown: [usize; 2],
    /// The steps with a write or a deletion that failed, and the starts from a store that lost
    /// writes.
    failed: usize,
    lost: usize,
    /// The new times that showed after a failure and a start.
    after: usize,
}

/// One run of `steps` steps from `seed`, with failures where `faults` says so.
fn run(seed: u64, steps: u64, faults: bool, seen: &mut Seen) {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15 ^ (seed << 8) ^ u64::from(faults));
    let (dir, first, mut live) = ready();
    crate::command::hand_edit::uncheck_hand_edits();
    // The prune of a journal takes its lock, which the server makes at its start.
    state::prune_lock::PruneLock::make(&dir.path().join("state")).unwrap();
    let mut manager = Some(first);
    let mut model = Model::default();
    model.holds(&served(&live).0, None, false);
    let mut stores = vec![opened(&dir).zones];
    // Whether the process shows no new time of the zone until its next start: a write or a deletion
    // failed, or a generation met the zone stopped.
    let mut waits = false;
    let mut failed_before = false;
    let mut broken = false;
    for step in 0..steps {
        let now = 1_000 + i64::try_from(step).unwrap() * 10;
        let kind = if faults && draws.one_in(4) {
            9 + usize::try_from(draws.below(3)).unwrap()
        } else {
            DRAWN[usize::try_from(draws.below(DRAWN.len() as u64)).unwrap()]
        };
        let name = format!("s{seed}-{step}");
        let case = format!("seed {seed}, faults {faults}, step {step}: {}", STEPS[kind]);
        let label = draws.below(4);
        // A store that fails, such as on a full disk, fails for some steps.
        let turns = draws.one_in(if broken { 3 } else { 5 });
        broken = faults && broken != turns;
        let fails = broken && kind < 8;
        let landed = if kind < 8 {
            let running = manager.as_ref().unwrap();
            let stopped = served(&live).1;
            FAIL_WRITES.with(|fail| fail.set(fails));
            FAIL_DELETES.with(|fail| fail.set(fails));
            let landed = online(running, &dir, kind, &name, now, label);
            FAIL_WRITES.with(|fail| fail.set(false));
            FAIL_DELETES.with(|fail| fail.set(false));
            let (records, stops) = served(&live);
            waits |= fails || stopped || stops;
            seen.failed += usize::from(fails);
            if waits {
                model.sure.clear();
            }
            if landed && kind == 7 {
                // The zone was gone between, so each record is new.
                model.times.clear();
            }
            if !stops {
                let before = model.sure.len();
                model.holds(&records, Some(now), !waits);
                seen.after += usize::from(failed_before && model.sure.len() > before);
            }
            failed_before |= fails;
            landed
        } else {
            if kind > 8 && draws.one_in(2) {
                // The point at the files, then changes whose times are lost, so what the step takes
                // back has an old row at a point that can look true.
                let running = manager.as_ref().unwrap();
                online(running, &dir, 5, &format!("{name}-files"), now - 3, 0);
                model.holds(&served(&live).0, Some(now - 3), false);
                FAIL_WRITES.with(|fail| fail.set(true));
                for label in 0..4 {
                    let lost = format!("{name}-lost-{label}");
                    online(running, &dir, 1, &lost, now - 2, label);
                }
                FAIL_WRITES.with(|fail| fail.set(false));
                model.holds(&served(&live).0, Some(now - 2), false);
                failed_before = true;
            }
            let back = manager.as_ref().unwrap().generations.current().unwrap();
            stores.push(opened(&dir).zones);
            drop(manager.take());
            let landed = match kind {
                8 => true,
                9 => cut(&dir, &name, now).is_some(),
                10 => remake(&dir, &name, now, 5).is_some(),
                _ => {
                    let back = back.unwrap().value();
                    let to = back.saturating_sub(draws.below(3)).max(1);
                    rolled_back(&dir, &name, to, now)
                }
            };
            if faults && draws.one_in(4) {
                let at = usize::try_from(draws.below(stores.len() as u64)).unwrap();
                lose_writes(&dir, &stores[at]);
                seen.lost += 1;
            }
            let (again, serves, _) = restarted(&dir);
            let fails = broken && draws.one_in(2);
            FAIL_DELETES.with(|fail| fail.set(fails));
            again.zones().start_record_times_as_a_start();
            FAIL_DELETES.with(|fail| fail.set(false));
            waits = fails;
            failed_before |= fails;
            live = serves;
            if faults {
                model.sure.clear();
            }
            let (records, stops) = served(&live);
            if !stops {
                // A rollback is a change at its time, and nothing gives a time to what a cut or a
                // remake brings back.
                model.holds(&records, (kind == 11).then_some(now), false);
            }
            manager = Some(again);
            landed
        };
        seen.landed[kind] += usize::from(landed);
        let running = manager.as_ref().unwrap();
        seen.shown[usize::from(faults)] += model.check(running, &case);
        if !faults {
            assert!(known(running).is_some(), "{case}: nothing failed");
        }
    }
}

/// What a group of runs can show: that a kind of step landed, by its number in [`STEPS`], then the
/// counts of [`Seen`] that are no steps.
const KINDS: usize = STEPS.len() + BESIDE.len();
const BESIDE: [&str; 5] = [
    "a time that shows in a run with no failure",
    "a time that shows in a run with failures",
    "a step with a write or a deletion that failed",
    "a start from a store that lost writes",
    "a new time that shows after a failure and a start",
];

impl Seen {
    /// How often each of the [`KINDS`] came, with its name.
    fn counts(&self) -> Vec<(&'static str, usize)> {
        let beside = [
            self.shown[0],
            self.shown[1],
            self.failed,
            self.lost,
            self.after,
        ];
        let names = STEPS.into_iter().chain(BESIDE);
        names.zip(self.landed.into_iter().chain(beside)).collect()
    }
}

/// The steps of each run.
const STEPS_OF_A_RUN: u64 = 30;

/// The seeds of one test: those of its runs with no failure, or those of its runs with failures.
struct Group {
    faults: bool,
    seeds: std::ops::RangeInclusive<u64>,
    /// The kinds that the runs must show, by their place in [`Seen::counts`]. Each came five times or
    /// more in the group when the groups were made, and the prune of the journal four times, so a small
    /// change of the runs takes none away.
    shows: &'static [usize],
}

impl Group {
    /// Over random runs, a time that the server shows is the true time of the record. With no failure
    /// and nothing taken back, every change after the store opened shows its time, through every
    /// restart. With failures, a change shows its time where the process had no failure since its start
    /// and no generation of it met the zone stopped. Breaks: prove every point; keep the rows of a zone
    /// with no proof; leave a zone with no proof unrepaired at the start.
    fn holds(&self) {
        let mut seen = Seen::default();
        for seed in self.seeds.clone() {
            run(seed, STEPS_OF_A_RUN, self.faults, &mut seen);
        }
        let counts = seen.counts();
        for kind in self.shows {
            let (name, count) = counts[*kind];
            assert!(count > 0, "no run shows {name}: {counts:?}");
        }
    }
}

/// The runs in groups, because all of them after each other take most of a minute.
mod a_time_that_shows_is_the_true_one {
    use super::*;

    macro_rules! groups {
        ($($test:ident: $group:expr,)*) => {
            $(
                #[test]
                fn $test() {
                    $group.holds();
                }
            )*

            const GROUPS: &[Group] = &[$($group),*];
        };
    }

    groups! {
        with_no_failure: Group {
            faults: false,
            seeds: 1..=5,
            shows: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 12],
        },
        with_failures_of_seeds_1_to_5: Group {
            faults: true,
            seeds: 1..=5,
            shows: &[0, 1, 3, 4, 7, 8, 10, 11, 13, 14, 15],
        },
        with_failures_of_seeds_6_to_10: Group {
            faults: true,
            seeds: 6..=10,
            shows: &[0, 1, 3, 4, 5, 8, 9, 10, 11, 13, 14, 15, 16],
        },
        with_failures_of_seeds_11_to_15: Group {
            faults: true,
            seeds: 11..=15,
            shows: &[0, 1, 3, 4, 5, 7, 8, 10, 11, 13, 14, 15, 16],
        },
        with_failures_of_seeds_16_to_20: Group {
            faults: true,
            seeds: 16..=20,
            shows: &[0, 1, 3, 7, 8, 10, 11, 13, 14, 15, 16],
        },
        with_failures_of_seeds_21_to_24: Group {
            faults: true,
            seeds: 21..=24,
            shows: &[0, 1, 3, 4, 5, 9, 10, 13, 14, 15, 16],
        },
    }

    /// The groups hold the seeds 1 to 5 with no failure and 1 to 24 with failures, each once.
    /// Breaks: a seed left out; a seed in two groups.
    #[test]
    fn the_groups_hold_each_seed_once() {
        let seeds = |faults: bool| -> Vec<u64> {
            let groups = GROUPS.iter().filter(|group| group.faults == faults);
            groups.flat_map(|group| group.seeds.clone()).collect()
        };
        assert_eq!(seeds(false), (1..=5).collect::<Vec<_>>());
        assert_eq!(seeds(true), (1..=24).collect::<Vec<_>>());
        assert_eq!(STEPS_OF_A_RUN, 30);
    }

    /// Every kind is one that some group must show. Break: a kind that no group names.
    #[test]
    fn the_groups_show_every_kind() {
        let shown: BTreeSet<usize> = GROUPS
            .iter()
            .flat_map(|group| group.shows)
            .copied()
            .collect();
        assert_eq!(shown, (0..KINDS).collect());
    }
}
