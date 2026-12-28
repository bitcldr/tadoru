//! A property test of [`Rounds`]: random publishes, ends of rounds, places of transfers, revisions
//! and times, from seeded generators, against a model that checks each invariant of the NOTIFY
//! rounds at each step.
//!
//! The model keeps the rounds in flight, the claims, the starts of each address and prefix, and
//! for each entry the moment that its latest serial began to wait. At the end the run stops
//! changing the zones and follows the wakes of the plan until nothing waits or runs, so the
//! liveness invariant is checked on the plan's own wakes. Two controls break the last invariant
//! on purpose: a plan that cuts the round in flight at a newer serial, and a plan that ends a
//! round in flight before its end. Each fails it in most runs.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::ops::RangeInclusive;

use dns_proto::Serial;

use super::*;

/// xorshift64, from fixed seeds, so that a failure repeats.
struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn pick<'a, T>(&mut self, all: &'a [T]) -> &'a T {
        &all[self.below(all.len() as u64) as usize]
    }

    fn target(&mut self) -> SocketAddr {
        let pool = match self.below(2) {
            0 => HOT,
            _ => COLD,
        };
        self.pick(pool).parse().unwrap()
    }
}

/// The hot targets, which half the picks take: three addresses of one `/24`, one of them on two
/// ports. Many zones notify them, so the places and the starts of one address and of one prefix
/// fill.
const HOT: &[&str] = &[
    "192.0.2.1:53",
    "192.0.2.2:53",
    "192.0.2.3:5300",
    "192.0.2.3:53",
];

/// The rest: two addresses of another `/24`, two of one `/56`, and twelve prefixes of one address
/// each, so that more than 16 rounds can be in flight.
const COLD: &[&str] = &[
    "198.51.100.1:53",
    "198.51.100.2:53",
    "[2001:db8::1]:53",
    "[2001:db8:0:ff::2]:53",
    "10.0.0.1:53",
    "10.0.1.1:53",
    "10.0.2.1:53",
    "10.0.3.1:53",
    "10.0.4.1:53",
    "10.0.5.1:53",
    "10.0.6.1:53",
    "10.0.7.1:53",
    "10.0.8.1:53",
    "10.0.9.1:53",
    "10.0.10.1:53",
    "10.0.11.1:53",
];

const REFRESHES: &[u64] = &[0, 20, 60, 300, 3600];

const ZONES: u32 = 12;

/// The values of the rules of the plan, written here, so that a change of a constant of the plan
/// fails the property: 2 places, a claim of 30 seconds, 16 rounds in flight, and a recheck of a
/// transfer after one second.
const PLACES: usize = 2;
const CLAIM: Duration = Duration::from_secs(30);
const AT_ONCE: usize = 16;
const RECHECK: Duration = Duration::from_secs(1);

/// What a run breaks on purpose, so the property shows that it can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Control {
    None,
    /// Cut the round in flight where its zone moves to a newer serial, with a read of the zones
    /// that leaves its target out.
    Cut,
    /// End a round in flight in the plan, at one step in eight, and keep it in the model.
    EndEarly,
}

/// One round in flight, as the model holds it.
struct Flying {
    round: RoundId,
    serial: u32,
    until: Instant,
    end: End,
}

struct Model {
    random: Random,
    rounds: Rounds,
    control: Control,
    now: Instant,
    /// The zones that send now, by number, and whether each is on.
    zones: Vec<(Sender, bool)>,
    flying: HashMap<Aim, Flying>,
    /// The moment the latest serial of each entry began to wait, where no round sent it yet.
    pending: HashMap<Aim, Instant>,
    /// The serial of the last round that started, or that the plan dropped, for each entry.
    last: HashMap<Aim, u32>,
    claims: Vec<(IpAddr, Instant)>,
    starts: HashMap<(bool, IpAddr), Vec<Instant>>,
    /// The transfers in flight: the address of each, and its end. An end is no event, because a
    /// transfer gives the plan no signal at its end.
    transfers: Vec<(IpAddr, Instant)>,
    broken: Vec<String>,
}

impl Model {
    fn new(seed: u64, control: Control) -> Self {
        let mut random = Random(seed.wrapping_mul(0x2545_f491_4f6c_dd1d) | 1);
        let zones = (1..=ZONES)
            .map(|n| {
                let mut targets: Vec<SocketAddr> = Vec::new();
                for _ in 0..1 + random.below(6) {
                    let target = random.target();
                    if !targets.contains(&target) {
                        targets.push(target);
                    }
                }
                let sender = Sender {
                    zone: ZoneId::new(&format!("z{n}")).unwrap(),
                    apex: Name::from_text(&format!("z{n}.test.")).unwrap(),
                    serial: Serial::new(1),
                    serving: 1,
                    refresh: Duration::from_secs(*random.pick(REFRESHES)),
                    targets,
                };
                (sender, true)
            })
            .collect();
        Self {
            random,
            rounds: Rounds::default(),
            control,
            now: Instant::now(),
            zones,
            flying: HashMap::new(),
            pending: HashMap::new(),
            last: HashMap::new(),
            claims: Vec::new(),
            starts: HashMap::new(),
            transfers: Vec::new(),
            broken: Vec::new(),
        }
    }

    fn fail(&mut self, what: String) {
        if self.broken.len() < 8 {
            self.broken.push(what);
        }
    }

    fn senders(&self) -> Vec<Sender> {
        self.zones
            .iter()
            .filter(|(_, on)| *on)
            .map(|(sender, _)| sender.clone())
            .collect()
    }

    /// The serial that the zone of `aim` serves now, where it still names the target.
    fn serves(&self, aim: &Aim) -> Option<u32> {
        (self
            .zones
            .iter()
            .find(|(sender, on)| {
                *on && sender.zone == aim.zone
                    && sender.apex == aim.apex
                    && sender.targets.contains(&aim.target)
            })
            .map(|(sender, _)| sender.serial))
        .map(Serial::value)
    }

    /// One random change of the zones, the transfers or nothing, then the read of the plan.
    fn change(&mut self) {
        let random = &mut self.random;
        let at = random.below(ZONES.into()) as usize;
        let mut publish = true;
        match random.below(20) {
            0..=7 => self.zones[at].0.serial = self.zones[at].0.serial.plus(1),
            8..=9 => {}
            10..=11 => {
                let target = random.target();
                let targets = &mut self.zones[at].0.targets;
                match targets.iter().position(|one| *one == target) {
                    Some(place) => {
                        targets.remove(place);
                    }
                    None => targets.push(target),
                }
            }
            12 => self.zones[at].1 = !self.zones[at].1,
            13 => {
                let n = random.below(2);
                self.zones[at].0.apex = Name::from_text(&format!("{n}.z{}.test.", at + 1)).unwrap();
            }
            14 => self.zones[at].0.refresh = Duration::from_secs(*random.pick(REFRESHES)),
            _ => {
                let address = random.target().ip();
                for _ in 0..1 + random.below(2) {
                    let until = self.now + Duration::from_secs(random.below(61));
                    self.transfers.push((address, until));
                }
                publish = false;
            }
        }
        if publish {
            self.observe();
        }
    }

    fn observe(&mut self) {
        let senders = self.senders();
        let mut cancelled = Vec::new();
        if self.control == Control::Cut {
            let mut cut = senders.clone();
            for sender in &mut cut {
                sender.targets.retain(|target| {
                    let aim = Aim {
                        zone: sender.zone.clone(),
                        apex: sender.apex.clone(),
                        target: *target,
                    };
                    self.flying
                        .get(&aim)
                        .is_none_or(|flying| flying.serial == sender.serial)
                });
            }
            cancelled.extend(self.rounds.observe(&cut, self.now));
        }
        cancelled.extend(self.rounds.observe(&senders, self.now));
        for one in cancelled {
            if self.serves(&one.aim).is_some() {
                self.fail(format!("{:?} cut while its zone and target stay", one.aim));
            }
            match self.flying.remove(&one.aim) {
                Some(flying) if flying.round == one.round => {}
                _ => self.fail(format!("{:?} cancelled a round it never ran", one.aim)),
            }
        }
        let named: HashSet<Aim> = senders
            .iter()
            .flat_map(|sender| {
                sender.targets.iter().map(|target| Aim {
                    zone: sender.zone.clone(),
                    apex: sender.apex.clone(),
                    target: *target,
                })
            })
            .collect();
        self.pending.retain(|aim, _| named.contains(aim));
        self.last.retain(|aim, _| named.contains(aim));
        let left: Vec<Aim> = self
            .flying
            .keys()
            .filter(|aim| !named.contains(*aim))
            .cloned()
            .collect();
        for aim in left {
            self.flying.remove(&aim);
            self.fail(format!("{aim:?} left with no cancel of its round"));
        }
        for aim in named {
            let serial = self.serves(&aim).unwrap_or(0);
            let sent = match self.flying.get(&aim) {
                Some(flying) => flying.serial == serial,
                None => self.last.get(&aim) == Some(&serial),
            };
            if sent {
                self.pending.remove(&aim);
            } else {
                self.pending.entry(aim).or_insert(self.now);
            }
        }
    }

    /// End each round whose time came, then run the plan.
    fn step(&mut self) -> Option<Instant> {
        let ended: Vec<(Aim, RoundId, End)> = self
            .flying
            .iter()
            .filter(|(_, flying)| flying.until <= self.now)
            .map(|(aim, flying)| (aim.clone(), flying.round, flying.end))
            .collect();
        for (aim, round, end) in ended {
            self.flying.remove(&aim);
            if !self.rounds.end(round, end, self.now) {
                self.fail(format!("{aim:?}: the plan lost the round {round:?}"));
            }
            if end == End::Replied {
                self.claims.push((aim.target.ip(), self.now + CLAIM));
            }
        }
        if self.control == Control::EndEarly && self.random.below(8) == 0 {
            let early = self
                .flying
                .values()
                .map(|flying| flying.round)
                .min_by_key(|r| r.0);
            if let Some(round) = early {
                self.rounds.end(round, End::Other, self.now);
            }
        }
        self.due()
    }

    /// What the transfers of the model in flight at `at` give the plan.
    fn places(&self, at: Instant) -> impl Fn(IpAddr) -> TransferPlaces + use<> {
        let running: Vec<IpAddr> = self
            .transfers
            .iter()
            .filter(|(_, until)| *until > at)
            .map(|(address, _)| *address)
            .collect();
        move |address: IpAddr| {
            let prefix = pipeline::rate::prefix_of(address);
            TransferPlaces {
                address: running.iter().filter(|other| **other == address).count(),
                prefix: running
                    .iter()
                    .filter(|other| pipeline::rate::prefix_of(**other) == prefix)
                    .count(),
            }
        }
    }

    fn due(&mut self) -> Option<Instant> {
        let now = self.now;
        self.transfers.retain(|(_, until)| *until > now);
        let places = self.places(now);
        let due = self.rounds.due(now, &places);
        self.claims.retain(|(_, until)| *until > now);
        for start in &due.starts {
            self.started(start, places(start.aim.target.ip()));
        }
        for dropped in &due.dropped {
            self.dropped(dropped);
        }
        if let Some(wake) = due.wake
            && wake <= now
        {
            self.fail(format!("a wake at {wake:?}, not after {now:?}"));
        }
        self.held();
        due.wake
    }

    fn refresh_of(&self, aim: &Aim) -> Duration {
        self.zones
            .iter()
            .find(|(sender, _)| sender.zone == aim.zone)
            .map_or(Duration::ZERO, |(sender, _)| sender.refresh)
    }

    fn started(&mut self, start: &Start, transfers: TransferPlaces) {
        let now = self.now;
        let aim = &start.aim;
        if self.serves(aim) != Some(start.serial.value()) {
            self.fail(format!(
                "{aim:?} started {} it does not serve",
                start.serial
            ));
        }
        if self.flying.contains_key(aim) {
            self.fail(format!("{aim:?} runs two rounds"));
        }
        match self.pending.remove(aim) {
            Some(since) if now.saturating_duration_since(since) > self.refresh_of(aim) => {
                self.fail(format!("{aim:?} started past its REFRESH"));
            }
            Some(since) if since.checked_add(self.refresh_of(aim)) != Some(start.deadline) => {
                self.fail(format!("{aim:?} started with a deadline past its REFRESH"));
            }
            Some(_) => {}
            None => self.fail(format!("{aim:?} started a serial it had sent")),
        }
        let address = aim.target.ip();
        for (prefix, given) in [(false, transfers.address), (true, transfers.prefix)] {
            let key = |other: IpAddr| match prefix {
                false => other,
                true => pipeline::rate::prefix_of(other),
            };
            let flying = self
                .flying
                .keys()
                .filter(|other| key(other.target.ip()) == key(address))
                .count();
            let claimed = self
                .claims
                .iter()
                .filter(|(other, _)| key(*other) == key(address))
                .count();
            if flying + claimed + given >= PLACES {
                self.fail(format!(
                    "{aim:?} started with {flying}+{claimed}+{given} places"
                ));
            }
            let starts = self.starts.entry((prefix, key(address))).or_default();
            starts.retain(|at| now.saturating_duration_since(*at) < Duration::from_secs(60));
            starts.push(now);
            let most = if prefix { 12 } else { 6 };
            if starts.len() > most {
                let count = starts.len();
                self.fail(format!("{aim:?}: {count} starts in a minute"));
            }
        }
        if self.flying.len() >= AT_ONCE {
            self.fail(format!("{} rounds in flight", self.flying.len() + 1));
        }
        let length = match self.random.below(2) {
            0 => self.random.below(3),
            _ => self.random.below(131),
        };
        let length = Duration::from_secs(length);
        let end = match self.random.below(3) {
            0 => End::Replied,
            _ => End::Other,
        };
        self.flying.insert(
            aim.clone(),
            Flying {
                round: start.round,
                serial: start.serial.value(),
                until: now + length,
                end,
            },
        );
        self.last.insert(aim.clone(), start.serial.value());
    }

    fn dropped(&mut self, dropped: &Dropped) {
        let aim = &dropped.aim;
        if self.serves(aim) != Some(dropped.serial.value()) {
            self.fail(format!(
                "{aim:?} dropped {} it does not serve",
                dropped.serial
            ));
        }
        match self.pending.remove(aim) {
            Some(since) if self.now.saturating_duration_since(since) < self.refresh_of(aim) => {
                self.fail(format!("{aim:?} dropped before its REFRESH"));
            }
            Some(_) => {}
            None => self.fail(format!("{aim:?} dropped a serial it had sent")),
        }
        self.last.insert(aim.clone(), dropped.serial.value());
    }

    /// Each round of the model is in flight in the plan, at its serial, with the serial of its
    /// zone behind it where that is newer. No other entry is in flight.
    fn held(&mut self) {
        let mut faults = Vec::new();
        for aim in self.rounds.aims() {
            let view = self.rounds.view(aim);
            match (self.flying.get(aim), view) {
                (
                    Some(flying),
                    Some(View::Sending {
                        round,
                        serial,
                        behind,
                    }),
                ) => {
                    let zone = self.serves(aim);
                    let wanted = (zone != Some(serial.value())).then_some(zone).flatten();
                    if round != flying.round || serial != flying.serial || behind != wanted {
                        faults.push(format!("{aim:?}: {view:?}, behind {wanted:?}"));
                    }
                }
                (Some(_), view) => faults.push(format!("{aim:?} ended early: {view:?}")),
                (None, Some(View::Sending { .. })) => {
                    faults.push(format!("{aim:?} runs a round of no start"));
                }
                (None, _) => {}
            }
        }
        for fault in faults {
            self.fail(fault);
        }
    }

    /// The wake is never late. No event comes before `next`, so a copy of the plan read at an
    /// instant before `next` and before `wake` starts and drops nothing: with the places that the
    /// plan read last, and also with the places of that instant, once the recheck of a transfer
    /// is past.
    fn probe(&mut self, next: Instant, wake: Option<Instant>) {
        let span = next.saturating_duration_since(self.now);
        let at = self.now + span.mul_f64(self.random.below(1000) as f64 / 1000.0);
        if at <= self.now || at >= next || wake.is_some_and(|wake| at >= wake) {
            return;
        }
        let mut readings = vec![self.places(self.now)];
        if at >= self.now + RECHECK {
            readings.push(self.places(at));
        }
        for places in readings {
            let due = self.rounds.clone().due(at, places);
            if !due.starts.is_empty() || !due.dropped.is_empty() {
                let (starts, dropped) = (due.starts.len(), due.dropped.len());
                self.fail(format!(
                    "{starts} starts and {dropped} drops before the wake {wake:?}, at {at:?}"
                ));
            }
        }
    }

    /// Stop the changes, and follow the wakes of the plan alone until nothing waits or runs, while
    /// the transfers run out. Then each target holds the latest serial of its zone, sent or dropped.
    fn settle(&mut self) {
        for _ in 0..10_000 {
            let wake = self.step();
            let waiting = self
                .rounds
                .aims()
                .any(|aim| matches!(self.rounds.view(aim), Some(View::Waiting(..))));
            if self.flying.is_empty() && !waiting {
                break;
            }
            let ends = self.flying.values().map(|flying| flying.until).min();
            match earliest(wake, ends) {
                Some(next) => self.now = next.max(self.now),
                None => {
                    self.fail(String::from("a round waits with no wake"));
                    return;
                }
            }
        }
        let named: Vec<Aim> = self
            .senders()
            .iter()
            .flat_map(|sender| {
                sender.targets.iter().map(|target| Aim {
                    zone: sender.zone.clone(),
                    apex: sender.apex.clone(),
                    target: *target,
                })
            })
            .collect();
        if self.rounds.aims().count() != named.len() {
            let count = self.rounds.aims().count();
            self.fail(format!("{count} entries for {} targets", named.len()));
        }
        for aim in named {
            let serial = self.serves(&aim);
            let view = self.rounds.view(&aim);
            if view != serial.map(View::Idle) || self.last.get(&aim).copied() != serial {
                self.fail(format!(
                    "{aim:?} settled at {view:?}, and its zone serves {serial:?}"
                ));
            }
        }
    }
}

/// One run of `steps` from `seed`, and what broke.
fn run(seed: u64, steps: usize, control: Control) -> Vec<String> {
    let mut model = Model::new(seed, control);
    model.observe();
    let mut wake = model.step();
    for _ in 0..steps {
        let seconds = match model.random.below(4) {
            0 => 0,
            1 => model.random.below(30),
            _ => model.random.below(4),
        };
        let change = model.now + Duration::from_secs(seconds);
        let ends = model.flying.values().map(|flying| flying.until).min();
        let next = earliest(earliest(wake, ends), Some(change)).unwrap_or(change);
        model.probe(next, wake);
        model.now = next;
        if next == change && model.random.below(3) > 0 {
            model.change();
        }
        wake = model.step();
    }
    model.settle();
    model.broken
}

/// The runs of `seeds`, each of 300 steps, break no invariant.
fn holds(seeds: RangeInclusive<u64>) {
    let mut report = String::new();
    for seed in seeds {
        let broken = run(seed, 300, Control::None);
        if !broken.is_empty() {
            let _ = writeln!(report, "seed {seed}: {broken:#?}");
        }
    }
    assert!(report.is_empty(), "{report}");
}

/// At least `least` of the runs of `seeds` under `control` report `fault`.
fn caught(control: Control, fault: &str, seeds: RangeInclusive<u64>, least: usize) {
    let all = seeds.clone().count();
    let caught = seeds
        .filter(|seed| {
            run(*seed, 300, control)
                .iter()
                .any(|found| found.contains(fault))
        })
        .count();
    assert!(caught >= least, "{caught} of {all} runs caught {control:?}");
}

/// The property over 300 seeds, one test for each 25 of them.
mod the_plan_holds_its_invariants_under_random_changes {
    macro_rules! groups {
        ($($test:ident: $seeds:expr;)*) => {
            $(
                #[test]
                fn $test() {
                    super::holds($seeds);
                }
            )*

            const GROUPS: &[super::RangeInclusive<u64>] = &[$($seeds),*];
        };
    }

    groups! {
        with_the_seeds_from_1: 1..=25;
        with_the_seeds_from_26: 26..=50;
        with_the_seeds_from_51: 51..=75;
        with_the_seeds_from_76: 76..=100;
        with_the_seeds_from_101: 101..=125;
        with_the_seeds_from_126: 126..=150;
        with_the_seeds_from_151: 151..=175;
        with_the_seeds_from_176: 176..=200;
        with_the_seeds_from_201: 201..=225;
        with_the_seeds_from_226: 226..=250;
        with_the_seeds_from_251: 251..=275;
        with_the_seeds_from_276: 276..=300;
    }

    /// Break: a seed left out, or a seed that two tests run.
    #[test]
    fn the_groups_run_each_seed_once() {
        assert!(GROUPS.iter().cloned().flatten().eq(1..=300));
    }
}

/// The control: a plan that cuts the round in flight at a newer serial fails the last invariant
/// in most runs, so the property can fail. Of 50 runs at least 40 report it, 20 in each test.
mod a_plan_that_cuts_a_round_at_a_newer_serial_fails_the_property {
    use super::{Control, caught};

    const FAULT: &str = "cut while its zone and target stay";

    #[test]
    fn with_the_seeds_from_1() {
        caught(Control::Cut, FAULT, 1..=25, 20);
    }

    #[test]
    fn with_the_seeds_from_26() {
        caught(Control::Cut, FAULT, 26..=50, 20);
    }
}

/// The control of the other arm of the last invariant: a plan that ends a round in flight before
/// the model ends it, which the model still holds, fails it in most runs. Of 50 runs at least 40
/// report it, 20 in each test.
mod a_plan_that_ends_a_round_early_fails_the_property {
    use super::{Control, caught};

    #[test]
    fn with_the_seeds_from_1() {
        caught(Control::EndEarly, "ended early", 1..=25, 20);
    }

    #[test]
    fn with_the_seeds_from_26() {
        caught(Control::EndEarly, "ended early", 26..=50, 20);
    }
}
