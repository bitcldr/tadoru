//! A zone in a rollover, as this server drives it: the looks, the rows of the waits, the steps, and
//! the person who changes the DS. What is true outside stands in [`Truth`].

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::time::Duration;

use dns_proto::{DigestType, Serial};
use signer::{
    ClockSays, JudgedRollover, KeyFile, KeyMode, KeyRole, Lengths, NewKeyOrigin, NextStep, Notice,
    RolloverChoice, RolloverFacts, RolloverGoal, RolloverStage, RolloverState, RolloverStatement,
    StatedFact, StepIdentity, WaitKind, Waited, Word, ZoneSeen, first_ds_key, judge_rollover,
    start_rollover,
};

use super::truth::{ALGORITHM, Parent, at, content_of};
pub use super::truth::{
    BY_THE_DS_ALONE, Content, DAY, DsOf, HOUR, Key, Minutes, TWINS, Truth, ds, made,
};
use crate::support::apex;

/// A fault that a test puts into the caller of the steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    None,
    /// The time of the looks that do not confirm counts.
    CountsSilence,
    /// The time over a boot counts, with what the wall clock was moved by.
    CountsBoots,
    /// A look that shows the old thing leaves the time that was proved.
    KeepsTheTime,
    /// A wait of an earlier step stays, and nothing starts the new one.
    KeepsTheWaits,
}

#[derive(Debug, Clone)]
struct Row {
    about: StepIdentity,
    length: Duration,
    /// In minutes.
    proved: Minutes,
    /// The last look, if it confirmed in this boot.
    last: Option<Minutes>,
    any_last: Minutes,
}

pub struct World {
    truth: Truth,
    pub stated: Vec<RolloverStatement>,
    pub fault: Fault,
    /// How much of each interval the clock proves, of 1000.
    pub proves: Minutes,
    pub clock: ClockSays,
    /// What the wall clock moved by at the last boot.
    pub stepped: Minutes,
    /// Each step that told the person of a DS.
    pub notices: usize,
    serial: u32,
    rows: BTreeMap<u8, Row>,
    pub steps: usize,
}

impl Deref for World {
    type Target = Truth;

    fn deref(&self) -> &Truth {
        &self.truth
    }
}

impl DerefMut for World {
    fn deref_mut(&mut self) -> &mut Truth {
        &mut self.truth
    }
}

fn index(kind: WaitKind) -> u8 {
    match kind {
        WaitKind::Dnskey => 0,
        WaitKind::Signature => 1,
        WaitKind::Ds => 2,
    }
}

pub fn finish(number: u64) -> Option<RolloverGoal> {
    let choice = RolloverChoice::Finish;
    Some(RolloverGoal { choice, number })
}

pub fn cancel(number: u64) -> Option<RolloverGoal> {
    let choice = RolloverChoice::Cancel;
    Some(RolloverGoal { choice, number })
}

impl World {
    /// A zone with `keys`, on `servers` servers of its own and `parents` servers of the parent. The
    /// parent names the first key.
    pub fn new(mode: KeyMode, keys: &[(KeyRole, Key)], servers: usize, parents: usize) -> Self {
        let list = (keys.iter())
            .map(|(role, key)| made(*role, RolloverState::Active, *key))
            .collect();
        let file = KeyFile::new(1, &apex("example.org."), ALGORITHM, mode, list).unwrap();
        let (serial, named) = (101, (keys[0].1, DigestType::SHA256));
        let current = content_of(&file, serial);
        Self {
            truth: Truth::new(file, current, named, (servers, parents)),
            stated: Vec::new(),
            fault: Fault::None,
            proves: 1000,
            clock: ClockSays::MayEnd,
            stepped: 0,
            notices: 0,
            serial,
            rows: BTreeMap::new(),
            steps: 0,
        }
    }

    pub fn zsk(servers: usize) -> Self {
        let keys = [(KeyRole::Ksk, 1), (KeyRole::Zsk, 2)];
        Self::new(KeyMode::KskZsk, &keys, servers, 1)
    }

    pub fn ksk(servers: usize, parents: usize) -> Self {
        let keys = [(KeyRole::Ksk, 1), (KeyRole::Zsk, 2)];
        Self::new(KeyMode::KskZsk, &keys, servers, parents)
    }

    pub fn csk(servers: usize, parents: usize) -> Self {
        Self::new(KeyMode::Csk, &[(KeyRole::Csk, 1)], servers, parents)
    }

    /// Publish what the file signs now, with the next serial. Server `n` has it after `delays[n]`, the
    /// last one for each server past the end.
    pub fn publish(&mut self, delays: &[Minutes]) -> Content {
        self.serial += 1;
        let content = content_of(self.file(), self.serial);
        self.send(content.clone(), delays);
        content
    }

    /// Step 1 of a rollover with the key `key`.
    pub fn start(&mut self, role: KeyRole, key: Key, delays: &[Minutes]) {
        let file = self.file.take().unwrap();
        let new = made(role, RolloverState::Incoming, key);
        let revision = file.revision() + 1;
        self.file = Some(start_rollover(file, new, NewKeyOrigin::Imported, revision).unwrap());
        self.goal = finish(1);
        self.stated.clear();
        self.forget();
        self.brought = Some(self.publish(delays).serial);
    }

    /// The step is not settled: the node does not know which version brought it.
    pub fn cut(&mut self) {
        self.brought = None;
        self.forget();
    }

    /// The version of the step comes again, with another serial.
    pub fn settle(&mut self, delays: &[Minutes]) {
        self.forget();
        self.brought = Some(self.publish(delays).serial);
    }

    /// The person chooses.
    pub fn choose(&mut self, goal: Option<RolloverGoal>) {
        self.note(format_args!("the goal is {goal:?}"));
        self.goal = goal;
        self.forget();
    }

    /// The host starts again. `stepped`: what its wall clock moved by.
    pub fn boot(&mut self, stepped: Minutes) {
        self.note(format_args!("boots, and the wall clock moves by {stepped}"));
        self.stepped = stepped;
        if self.fault != Fault::CountsBoots {
            self.rows.values_mut().for_each(|row| row.last = None);
        }
        self.cut_time();
    }

    /// A restore: it voids each wait, the goal and what a person stated.
    pub fn restore(&mut self) {
        self.note("restores");
        self.rows.clear();
        self.goal = None;
        self.stated.clear();
        self.forget();
    }

    fn judge(&mut self) -> JudgedRollover {
        let zone = ZoneSeen {
            servers: self.zone(),
            without_key: Vec::new(),
            not_ended: Vec::new(),
            lacks_parent_alone: false,
        };
        let parent = self.parent();
        // The model writes no wait for the first DS: each server had the old key long before.
        let ready = first_ds_key(self.file()).ok();
        judge_rollover(&RolloverFacts {
            file: self.file(),
            brought: self.brought.map(Serial::new),
            goal: self.goal,
            zone: &zone,
            parent: &parent,
            stated: &self.stated,
            ready,
            is_new_zsk_unused: true,
            lengths: Lengths::default(),
        })
        .unwrap()
    }

    /// The stage, by the states of the keys alone. The signer has to say the same.
    pub fn stage(&mut self) -> RolloverStage {
        let judged = self.judge();
        self.agrees(&judged);
        self.own_stage()
    }

    /// The signer means the stage, and with each wait the step, that the model knows.
    fn agrees(&self, judged: &JudgedRollover) {
        assert_eq!(judged.stage(), self.own_stage(), "{:#?}", self.events);
        for need in judged.needs() {
            let about = Some(need.about());
            assert_eq!(about, self.own_identity(), "{:#?}", self.events);
        }
    }

    /// A person states a fact for the step of now.
    pub fn state(&mut self, fact: StatedFact) {
        self.note(format_args!("a person states {fact:?}"));
        assert!(!self.judge().needs().is_empty(), "no wait needs a fact");
        let about = self.own_identity().unwrap();
        self.stated.push(RolloverStatement { about, fact });
        self.facts.push(fact);
    }

    /// A person states each fact that no look can see now and that is true, for the step of now. It
    /// says whether there was one.
    pub fn state_what_is_true(&mut self) -> bool {
        let Some((leaving, staying)) = self.moving() else {
            return false;
        };
        let mut facts = Vec::new();
        for (number, server) in self.servers.iter().enumerate() {
            let is_current = server.serves == self.current && server.second.is_none();
            if server.is_silent && !server.is_unknown && is_current {
                facts.push(StatedFact::ServerIsCurrent(at(2, number)));
            }
        }
        let is_right = |parent: &Parent| {
            let mut keys = parent.names.iter().map(|(key, _)| *key);
            !parent.names.is_empty() && keys.all(|key| key == staying && key != leaving)
        };
        let is_silent = self.parents.iter().any(|parent| parent.is_silent);
        if is_silent && self.parents.iter().all(is_right) {
            facts.push(BY_THE_DS_ALONE);
        }
        facts.retain(|fact| !self.facts.contains(fact));
        if facts.is_empty() || self.judge().needs().is_empty() {
            return false;
        }
        for fact in facts {
            self.state(fact);
        }
        true
    }

    /// One look: judge, give each word to its wait, and say what comes next.
    pub fn look(&mut self) -> NextStep {
        let judged = self.judge();
        self.agrees(&judged);
        self.look_at_the_truth();
        let (mut waited, now) = (Vec::new(), self.now);
        for need in judged.needs() {
            let (about, length) = (need.about(), need.length());
            let row = self.rows.entry(index(need.kind())).or_insert(Row {
                about,
                length,
                proved: 0,
                last: None,
                any_last: now,
            });
            if row.about != about && self.fault != Fault::KeepsTheWaits {
                *row = Row {
                    about,
                    length,
                    proved: 0,
                    last: None,
                    any_last: now,
                };
            }
            row.length = length;
            let from = match self.fault {
                Fault::CountsSilence if need.word() != Word::OldAgain => Some(row.any_last),
                _ => row.last,
            };
            row.any_last = now;
            match need.word() {
                Word::Confirms => {
                    let passed = from.map_or(0, |from| now - from);
                    let moved = match self.fault {
                        Fault::CountsBoots if from.is_some() => self.stepped,
                        _ => 0,
                    };
                    row.proved += passed * self.proves / 1000 + moved;
                    row.last = Some(now);
                }
                Word::Silent => {
                    if self.fault == Fault::CountsSilence {
                        row.proved += from.map_or(0, |from| now - from);
                    }
                    row.last = None;
                }
                Word::OldAgain => {
                    if self.fault != Fault::KeepsTheTime {
                        row.proved = 0;
                    }
                    row.last = None;
                }
            }
            waited.push(Waited {
                kind: need.kind(),
                about: row.about,
                length: row.length,
                proved: Duration::from_secs(row.proved * 60),
                clock: self.clock,
            });
        }
        self.stepped = 0;
        judged.next(&waited)
    }

    /// A look, and the step where one comes. Each server has the new version after its delay.
    pub fn look_and_step(&mut self, delays: &[Minutes]) -> NextStep {
        self.look_twice_and_step(delays, |_| ())
    }

    /// The same, with a change of the world between the look that gives the step and the one right
    /// before the commit. The step goes only where both looks give the same one.
    pub fn look_twice_and_step(
        &mut self,
        delays: &[Minutes],
        between: impl FnOnce(&mut Self),
    ) -> NextStep {
        let next = self.look();
        let NextStep::Step { step: first, .. } = next else {
            return next;
        };
        between(self);
        let next = self.look();
        let NextStep::Step { step, notice } = &next else {
            return next;
        };
        if *step != first {
            return next;
        }
        self.notices += usize::from(notice.is_some());
        self.ends();
        let file = self.file.take().unwrap();
        let revision = file.revision() + 1;
        self.file = Some(step.clone().apply(file, revision).unwrap());
        self.steps += 1;
        self.stated.clear();
        self.early = None;
        self.settle(delays);
        next
    }

    /// Look each hour for `minutes`, and carry out each step at once. The person does nothing.
    pub fn run(&mut self, minutes: Minutes) {
        let end = self.now + minutes;
        while self.now < end {
            self.look_and_step(&[0]);
            let left = end - self.now;
            self.pass(HOUR.min(left));
        }
    }

    /// The same, with a person who does at once what the server asks.
    pub fn run_with_person(&mut self, minutes: Minutes) {
        let end = self.now + minutes;
        while self.now < end {
            if let NextStep::AskPerson { notice, .. } = self.look_and_step(&[0]) {
                let names = self.wanted_ds(&notice);
                self.delegate(&names, &[0]);
            }
            let left = end - self.now;
            self.pass(HOUR.min(left));
        }
    }

    /// What the parent names after each edit of `notice`, one at a time and in its order.
    pub fn edits(&self, notice: &Notice) -> Vec<Vec<DsOf>> {
        let mut names = self.parents[0].names.clone();
        let mut after = Vec::new();
        if let Some(add) = &notice.add {
            let key = (0..64).find(|key| ds((*key, add.digest_type())) == *add);
            let of = (key.unwrap(), add.digest_type());
            if !names.contains(&of) {
                names.push(of);
                after.push(names.clone());
            }
        }
        for gone in &notice.withdraw {
            names.retain(|of| !gone.contains(&ds(*of)));
            after.push(names.clone());
        }
        after
    }

    /// What the parent names after `notice`, with the DS that it adds as the last one.
    pub fn wanted_ds(&self, notice: &Notice) -> Vec<DsOf> {
        let now = self.parents[0].names.clone();
        self.edits(notice).pop().unwrap_or(now)
    }
}
