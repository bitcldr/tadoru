//! Random rollovers of the key that the parent names, the KSK or the CSK, on the same real parts. A person
//! starts each one, changes the DS, cancels, goes back and states what is true.

use config::{LooksReport, Rests, RestsNow, RolloverWord, SayRollover, SourcesSeen, StartRollover};
use truth::DsOf;

use super::*;

const DIGEST: dns_proto::DigestType = dns_proto::DigestType::SHA256;

/// How long a rollover can take after its last fault and its last word, beside the largest TTL of a DS. The
/// DS of the old key goes only after the first wait, and its own wait begins then. Each edit of a notice needs
/// a day to reach the servers of the parent.
const OVER_NAMED: Minutes = 7 * DAY + (7 + 3) * DAY + 5 * DAY;

impl World {
    /// A zone with a KSK or a CSK whose first DS wait is over. The parent names that key.
    fn ready_for(role: KeyRole, servers: usize, parents: usize, seed: u64) -> Self {
        let mut world = Self::of(role, (servers, parents), seed);
        while world.read_zone().ready.is_none() {
            world.pass(12 * TRUE_HOUR);
            world.look(&[0]);
            if world.truth.now.is_multiple_of(3 * DAY) {
                assert!(world.renew(&[0]));
            }
            assert!(world.truth.now < 30 * DAY, "no first DS\n{}", world.story());
        }
        world.ready = world.read_zone().ready;
        world
    }

    pub(super) fn a_person() -> config::By {
        let origin = ChangeOrigin::Api {
            user: String::from("a person"),
        };
        (origin, Authority::Socket, Acting::server())
    }

    /// A person starts the rollover of the key `role`.
    fn begin(&mut self, role: KeyRole, delays: &[Minutes]) {
        let command = self.command();
        let signing = self.manager().zones().signing();
        let page = signing.shown(&zone_id(), tadoru_core::Clock::Synchronized, None);
        let ask = StartRollover {
            zone: zone_id(),
            role,
            key_file: page.unwrap().key_file_mark().unwrap(),
        };
        let started = signing.start_rollover(&command, &Self::a_person(), &ask);
        started.unwrap_or_else(|error| panic!("{error:?}\n{}", self.story()));
        self.settle(delays);
    }

    /// A person says `word` about the step of now.
    fn say(&mut self, word: RolloverWord) {
        self.truth.note(format_args!("a person says {word:?}"));
        let (command, seen) = (self.command(), self.read_zone().step_mark());
        let signing = self.manager().zones().signing();
        let ask = SayRollover {
            zone: zone_id(),
            seen,
            word,
        };
        // Those of the last look. A choice needs none.
        let judge = |_: &tadoru_core::SigningLooks| {
            Some(Rests {
                sources: SourcesSeen {
                    mark: self.sources.mark,
                    named: self.sources.named.clone(),
                },
                counts: true,
            })
        };
        let rests = RestsNow {
            report: &LooksReport::default(),
            judge: &judge,
        };
        let said = signing.say_of_rollover(&command, ("a", &Self::a_person()), &ask, Some(rests));
        said.unwrap_or_else(|error| panic!("{error:?}\n{}", self.story()));
        match word {
            RolloverWord::Finish { .. } | RolloverWord::Cancel { .. } => self.takes_the_goal(),
            RolloverWord::ServerIsCurrent { at: server, .. } => {
                self.truth.facts.push(StatedFact::ServerIsCurrent(server));
            }
            // The truth counts it for the DS alone, whatever else it says.
            RolloverWord::ParentNamesStayingKeyAlone { names_servers } => {
                let fact = StatedFact::ParentNamesStayingKeyAlone { names_servers };
                self.truth.facts.extend([truth::BY_THE_DS_ALONE, fact]);
            }
        }
    }

    /// The old key and the new one, as the model numbers them.
    fn both(&self) -> Option<(truth::Key, truth::Key)> {
        let keys = self.truth.file().keys();
        let of = |state| {
            let mut keys = keys.iter();
            let key = keys.find(|key| key.key().role() != KeyRole::Zsk && key.state() == state);
            key.map(truth::number)
        };
        Some((of(RolloverState::Active)?, of(RolloverState::Incoming)?))
    }

    /// The parent has `names` after `delays`. No other edit comes before each of its servers has them.
    fn delegates(&mut self, names: &[DsOf], delays: &[Minutes]) {
        self.edited = self.truth.now + delays.iter().max().unwrap();
        self.truth.delegate(names, delays);
    }

    /// The next one of `edits`, where nothing is on its way and what it waits for is there.
    fn follow(&mut self, edits: &ParentEdits, delays: &[Minutes]) {
        if self.truth.now < self.edited {
            return;
        }
        let mut names = self.truth.parents[0].names.clone();
        let is = |of: &DsOf, ds: &dns_proto::Ds<'static>| truth::ds(*of) == *ds;
        let has = |names: &[DsOf], ds| names.iter().any(|of| is(of, ds));
        let next = edits.edits.iter().find(|edit| match edit {
            ParentEdit::Add(ds) => !has(&names, ds),
            ParentEdit::Withdraw(gone) => gone.iter().any(|ds| has(&names, ds)),
        });
        match next {
            None => {}
            Some(ParentEdit::Add(add)) => {
                let keys = self.truth.file().keys().iter();
                let mut of = keys.map(|key| (truth::number(key), DIGEST));
                names.extend(of.find(|of| is(of, add)));
                self.delegates(&names, delays);
            }
            Some(ParentEdit::Withdraw(gone)) => {
                let first = edits.only_after.as_ref().unwrap();
                let mut parents = self.truth.parents.iter();
                if parents.all(|parent| has(&parent.names, first)) {
                    names.retain(|of| !gone.iter().any(|ds| is(of, ds)));
                    self.delegates(&names, delays);
                }
            }
        }
    }

    /// State each thing that is true and that no look can see now.
    fn state_what_is_true(&mut self) -> bool {
        if self.truth.brought.is_none() || self.truth.goal.is_none() {
            return false;
        }
        let Some((leaving, staying)) = self.truth.moving() else {
            return false;
        };
        // A person speaks of what the last look showed, and only while the step is the one of that look.
        let mark = self.read_zone().step_mark();
        let Some(step) = self.step.clone().filter(|step| step.seen == mark) else {
            return false;
        };
        let mut words = Vec::new();
        for (number, server) in self.truth.servers.iter().enumerate() {
            let is_current = server.serves == self.truth.current && server.second.is_none();
            let can = (step.can_be_stated.iter()).any(|one| one.server == truth::at(2, number));
            if can && server.is_silent && !server.is_unknown && is_current {
                words.push(RolloverWord::ServerIsCurrent {
                    at: truth::at(2, number),
                });
            }
        }
        let is_right = |parent: &truth::Parent| {
            let mut keys = parent.names.iter().map(|(key, _)| *key);
            !parent.names.is_empty() && keys.all(|key| key == staying && key != leaving)
        };
        let parents = &self.truth.parents;
        if step.takes_parent_statement()
            && self.truth.now >= self.edited
            && parents.iter().any(|parent| parent.is_silent)
            && parents.iter().all(is_right)
        {
            // The text asks for the NS records too where the parent can name one more server. The person
            // then looks at each server, and says nothing where one is not right.
            let names_servers = step.lacks_servers_by_parent;
            let is_right = (self.truth.servers.iter())
                .all(|server| server.serves == self.truth.current && server.second.is_none());
            if is_right || !names_servers {
                words.push(RolloverWord::ParentNamesStayingKeyAlone { names_servers });
            }
        }
        let is_new = |word: &RolloverWord| {
            let fact = match *word {
                RolloverWord::ServerIsCurrent { at: server, .. } => {
                    StatedFact::ServerIsCurrent(server)
                }
                RolloverWord::ParentNamesStayingKeyAlone { names_servers } => {
                    StatedFact::ParentNamesStayingKeyAlone { names_servers }
                }
                _ => return false,
            };
            !self.truth.facts.contains(&fact)
        };
        words.retain(is_new);
        let is_any = !words.is_empty();
        for word in words {
            self.say(word);
        }
        is_any
    }
}

/// One rollover with faults up to a random day, and a person who follows each notice.
fn followed(seed: u64, counts: &mut Counts) {
    let mut draw = Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let role = [KeyRole::Ksk, KeyRole::Csk][draw.below(2) as usize];
    let (servers, parents) = (1 + draw.below(3) as usize, 1 + draw.below(3) as usize);
    let mut world = World::ready_for(role, servers, parents, seed);
    let ttl = [TRUE_HOUR, DAY, 4 * DAY, 7 * DAY][draw.below(4) as usize];
    for parent in 0..parents {
        world.truth.change_ttl(parent, ttl);
    }
    world.look(&[0]);
    let delays = draw.delays(servers);
    world.begin(role, &delays);
    let quiet = world.truth.now + draw.below(30 * DAY);
    let mut is_calm = false;
    while !world.truth.is_idle() {
        if world.truth.now >= quiet && !is_calm {
            world.calm();
            for parent in &mut world.truth.parents {
                parent.is_silent = false;
            }
            is_calm = true;
        }
        let mut count = |what| *counts.entry(what).or_default() += 1;
        if world.truth.goal.is_none() {
            count("a goal after a restore");
            let word = [
                RolloverWord::Finish { again: true },
                RolloverWord::Cancel { again: true },
            ][draw.below(2) as usize];
            world.say(word);
        } else if !is_calm && draw.one_in(60) {
            let is_cancel = draw.one_in(2);
            count(["a finish again", "a cancel"][usize::from(is_cancel)]);
            world.say(match is_cancel {
                true => RolloverWord::Cancel { again: true },
                false => RolloverWord::Finish { again: true },
            });
        }
        if !is_calm && draw.one_in(20) {
            count("a silent server of the parent");
            let parent = draw.below(parents as u64) as usize;
            let parent = &mut world.truth.parents[parent];
            parent.is_silent = !parent.is_silent;
        }
        if draw.one_in(4) && world.state_what_is_true() {
            count("a statement");
        }
        if !is_calm {
            fault(&mut world, &mut draw, counts);
        }
        let delays = match is_calm {
            true => vec![0],
            false => draw.delays(servers),
        };
        world.look_and_go_on(&delays);
        world.passes();
        if let Some(notice) = world.step.as_mut().and_then(|step| step.edits.take()) {
            *counts.entry("a notice").or_default() += 1;
            let delays: Vec<_> = (0..parents).map(|_| draw.below(DAY)).collect();
            world.follow(&notice, &delays);
        }
        world.passes();
        let end = quiet + OVER_NAMED + world.truth.largest_ttl.unwrap_or(0);
        assert!(world.truth.now < end, "no end\n{}", world.story());
        world.pass(TRUE_HOUR + draw.below(3) * TRUE_HOUR);
    }
    *counts
        .entry(["a KSK", "a CSK"][usize::from(role == KeyRole::Csk)])
        .or_default() += 1;
    world.pass(12 * DAY);
    world.passes();
}

/// The edits of a person who asks nobody: when, and what the parent names then.
struct Script {
    role: KeyRole,
    edits: Vec<(Minutes, [bool; 2])>,
    cancels: Option<Minutes>,
}

/// When the first validator refused a chain in the script of `seed`, with the last edit before that. From
/// `holds` on the server takes no step. The run ends at `until`.
fn alone(
    seed: u64,
    script: &Script,
    holds: Option<Minutes>,
    until: Minutes,
) -> Option<(Minutes, Minutes)> {
    let mut world = World::ready_for(script.role, 2, 2, seed);
    world.begin(script.role, &[0, 12 * TRUE_HOUR]);
    let begun = world.truth.now;
    let (old, new) = world.both().unwrap();
    let mut last = None;
    let mut edits = script.edits.iter().peekable();
    let mut cancels = script.cancels;
    while world.truth.now < begun + until {
        let now = world.truth.now - begun;
        world.takes_no_step = holds.is_some_and(|from| now >= from);
        while let Some((at, [has_old, has_new])) = edits.next_if(|(at, _)| *at <= now) {
            let names = [(has_old, old), (has_new, new)];
            let names: Vec<DsOf> = (names.iter())
                .filter(|(has, _)| **has)
                .map(|(_, key)| (*key, DIGEST))
                .collect();
            world.delegates(&names, &[0, TRUE_HOUR]);
            last = Some(*at);
        }
        if cancels.is_some_and(|at| at <= now) && !world.truth.is_idle() {
            cancels = None;
            world.say(RolloverWord::Cancel { again: true });
        }
        world.look_and_go_on(&[0, TRUE_HOUR]);
        world.pass(3 * TRUE_HOUR);
        let mut failures = world.truth.failures.iter();
        if let Some(step) = failures.clone().find(|one| one.contains(" ends with ")) {
            panic!("{step}\n{}", world.story());
        }
        if failures.next().is_some() {
            let last = last.unwrap_or_else(|| panic!("no edit before it\n{}", world.story()));
            return Some((now, last));
        }
    }
    None
}

/// A person who follows each notice, one edit at a time, breaks nothing, whatever the servers do and
/// whatever the person chooses. Each last step has the whole time of its waits behind it in truth, and each
/// rollover ends.
/// Breaks, with 40 seeds: the goal is not in the identity of a wait. The wait for the DS ends by one server
/// of the parent. The servers of the zone confirm the DS. The wait for the DS is left out.
#[test]
fn a_person_who_follows_each_notice_breaks_nothing() {
    let seeds = std::env::var("TADORU_ROLLOVER_SEEDS").map_or(4, |seeds| seeds.parse().unwrap());
    let counts = in_threads(seeds, followed);
    println!("{seeds} seeds: {counts:?}");
    if seeds >= 100 {
        for what in [
            "a CSK",
            "a KSK",
            "a boot",
            "a cancel",
            "a cut",
            "a finish again",
            "a goal after a restore",
            "a notice",
            "a restore",
            "a silent server",
            "a silent server of the parent",
            "a statement",
            "an older version",
        ] {
            let count = counts.get(what).copied().unwrap_or_default();
            assert!(count >= 5, "{what}: {counts:?}");
        }
    }
}

/// A person changes the DS too early, in the wrong order or not at all. That can break the zone alone. No
/// step of the server makes it worse: where a validator refuses a chain, one refuses it no later with no
/// step since that edit.
/// Break: the wait for the DS is left out.
#[test]
fn no_step_makes_a_wrong_edit_worse() {
    const LONG: Minutes = 40 * DAY;
    let seeds = std::env::var("TADORU_ROLLOVER_SEEDS").map_or(4, |seeds| seeds.parse().unwrap());
    let one = |seed: u64, counts: &mut Counts| {
        let mut draw = Draw(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
        let mut at = 0;
        let edits = (0..draw.below(4)).map(|_| {
            at += draw.below(12 * DAY);
            (at, [draw.one_in(2), draw.one_in(2)])
        });
        let edits = edits.collect();
        let script = Script {
            role: [KeyRole::Ksk, KeyRole::Csk][draw.below(2) as usize],
            edits,
            cancels: draw.one_in(3).then(|| draw.below(20 * DAY)),
        };
        let Some((failed, edit)) = alone(seed, &script, None, LONG) else {
            return *counts.entry("no failure").or_default() += 1;
        };
        *counts.entry("a failure by an edit").or_default() += 1;
        let held = alone(seed, &script, Some(edit), failed + 1);
        assert!(
            held.is_some(),
            "seed {seed}: a step broke the zone at {failed}, after {edit}"
        );
    };
    let counts = in_threads(seeds, one);
    println!("{seeds} seeds: {counts:?}");
    if seeds >= 100 {
        assert!(
            counts.len() == 2 && counts.values().all(|count| *count >= 5),
            "{counts:?}"
        );
    }
}

/// The parent names the new key alone, and one server of the zone loses the old one, for example because it
/// takes the zone from another machine. Then the person cancels, and does each thing that a notice says at
/// once. While a server lacks the old key, a resolver refuses the zone where the old DS is alone. So no
/// notice comes before each server had the old key for the whole first wait. Then the cancel ends.
/// Breaks: the withdraw comes before the old key is ready. No first wait for the DS runs in a cancel.
#[test]
fn a_cancel_moves_no_ds_before_each_server_has_the_old_key() {
    for role in [KeyRole::Ksk, KeyRole::Csk] {
        let mut world = World::ready_for(role, 2, 1, 0);
        world.begin(role, &[0]);
        let (old, new) = world.both().unwrap();
        world.say(RolloverWord::Finish { again: true });
        let on = |world: &mut World| {
            world.pass(3 * TRUE_HOUR);
            world.look_to_the_end();
            let notice = world.step.as_mut().and_then(|step| step.edits.take());
            if let Some(notice) = &notice {
                world.follow(notice, &[0]);
            }
            world.passes();
            notice.is_some()
        };
        while world.truth.parents[0].names != [(new, DIGEST)] {
            on(&mut world);
            assert!(world.truth.now < 60 * DAY, "{}", world.story());
        }
        // No cache has the old DS any more, and the last step has not come yet.
        for _ in 0..5 * 8 {
            on(&mut world);
        }
        assert!(!world.truth.is_idle());

        let mut lacks = world.truth.current.clone();
        for keys in [&mut lacks.keys, &mut lacks.keys_by, &mut lacks.rest_by] {
            keys.retain(|key| *key != old);
        }
        world.truth.serve(1, lacks);
        world.ready = None;
        world.look_to_the_end();
        assert_eq!(world.read_zone().ready, None, "{}", world.story());
        world.say(RolloverWord::Cancel { again: true });
        // A notice that comes too early shows here as a refused chain.
        let early = (0..2 * 8).filter(|_| on(&mut world)).count();
        assert_eq!(early, 0, "{}", world.story());
        let current = world.truth.current.clone();
        world.truth.serve(1, current);
        let healed = world.truth.now;
        while !on(&mut world) {
            assert!(world.truth.now < healed + 9 * DAY, "{}", world.story());
        }
        assert!(world.truth.now >= healed + 7 * DAY, "{}", world.story());
        while !world.truth.is_idle() {
            on(&mut world);
            assert!(world.truth.now < healed + 20 * DAY, "{}", world.story());
        }
        assert_eq!(world.truth.parents[0].names, [(old, DIGEST)]);
        world.pass(12 * DAY);
        world.passes();
    }
}

/// The parent shows the old DS again, with a larger TTL. The process dies at each point of that look in turn.
/// The store then has the wait begun again with the new TTL, or neither of the two.
/// Breaks: the TTL is a write before the one of the row. It is a write after it. An old DS is stored after
/// the last reply.
#[test]
fn a_crash_at_an_old_ds_leaves_both_or_none() {
    let mut world = World::ready_for(KeyRole::Csk, 1, 1, 0);
    world.begin(KeyRole::Csk, &[0]);
    let (old, new) = world.both().unwrap();
    let mut ttl = DAY;
    let mut deaths = 0;
    for points in 0.. {
        world.truth.serve_ds(0, &[(new, DIGEST)]);
        for _ in 0..3 {
            world.pass(TRUE_HOUR);
            world.look_to_the_end();
        }
        let state = |world: &World| {
            let zone = world.read_zone();
            let row = zone.waits.iter().find(|row| row.kind == WaitKind::Ds);
            (row.unwrap().proved_ms > 0, zone.ds_ttl.largest)
        };
        let before = state(&world);
        assert!(before.0, "{points}: {}", world.story());
        ttl += TRUE_HOUR;
        world.truth.change_ttl(0, ttl);
        world.truth.serve_ds(0, &[(old, DIGEST), (new, DIGEST)]);
        world.pass(TRUE_HOUR);
        world.running().process.cut.after(points);
        let ended = world.look(&[0]);
        let after = (false, Some(seconds(ttl)));
        if ended != Ended::Cut {
            assert_eq!(state(&world), after, "{points}: {}", world.story());
            break;
        }
        deaths += 1;
        world.restart(false, 0);
        let found = state(&world);
        assert!(
            [before, after].contains(&found),
            "{points}: {found:?}\n{}",
            world.story()
        );
        world.look_to_the_end();
    }
    assert!(deaths > 4, "{deaths}");
}
