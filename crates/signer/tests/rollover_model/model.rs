//! A zone in a rollover, as the outside world sees it: its servers, its parent, the person who
//! changes the DS, and every item that a cache can still hold.
//!
//! The model keeps the true time, which the steps never see. It takes no sample of the caches: each
//! DS set, each DNSKEY set and each record that a cache can have at one moment is tried with each
//! other one, so one run finds the worst cache by itself.

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{DigestType, Dnskey, Ds, RData, Serial};
use signer::{
    ClockSays, DsSet, JudgedRollover, KeyFile, KeyMode, KeyRole, KeysSeen, Lengths, NewKeyOrigin,
    NextStep, Notice, ParentSeen, ParentServerSeen, RolloverChoice, RolloverFacts, RolloverGoal,
    RolloverStage, RolloverState, RolloverStatement, SeenServers, SigningAlgorithm, SoaSeen,
    StatedFact, StepIdentity, StoredKey, WaitKind, Waited, Word, ZoneAnswers, judge_rollover,
    start_rollover,
};
use zone::sign::{Covered, ZoneKey as _};

use crate::support::{apex, ed25519, stored};

/// The true time, in minutes.
pub type Minutes = u64;
pub const HOUR: Minutes = 60;
pub const DAY: Minutes = 24 * HOUR;
/// How long a resolver serves a record after its TTL.
const STALE: Minutes = 3 * DAY;
/// The TTL of the records of the zone, the largest that a signed zone takes.
const RECORD_TTL: Minutes = 4 * DAY;

/// A key is the number that `support::ed25519` makes it from.
pub type Key = u32;

const ALGORITHM: SigningAlgorithm = SigningAlgorithm::Ed25519;

pub fn made(role: KeyRole, state: RolloverState, key: Key) -> StoredKey {
    stored(ALGORITHM, role, state, &ed25519(key))
}

/// What one version of the zone holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    pub serial: u32,
    pub keys: Vec<Key>,
    pub keys_by: Vec<Key>,
    pub rest_by: Vec<Key>,
}

/// One server of the zone.
#[derive(Debug, Clone)]
pub struct Server {
    pub serves: Content,
    /// A second copy that answers in turn with the first one.
    pub second: Option<Content>,
    /// It answers no look, but it answers clients.
    pub is_silent: bool,
    /// It is not in the list of this look, and the look knows that the list is not whole.
    pub is_unknown: bool,
    /// It left the delegation, so no look asks it, and a cache still can.
    pub has_left: bool,
    /// The look never meets the second copy.
    pub hides_second: bool,
    /// It takes no version of this node.
    pub is_odd: bool,
    /// The versions on their way, each with its time.
    coming: Vec<(Minutes, Content)>,
}

/// The key that the digest of a DS really fits, and the type of the digest. The server sees the key
/// tag alone where it cannot read the type.
pub type DsOf = (Key, DigestType);

/// One server of the parent.
#[derive(Debug, Clone)]
pub struct Parent {
    pub names: Vec<DsOf>,
    pub ttl: Minutes,
    pub is_silent: bool,
    /// No look asks it, and nobody knows.
    pub is_unmet: bool,
    coming: Vec<(Minutes, Vec<DsOf>)>,
}

/// Something that a cache holds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Ds(Vec<DsOf>),
    /// The keys, and those that signed them.
    Keys(Vec<Key>, Vec<Key>),
    /// The keys that signed a record.
    Record(Vec<Key>),
}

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
    pub now: Minutes,
    pub servers: Vec<Server>,
    pub parents: Vec<Parent>,
    pub file: Option<KeyFile>,
    pub brought: Option<u32>,
    pub goal: Option<RolloverGoal>,
    pub stated: Vec<RolloverStatement>,
    pub largest_ttl: Option<Minutes>,
    pub fault: Fault,
    /// How much of each interval the clock proves, of 1000.
    pub proves: Minutes,
    pub clock: ClockSays,
    /// What the wall clock moved by at the last boot.
    pub stepped: Minutes,
    /// Whether a validator that reads SM3 is one of those that ask.
    pub reads_sm3: bool,
    /// How much longer a resolver behind another one keeps a stale DS.
    pub reuse: Minutes,
    /// The version that this node publishes.
    pub current: Content,
    /// Each step that told the person of a DS.
    pub notices: usize,
    serial: u32,
    rows: BTreeMap<u8, Row>,
    retired: Vec<(Minutes, Item)>,
    /// What the model itself knows of each wait: the true time that every server was right for.
    truth: BTreeMap<u8, (Minutes, Option<Minutes>)>,
    /// What a person stated for the step and the goal of now.
    facts: Vec<StatedFact>,
    /// The new key, where the parent named it before the server asked. A set that it did not sign can
    /// fail then, for as long as a cache has one.
    pub early: Option<Key>,
    /// What the last check found good.
    checked: Vec<Item>,
    pub failures: Vec<String>,
    pub events: Vec<String>,
    pub steps: usize,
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

fn at(net: u8, number: usize) -> SocketAddr {
    SocketAddr::from(([192, 0, net, u8::try_from(number + 1).unwrap()], 53))
}

/// The DNSKEY of a key, which each look needs many times.
fn dnskey(role: KeyRole, key: Key) -> Dnskey<'static> {
    thread_local! {
        static MADE: RefCell<HashMap<(bool, Key), Dnskey<'static>>> = RefCell::default();
    }
    let is_zsk = role == KeyRole::Zsk;
    MADE.with_borrow_mut(|all| {
        let new = || {
            made(role, RolloverState::Active, key)
                .key()
                .dnskey()
                .clone()
        };
        all.entry((is_zsk, key)).or_insert_with(new).clone()
    })
}

/// Two keys with one key tag. Nobody who cannot read a digest can tell whose DS it is.
pub const TWINS: [Key; 2] = [83, 272];

/// The number of a key of the model.
fn number(key: &StoredKey) -> Key {
    thread_local! {
        static NUMBERS: HashMap<Vec<u8>, Key> = (0..64)
            .chain(TWINS)
            .map(|key| (dnskey(KeyRole::Csk, key).public_key().to_vec(), key))
            .collect();
    }
    NUMBERS.with(|all| all[key.key().dnskey().public_key()])
}

impl World {
    /// A zone with `keys`, on `servers` servers of its own and `parents` servers of the parent. The
    /// parent names the first key.
    pub fn new(mode: KeyMode, keys: &[(KeyRole, Key)], servers: usize, parents: usize) -> Self {
        let list = (keys.iter())
            .map(|(role, key)| made(*role, RolloverState::Active, *key))
            .collect();
        let file = KeyFile::new(1, &apex("example.org."), ALGORITHM, mode, list).unwrap();
        let mut world = Self {
            now: 0,
            servers: Vec::new(),
            parents: vec![
                Parent {
                    names: vec![(keys[0].1, DigestType::SHA256)],
                    ttl: DAY,
                    is_silent: false,
                    is_unmet: false,
                    coming: Vec::new(),
                };
                parents
            ],
            file: None,
            brought: None,
            goal: None,
            stated: Vec::new(),
            largest_ttl: None,
            fault: Fault::None,
            proves: 1000,
            clock: ClockSays::MayEnd,
            stepped: 0,
            reads_sm3: false,
            reuse: 0,
            current: Content {
                serial: 0,
                keys: vec![],
                keys_by: vec![],
                rest_by: vec![],
            },
            notices: 0,
            serial: 100,
            rows: BTreeMap::new(),
            retired: Vec::new(),
            truth: BTreeMap::new(),
            facts: Vec::new(),
            early: None,
            checked: Vec::new(),
            failures: Vec::new(),
            events: Vec::new(),
            steps: 0,
        };
        let serves = world.signed(&file);
        world.current = serves.clone();
        world.file = Some(file);
        world.servers = vec![
            Server {
                serves,
                second: None,
                is_silent: false,
                is_unknown: false,
                has_left: false,
                hides_second: false,
                is_odd: false,
                coming: Vec::new(),
            };
            servers
        ];
        world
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

    /// The version that `file` signs now, with the next serial.
    fn signed(&mut self, file: &KeyFile) -> Content {
        self.serial += 1;
        let of = |which: &dyn Fn(&StoredKey) -> bool| {
            file.keys()
                .iter()
                .filter(|key| which(key))
                .map(number)
                .collect::<Vec<_>>()
        };
        Content {
            serial: self.serial,
            keys: of(&|_| true),
            keys_by: of(&|key| key.signs(Covered::Keys)),
            rest_by: of(&|key| key.signs(Covered::Rest)),
        }
    }

    fn file(&self) -> &KeyFile {
        self.file.as_ref().unwrap()
    }

    pub fn note(&mut self, event: impl std::fmt::Display) {
        let days = self.now as f64 / DAY as f64;
        self.events.push(format!("day {days:.2}: {event}"));
    }

    /// Publish what the file signs now. Server `n` has it after `delays[n]`, the last one for each
    /// server past the end.
    pub fn publish(&mut self, delays: &[Minutes]) -> Content {
        let file = self.file.take().unwrap();
        let content = self.signed(&file);
        self.file = Some(file);
        self.note(format_args!("publishes {content:?}"));
        for (number, server) in self.servers.iter_mut().enumerate() {
            let delay = delays.get(number).or(delays.last()).unwrap();
            server.coming.push((self.now + delay, content.clone()));
        }
        self.current = content.clone();
        self.arrive();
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

    /// The model starts its own record again.
    fn forget(&mut self) {
        self.truth.clear();
        self.facts.clear();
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

    /// The parent names `names`. Server `n` has it after `delays[n]`.
    pub fn delegate(&mut self, names: &[DsOf], delays: &[Minutes]) {
        self.note(format_args!("the parent gets {names:?}"));
        for (number, parent) in self.parents.iter_mut().enumerate() {
            let delay = delays.get(number).or(delays.last()).unwrap();
            parent.coming.push((self.now + delay, names.to_vec()));
        }
        self.arrive();
    }

    /// A server of the zone serves another content from now on, also an older one.
    pub fn serve(&mut self, server: usize, content: Content) {
        self.note(format_args!("server {server} has {content:?}"));
        let old = std::mem::replace(&mut self.servers[server].serves, content);
        self.retire(&old);
        self.check();
    }

    /// One server of the parent names `names` from now on.
    pub fn serve_ds(&mut self, parent: usize, names: &[DsOf]) {
        self.note(format_args!("server {parent} of the parent has {names:?}"));
        let until = self.now + self.parents[parent].ttl + STALE + self.reuse;
        let old = std::mem::replace(&mut self.parents[parent].names, names.to_vec());
        self.retired.push((until, Item::Ds(old)));
        self.check();
    }

    fn retire(&mut self, content: &Content) {
        let from = self.now + STALE;
        self.retired
            .extend(items(content).map(|(ttl, item)| (from + ttl, item)));
    }

    /// The host starts again. `stepped`: what its wall clock moved by.
    pub fn boot(&mut self, stepped: Minutes) {
        self.note(format_args!("boots, and the wall clock moves by {stepped}"));
        self.stepped = stepped;
        if self.fault != Fault::CountsBoots {
            self.rows.values_mut().for_each(|row| row.last = None);
        }
        self.truth.values_mut().for_each(|(_, last)| *last = None);
    }

    /// A restore: it voids each wait, the goal and what a person stated.
    pub fn restore(&mut self) {
        self.note("restores");
        self.rows.clear();
        self.goal = None;
        self.stated.clear();
        self.forget();
    }

    /// Let everything come in that is due, and keep what it replaces for the caches.
    fn arrive(&mut self) {
        let (now, reuse) = (self.now, self.reuse);
        let mut retired = Vec::new();
        for server in &mut self.servers {
            server.coming.sort_by_key(|(at, _)| *at);
            while server.coming.first().is_some_and(|(at, _)| *at <= now) {
                let (_, content) = server.coming.remove(0);
                // A server never takes an older version of this node.
                if !server.is_odd && content.serial >= server.serves.serial {
                    let old = std::mem::replace(&mut server.serves, content);
                    retired.extend(items(&old).map(|(ttl, item)| (now + ttl + STALE, item)));
                }
            }
        }
        for parent in &mut self.parents {
            parent.coming.sort_by_key(|(at, _)| *at);
            while parent.coming.first().is_some_and(|(at, _)| *at <= now) {
                let (_, names) = parent.coming.remove(0);
                let old = Item::Ds(std::mem::replace(&mut parent.names, names));
                retired.push((now + parent.ttl + STALE + reuse, old));
            }
        }
        self.retired.extend(retired);
        self.check();
    }

    /// The second copy of a server goes.
    pub fn drop_second(&mut self, server: usize) {
        if let Some(old) = self.servers[server].second.take() {
            self.retire(&old);
        }
    }

    /// The server of the parent gives another TTL. What it gave before stays in the caches.
    pub fn change_ttl(&mut self, parent: usize, ttl: Minutes) {
        let parent = &mut self.parents[parent];
        let old = Item::Ds(parent.names.clone());
        self.retired
            .push((self.now + parent.ttl + STALE + self.reuse, old));
        parent.ttl = ttl;
    }

    /// Whether each validator accepts what each cache can hold now.
    fn check(&mut self) {
        let now = self.now;
        self.retired.retain(|(until, _)| *until > now);
        let mut items: Vec<Item> = self.retired.iter().map(|(_, item)| item.clone()).collect();
        for server in &self.servers {
            items.extend(self::items(&server.serves).map(|(_, item)| item));
            items.extend(
                server
                    .second
                    .iter()
                    .flat_map(self::items)
                    .map(|(_, item)| item),
            );
        }
        items.extend(
            self.parents
                .iter()
                .map(|parent| Item::Ds(parent.names.clone())),
        );
        let mut unique: Vec<Item> = Vec::new();
        for item in items {
            if !unique.contains(&item) {
                unique.push(item);
            }
        }
        let is_late = |key| {
            let mut sets = unique.iter();
            sets.any(|item| matches!(item, Item::Keys(_, by) if !by.contains(&key)))
        };
        if self.checked == unique || self.early.is_some_and(is_late) {
            return;
        }
        for ds in &unique {
            let Item::Ds(ds) = ds else { continue };
            for set in &unique {
                let Item::Keys(keys, keys_by) = set else {
                    continue;
                };
                for record in &unique {
                    let Item::Record(by) = record else { continue };
                    if let Some(validator) = refuses(self.reads_sm3, ds, keys, keys_by, by) {
                        let days = self.now as f64 / DAY as f64;
                        self.failures.push(format!(
                            "day {days:.2}: {validator} refuses DS {ds:?}, keys {keys:?} by \
                             {keys_by:?}, record by {by:?}"
                        ));
                        return;
                    }
                }
            }
        }
        self.checked = unique;
    }

    /// Let the time pass with no look.
    pub fn pass(&mut self, minutes: Minutes) {
        let end = self.now + minutes;
        loop {
            let servers = self.servers.iter().flat_map(|server| server.coming.first());
            let parents = self.parents.iter().flat_map(|parent| parent.coming.first());
            let next = (servers.map(|(at, _)| *at))
                .chain(parents.map(|(at, _)| *at))
                .min();
            match next.filter(|at| *at <= end) {
                Some(at) => self.now = at.max(self.now),
                None => break,
            }
            self.arrive();
        }
        self.now = end;
        self.check();
    }

    fn answers(&self, server: &Server) -> ZoneAnswers {
        if server.is_silent {
            return ZoneAnswers::default();
        }
        let of = |keys: &[Key], role: &dyn Fn(Key) -> KeyRole| {
            keys.iter()
                .map(|key| dnskey(role(*key), *key))
                .collect::<Vec<_>>()
        };
        // The flags of a ZSK are other ones, and the file knows which key is one.
        let role = |key: Key| {
            let mut keys = self.file().keys().iter();
            let found = keys
                .find(|one| number(one) == key)
                .map(|one| one.key().role());
            found.unwrap_or(match self.file().mode() {
                KeyMode::Csk => KeyRole::Csk,
                KeyMode::KskZsk if self.servers[0].serves.rest_by.contains(&key) => KeyRole::Zsk,
                KeyMode::KskZsk => KeyRole::Ksk,
            })
        };
        let first = &server.serves;
        let second = (server.second.as_ref())
            .filter(|_| !server.hides_second)
            .unwrap_or(first);
        ZoneAnswers {
            keys: Some(KeysSeen {
                keys: of(&first.keys, &role),
                signed_by: of(&first.keys_by, &role),
            }),
            denial_signed_by: Some(of(&first.rest_by, &role)),
            soa: [first, second].map(|copy| {
                Some(SoaSeen {
                    serial: Serial::new(copy.serial),
                    signed_by: of(&copy.rest_by, &role),
                })
            }),
        }
    }

    fn zone(&self) -> SeenServers<ZoneAnswers> {
        let listed = (self.servers.iter().enumerate())
            .filter(|(_, server)| !server.is_unknown && !server.has_left);
        SeenServers {
            whole: self.servers.iter().all(|server| !server.is_unknown),
            servers: listed
                .map(|(number, one)| (at(2, number), self.answers(one)))
                .collect(),
        }
    }

    fn parent(&mut self) -> ParentSeen {
        for parent in &self.parents {
            if !parent.is_silent && !parent.is_unmet && !parent.names.is_empty() {
                self.largest_ttl = self.largest_ttl.max(Some(parent.ttl));
            }
        }
        let met = (self.parents.iter().enumerate()).filter(|(_, parent)| !parent.is_unmet);
        let servers = met.map(|(number, parent)| {
            let seen = if parent.is_silent {
                ParentServerSeen::Silent
            } else {
                let set = parent.names.iter().map(|of| ds(*of)).collect();
                DsSet::new(set).map_or(ParentServerSeen::Absent, ParentServerSeen::Names)
            };
            (at(0, number), seen)
        });
        ParentSeen {
            now: SeenServers {
                whole: true,
                servers: servers.collect(),
            },
            largest_ttl: self.largest_ttl.map(|ttl| u32::try_from(ttl * 60).unwrap()),
        }
    }

    fn judge(&mut self) -> JudgedRollover {
        let (zone, parent) = (self.zone(), self.parent());
        judge_rollover(&RolloverFacts {
            file: self.file(),
            brought: self.brought.map(Serial::new),
            goal: self.goal,
            zone: &zone,
            parent: &parent,
            stated: &self.stated,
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

    fn own_stage(&self) -> RolloverStage {
        let mut keys = self.file().keys().iter();
        let moved = keys.find(|key| key.state() != RolloverState::Active);
        match moved.map(|key| (key.key().role(), key.state())) {
            None => RolloverStage::Idle,
            Some((KeyRole::Zsk, RolloverState::Incoming)) => RolloverStage::ZskPublished,
            Some((KeyRole::Zsk, _)) => RolloverStage::ZskReplaced,
            Some((KeyRole::Ksk, _)) => RolloverStage::KskDoubled,
            Some((KeyRole::Csk, _)) => RolloverStage::CskDoubled,
        }
    }

    /// What each wait of now is for, `None` while the step is not settled.
    fn own_identity(&self) -> Option<StepIdentity> {
        Some(StepIdentity {
            file: self.file().identity(),
            brought: Serial::new(self.brought?),
            goal: self.goal,
        })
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
            facts.push(StatedFact::ParentNamesStayingKeyAlone);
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
        let mut waited = Vec::new();
        for need in judged.needs() {
            let (about, length) = (need.about(), need.length());
            let row = self.rows.entry(index(need.kind())).or_insert(Row {
                about,
                length,
                proved: 0,
                last: None,
                any_last: self.now,
            });
            if row.about != about && self.fault != Fault::KeepsTheWaits {
                *row = Row {
                    about,
                    length,
                    proved: 0,
                    last: None,
                    any_last: self.now,
                };
            }
            row.length = length;
            let from = match self.fault {
                Fault::CountsSilence if need.word() != Word::OldAgain => Some(row.any_last),
                _ => row.last,
            };
            row.any_last = self.now;
            match need.word() {
                Word::Confirms => {
                    let passed = from.map_or(0, |from| self.now - from);
                    let moved = match self.fault {
                        Fault::CountsBoots if from.is_some() => self.stepped,
                        _ => 0,
                    };
                    row.proved += passed * self.proves / 1000 + moved;
                    row.last = Some(self.now);
                }
                Word::Silent => {
                    if self.fault == Fault::CountsSilence {
                        row.proved += from.map_or(0, |from| self.now - from);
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

    /// Keep the true time of each fact, with no word of the code.
    fn look_at_the_truth(&mut self) {
        let Some((leaving, staying)) = self.moving() else {
            return;
        };
        let wanted = {
            let file = self.file.take().unwrap();
            let serial = self.serial;
            let content = self.signed(&file);
            (self.serial, self.file) = (serial, Some(file));
            content
        };
        let brought = self.brought.unwrap_or(u32::MAX);
        let stated = |address| self.facts.contains(&StatedFact::ServerIsCurrent(address));
        let servers = |right: &dyn Fn(&Content) -> bool| {
            let mut all = Some(true);
            for (number, server) in self.servers.iter().enumerate() {
                if server.has_left || server.hides_second {
                    continue;
                }
                let copies = std::iter::once(&server.serves).chain(&server.second);
                let is_right = copies
                    .into_iter()
                    .all(|one| one.serial >= brought && right(one));
                let is_seen = !server.is_silent && !server.is_unknown;
                match (is_right, is_seen || stated(at(2, number))) {
                    (false, _) => return Some(false),
                    (true, false) => all = None,
                    (true, true) => {}
                }
            }
            all
        };
        let dnskey = servers(&|one| one.keys == wanted.keys && one.keys_by == wanted.keys_by);
        let signature = servers(&|one| one.rest_by == wanted.rest_by);
        let parent_is_stated = (self.facts).contains(&StatedFact::ParentNamesStayingKeyAlone);
        let mut ds = Some(true);
        for parent in self.parents.iter().filter(|parent| !parent.is_unmet) {
            let names = |key| parent.names.iter().any(|(of, _)| *of == key);
            if names(leaving) || (!parent.names.is_empty() && !names(staying)) {
                ds = Some(false);
                break;
            }
            if parent.is_silent && !parent_is_stated {
                ds = None;
            }
        }
        for (kind, holds) in [(0, dnskey), (1, signature), (2, ds)] {
            let (sum, last) = self.truth.entry(kind).or_insert((0, None));
            match holds {
                Some(true) => {
                    *sum += last.map_or(0, |last| self.now - last);
                    *last = Some(self.now);
                }
                Some(false) => (*sum, *last) = (0, None),
                None => *last = None,
            }
        }
    }

    /// Whether no rollover runs, by the key file alone.
    pub fn is_idle(&self) -> bool {
        self.moving().is_none()
    }

    /// The key that leaves and the one that stays.
    fn moving(&self) -> Option<(Key, Key)> {
        let keys = self.file().keys();
        let moved = keys
            .iter()
            .find(|key| key.state() != RolloverState::Active)?;
        let role = moved.key().role();
        let active = (keys.iter())
            .find(|key| key.key().role() == role && key.state() == RolloverState::Active)?;
        let is_new = moved.state() == RolloverState::Incoming;
        let is_cancel = (self.goal).is_some_and(|goal| goal.choice == RolloverChoice::Cancel);
        Some(match is_new && !is_cancel {
            true => (number(active), number(moved)),
            false => (number(moved), number(active)),
        })
    }

    /// The waits that each stage needs for the goal, in minutes. They stand here a second time on
    /// purpose.
    fn asked_for(&self, stage: RolloverStage) -> Vec<(u8, Minutes)> {
        let is_cancel = (self.goal).is_some_and(|goal| goal.choice == RolloverChoice::Cancel);
        let dnskey = (0, 3 * DAY + HOUR);
        let signature = (1, 7 * DAY);
        let ds = (2, (7 * DAY).max(self.largest_ttl.unwrap_or(0) + STALE));
        match (stage, is_cancel) {
            (RolloverStage::Idle, _) | (RolloverStage::ZskPublished, true) => vec![],
            (RolloverStage::ZskPublished, false) => vec![dnskey],
            (RolloverStage::ZskReplaced, _) => vec![signature],
            (RolloverStage::KskDoubled | RolloverStage::CskDoubled, true) => vec![ds],
            (RolloverStage::KskDoubled, false) => vec![dnskey, ds],
            (RolloverStage::CskDoubled, false) => vec![dnskey, signature, ds],
        }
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
        let stage = self.own_stage();
        for (kind, length) in self.asked_for(stage) {
            let (sum, last) = self.truth.get(&kind).copied().unwrap_or_default();
            if sum < length || last != Some(self.now) {
                let event =
                    format!("{stage:?} ends with {sum} true minutes of {length} for {kind}");
                self.note(&event);
                self.failures.push(event);
            }
        }
        let file = self.file.take().unwrap();
        let revision = file.revision() + 1;
        self.file = Some(step.clone().apply(file, revision).unwrap());
        self.steps += 1;
        self.note(format_args!("{stage:?} ends"));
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
            self.pass(HOUR.min(end - self.now));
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
            self.pass(HOUR.min(end - self.now));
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
            names.retain(|of| ds(*of) != *gone);
            after.push(names.clone());
        }
        after
    }

    /// What the parent names after `notice`, with the DS that it adds as the last one.
    pub fn wanted_ds(&self, notice: &Notice) -> Vec<DsOf> {
        let now = self.parents[0].names.clone();
        self.edits(notice).pop().unwrap_or(now)
    }

    /// The model has no failure, or it prints what happened.
    pub fn passes(&self) {
        assert!(
            self.failures.is_empty(),
            "{}\n{}",
            self.failures.join("\n"),
            self.events.join("\n")
        );
    }

    /// The first chain that a validator refuses is `wanted`. If there is none, the model is blind to
    /// this fault, and with another one the run shows another fault than it says.
    pub fn refuses(&self, wanted: &str) {
        let first = self.failures.iter().find(|one| one.contains(" refuses "));
        assert!(
            first.is_some_and(|first| first.contains(wanted)),
            "not {wanted}:\n{}\n{}",
            self.failures.join("\n"),
            self.events.join("\n")
        );
    }
}

fn items(content: &Content) -> impl Iterator<Item = (Minutes, Item)> + use<> {
    let keys = Item::Keys(content.keys.clone(), content.keys_by.clone());
    [
        (HOUR, keys),
        (RECORD_TTL, Item::Record(content.rest_by.clone())),
    ]
    .into_iter()
}

/// The DS data of a key. Nobody here computes a digest of SM3, so its octets say nothing.
pub fn ds(of: DsOf) -> Ds<'static> {
    thread_local! {
        static MADE: RefCell<HashMap<DsOf, Ds<'static>>> = RefCell::default();
    }
    MADE.with_borrow_mut(|all| all.entry(of).or_insert_with(|| new_ds(of)).clone())
}

fn new_ds((key, digest): DsOf) -> Ds<'static> {
    let public = dnskey(KeyRole::Csk, key);
    let mut input = Vec::new();
    apex("example.org.").write_canonical(&mut input);
    let (tag, algorithm) = (public.key_tag(), public.algorithm());
    RData::Dnskey(public).write_canonical(&mut input).unwrap();
    let hash = match digest {
        DigestType::SHA1 => &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        DigestType::SHA384 => &ring::digest::SHA384,
        _ => &ring::digest::SHA256,
    };
    let octets = ring::digest::digest(hash, &input).as_ref().to_vec();
    Ds::new(tag, algorithm, digest, octets)
}

/// The validator that refuses a record with this chain.
fn refuses(
    reads_sm3: bool,
    ds: &[DsOf],
    keys: &[Key],
    keys_by: &[Key],
    by: &[Key],
) -> Option<&'static str> {
    // How strong a type is, `None` for one above `most`, which the validator does not read.
    let strength = |digest: DigestType, most: u8| {
        let strength = match digest {
            DigestType::SHA1 => 1,
            DigestType::SHA256 => 2,
            DigestType::SHA384 => 3,
            _ => 4,
        };
        (strength <= most).then_some(strength)
    };
    let accepts = |most: u8, takes: &dyn Fn(u8, u8) -> bool| {
        let read = |digest| strength(digest, most);
        let Some(strongest) = ds.iter().filter_map(|(_, digest)| read(*digest)).max() else {
            // No DS that it reads, so the zone counts as unsigned.
            return true;
        };
        let is_known = ds.iter().any(|(key, digest)| {
            read(*digest).is_some_and(|strength| takes(strength, strongest))
                && keys.contains(key)
                && keys_by.contains(key)
        });
        is_known && by.iter().any(|key| keys.contains(key))
    };
    if !accepts(3, &|_, _| true) {
        Some("a validator that takes each DS")
    } else if !accepts(3, &|one, strongest| one > 1 || strongest == 1) {
        Some("a validator that leaves SHA-1 out")
    } else if !accepts(3, &|one, strongest| one == strongest) {
        Some("a validator that takes the strongest type alone")
    } else if !accepts(2, &|one, strongest| one == strongest) {
        Some("a validator that does not read SHA-384")
    } else if reads_sm3 && !accepts(4, &|one, strongest| one == strongest) {
        Some("a validator that reads SM3")
    } else {
        None
    }
}
