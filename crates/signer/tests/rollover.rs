//! The steps of a rollover and its cancel, one look at a time.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{DigestType, Ds, RData, Serial};
use signer::KeyRole::{Csk, Ksk, Zsk};
use signer::RolloverState::{Active, Incoming, Outgoing};
use signer::{
    ClockSays, DsKeys, DsSet, JudgedRollover, KeyFile, KeyMode, KeyRole, KeySetError, KeysSeen,
    Lengths, Missing, NewKeyOrigin, NextStep, Notice, ParentSeen, ParentServerSeen, RolloverChoice,
    RolloverError, RolloverFacts, RolloverGoal, RolloverStage, RolloverState, RolloverStatement,
    RolloverStep, SeenServers, SigningAlgorithm, SoaSeen, StatedFact, StepIdentity, StoredKey,
    WaitKind, Waited, Word, ZoneAnswers, ZoneSeen, can_choose_goal, first_ds_key, judge_rollover,
    start_rollover,
};
use support::{apex, ed25519, ed25519_file, p256, stored};
use zone::sign::{Covered, ZoneKey as _};

const DAY: Duration = Duration::from_secs(86_400);
const N: Serial = Serial::new(20);
const FINISH: Option<RolloverGoal> = Some(RolloverGoal {
    choice: RolloverChoice::Finish,
    number: 1,
});
const CANCEL: Option<RolloverGoal> = Some(RolloverGoal {
    choice: RolloverChoice::Cancel,
    number: 2,
});

/// What the parent has, by the word of a person who looked at the DS records alone.
const BY_THE_DS_ALONE: StatedFact = StatedFact::ParentNamesStayingKeyAlone {
    names_servers: false,
};

fn at(number: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, number], 53))
}

fn zsk_published() -> KeyFile {
    ed25519_file(
        KeyMode::KskZsk,
        &[(Ksk, Active), (Zsk, Active), (Zsk, Incoming)],
    )
    .unwrap()
}

fn zsk_replaced() -> KeyFile {
    ed25519_file(
        KeyMode::KskZsk,
        &[(Ksk, Active), (Zsk, Outgoing), (Zsk, Active)],
    )
    .unwrap()
}

fn ksk() -> KeyFile {
    ed25519_file(
        KeyMode::KskZsk,
        &[(Ksk, Active), (Ksk, Incoming), (Zsk, Active)],
    )
    .unwrap()
}

fn csk() -> KeyFile {
    ed25519_file(KeyMode::Csk, &[(Csk, Active), (Csk, Incoming)]).unwrap()
}

/// Two servers, each with the version that `file` signs.
fn current(file: &KeyFile) -> SeenServers<ZoneAnswers> {
    let of = |which: &dyn Fn(&StoredKey) -> bool| {
        let keys = file.keys().iter().filter(|key| which(key));
        keys.map(|key| key.key().dnskey().clone())
            .collect::<Vec<_>>()
    };
    let rest = of(&|key| key.signs(Covered::Rest));
    let soa = Some(SoaSeen {
        serial: N,
        signed_by: rest.clone(),
    });
    let shown = ZoneAnswers {
        keys: Some(KeysSeen {
            keys: of(&|_| true),
            signed_by: of(&|key| key.signs(Covered::Keys)),
        }),
        denial_signed_by: Some(rest),
        soa: [soa.clone(), soa],
        has_spoken: true,
    };
    SeenServers {
        is_listed: true,
        is_ended: true,
        servers: vec![(at(1), shown.clone()), (at(2), shown)],
    }
}

fn ds(file: &KeyFile, number: usize) -> Ds<'static> {
    file.keys()[number].key().ds(file.apex()).unwrap()
}

/// One server of the parent with the DS of these keys, or with none. A DS was seen before.
fn parent(file: &KeyFile, keys: &[usize]) -> ParentSeen {
    let set = keys.iter().map(|number| ds(file, *number)).collect();
    let seen = DsSet::new(set).map_or(ParentServerSeen::Absent, ParentServerSeen::Names);
    ParentSeen {
        now: SeenServers {
            is_listed: true,
            is_ended: true,
            servers: vec![(at(9), seen)],
        },
        largest_ttl: Some(3600),
        is_ttl_unknown: false,
    }
}

/// What stands beside the key file at one look.
struct World {
    brought: Option<Serial>,
    goal: Option<RolloverGoal>,
    zone: ZoneSeen,
    parent: ParentSeen,
    stated: Vec<RolloverStatement>,
    ready: Option<[u8; 32]>,
    is_new_zsk_unused: bool,
}

impl World {
    /// Every server of the zone is current, and the parent names the keys `named`.
    fn good(file: &KeyFile, goal: Option<RolloverGoal>, named: &[usize]) -> Self {
        Self {
            brought: Some(N),
            goal,
            zone: ZoneSeen {
                servers: current(file),
                without_key: Vec::new(),
                not_ended: Vec::new(),
                lacks_parent_alone: false,
            },
            parent: parent(file, named),
            stated: Vec::new(),
            ready: first_ds_key(file).ok(),
            is_new_zsk_unused: true,
        }
    }

    fn judge(&self, file: &KeyFile) -> Result<JudgedRollover, RolloverError> {
        judge_rollover(&RolloverFacts {
            file,
            brought: self.brought,
            goal: self.goal,
            zone: &self.zone,
            parent: &self.parent,
            stated: &self.stated,
            ready: self.ready,
            is_new_zsk_unused: self.is_new_zsk_unused,
            lengths: Lengths::default(),
        })
    }

    /// What comes next where each wait but those of `short` has its whole time.
    fn next_but(&self, file: &KeyFile, short: &[WaitKind]) -> NextStep {
        let judged = self.judge(file).unwrap();
        let mut waited = whole(&judged);
        for one in waited.iter_mut().filter(|one| short.contains(&one.kind)) {
            one.proved -= Duration::from_nanos(1);
        }
        judged.next(&waited)
    }

    fn next(&self, file: &KeyFile) -> NextStep {
        self.next_but(file, &[])
    }
}

/// Each wait of `judged` with its whole time.
fn whole(judged: &JudgedRollover) -> Vec<Waited> {
    let whole = judged.needs().iter().map(|need| Waited {
        kind: need.kind(),
        about: need.about(),
        length: need.length(),
        proved: need.length(),
        clock: ClockSays::MayEnd,
    });
    whole.collect()
}

fn kinds(needs: &[signer::Need]) -> Vec<WaitKind> {
    needs.iter().map(signer::Need::kind).collect()
}

fn step(next: NextStep) -> RolloverStep {
    match next {
        NextStep::Step { step, .. } => step,
        other => panic!("no step: {other:?}"),
    }
}

/// The tag, the role and the state of each key.
fn keys(file: &KeyFile) -> Vec<(u16, KeyRole, RolloverState)> {
    let keys = file.keys().iter();
    keys.map(|key| (key.key().dnskey().key_tag(), key.key().role(), key.state()))
        .collect()
}

use WaitKind::{Dnskey, Signature};
const DS: WaitKind = WaitKind::Ds;

/// The keys that a case starts with, its goal, the keys that the parent names, its waits, and where
/// each key of the start is after the step, `None` where it went.
type Row = (
    fn() -> KeyFile,
    Option<RolloverGoal>,
    &'static [usize],
    &'static [(WaitKind, u32)],
    &'static [Option<RolloverState>],
);

const HOUR_AND_3_DAYS: u32 = 3 * 24 + 1;
const WEEK: u32 = 7 * 24;

const ROWS: [Row; 9] = [
    (
        zsk_published,
        FINISH,
        &[0],
        &[(Dnskey, HOUR_AND_3_DAYS)],
        &[Some(Active), Some(Outgoing), Some(Active)],
    ),
    (
        zsk_published,
        None,
        &[0],
        &[(Dnskey, HOUR_AND_3_DAYS)],
        &[Some(Active), Some(Outgoing), Some(Active)],
    ),
    (
        zsk_published,
        CANCEL,
        &[0],
        &[],
        &[Some(Active), Some(Active), None],
    ),
    (
        zsk_replaced,
        FINISH,
        &[0],
        &[(Signature, WEEK)],
        &[Some(Active), None, Some(Active)],
    ),
    (
        zsk_replaced,
        CANCEL,
        &[0],
        &[(Signature, WEEK)],
        &[Some(Active), None, Some(Active)],
    ),
    (
        ksk,
        FINISH,
        &[1],
        &[(DS, WEEK), (Dnskey, HOUR_AND_3_DAYS)],
        &[None, Some(Active), Some(Active)],
    ),
    (
        ksk,
        CANCEL,
        &[0],
        &[(DS, WEEK)],
        &[Some(Active), None, Some(Active)],
    ),
    (
        csk,
        FINISH,
        &[1],
        &[(DS, WEEK), (Dnskey, HOUR_AND_3_DAYS), (Signature, WEEK)],
        &[None, Some(Active)],
    ),
    (csk, CANCEL, &[0], &[(DS, WEEK)], &[Some(Active), None]),
];

/// Breaks: leave one wait of a row out, or drop the other key.
#[test]
fn each_stage_has_its_waits_and_its_step() {
    for (file, goal, named, waits, after) in ROWS {
        let world = World::good(&file(), goal, named);
        let judged = world.judge(&file()).unwrap();
        let needs = judged.needs().iter();
        let found: Vec<_> = needs
            .map(|need| {
                (
                    need.kind(),
                    u32::try_from(need.length().as_secs() / 3600).unwrap(),
                )
            })
            .collect();
        assert_eq!(found, waits, "{goal:?}");

        for (short, _) in waits {
            match world.next_but(&file(), &[*short]) {
                NextStep::Waits(left) => assert_eq!(kinds(&left), [*short]),
                other => panic!("{short:?}: {other:?}"),
            }
        }
        // A retired file can have the next revision, so the caller names a later one.
        let revision = file().revision() + 2;
        let done = step(world.next(&file())).apply(file(), revision).unwrap();
        let expected: Vec<_> = (keys(&file()).into_iter().zip(after))
            .filter_map(|((tag, role, _), state)| state.map(|state| (tag, role, state)))
            .collect();
        assert_eq!(keys(&done), expected, "{goal:?}");
        assert_eq!(done.revision(), revision);
    }
}

/// Breaks: leave one comparison out of `is_over`.
#[test]
fn a_wait_counts_only_where_each_field_fits() {
    let file = csk();
    let world = World::good(&file, FINISH, &[1]);
    let judged = world.judge(&file).unwrap();
    let other = csk_of(1).identity();
    let changes: [&dyn Fn(&mut Waited); 8] = [
        &|one| one.length += DAY,
        &|one| one.length -= Duration::from_secs(1),
        &|one| one.proved -= Duration::from_nanos(1),
        &|one| one.clock = ClockSays::Held,
        &|one| one.about.file = other,
        &|one| one.about.brought = Serial::new(19),
        &|one| one.about.goal = None,
        &|one| {
            one.about.goal = Some(RolloverGoal {
                choice: RolloverChoice::Finish,
                number: 0,
            })
        },
    ];
    for (number, change) in changes.iter().enumerate() {
        let mut waited = whole(&judged);
        change(&mut waited[0]);
        match judged.clone().next(&waited) {
            NextStep::Waits(left) => assert_eq!(kinds(&left), [DS], "{number}"),
            other => panic!("{number}: {other:?}"),
        }
    }
    // The signature wait has the length of the DS wait, and is no DS wait.
    let mut waited = whole(&judged);
    waited.retain(|one| one.kind != DS);
    match judged.clone().next(&waited) {
        NextStep::Waits(left) => assert_eq!(kinds(&left), [DS]),
        other => panic!("{other:?}"),
    }
    // More time than needed is enough, and a wrong value beside the right one takes nothing away.
    let mut waited = whole(&judged);
    waited[0].proved += DAY;
    waited.insert(
        0,
        Waited {
            about: StepIdentity {
                goal: None,
                ..waited[0].about
            },
            ..waited[0]
        },
    );
    assert!(matches!(judged.next(&waited), NextStep::Step { .. }));
}

/// Break: take the time that is proved for enough where this look does not confirm.
#[test]
fn a_look_that_does_not_confirm_ends_no_wait() {
    let file = csk();
    let mut world = World::good(&file, FINISH, &[1]);
    world.zone.servers.servers[1].1 = ZoneAnswers::default();
    let NextStep::Waits(left) = world.next(&file) else {
        panic!("the zone does not confirm");
    };
    assert_eq!(kinds(&left), [Dnskey, Signature]);
    assert_eq!(left[0].word(), Word::Silent);
    assert_eq!(left[0].missing(), [Missing::Silent(at(2))]);

    let about = left[0].about();
    let fact = StatedFact::ServerIsCurrent(at(2));
    world.stated = vec![RolloverStatement { about, fact }];
    assert!(matches!(world.next(&file), NextStep::Step { .. }));
    // A fact of another choice, of another version and of another server.
    let later = Some(RolloverGoal {
        choice: RolloverChoice::Finish,
        number: 3,
    });
    for stated in [
        RolloverStatement {
            about: StepIdentity {
                goal: later,
                ..about
            },
            fact,
        },
        RolloverStatement {
            about: StepIdentity {
                brought: Serial::new(19),
                ..about
            },
            fact,
        },
        RolloverStatement {
            about,
            fact: StatedFact::ServerIsCurrent(at(1)),
        },
    ] {
        world.stated = vec![stated];
        assert!(
            matches!(world.next(&file), NextStep::Waits(_)),
            "{stated:?}"
        );
    }
}

/// Break: compare the choice of a goal and not its number. Cancel, finish and cancel then bring the
/// first statement back.
#[test]
fn a_stated_ds_is_good_for_one_choice() {
    let file = ksk();
    let mut world = World::good(&file, CANCEL, &[0]);
    world.parent.now.servers[0].1 = ParentServerSeen::Silent;
    let about = world.judge(&file).unwrap().needs()[0].about();
    let fact = BY_THE_DS_ALONE;
    world.stated = vec![RolloverStatement { about, fact }];
    assert!(matches!(
        world.next(&file),
        NextStep::Step { notice: None, .. }
    ));
    world.goal = Some(RolloverGoal {
        choice: RolloverChoice::Cancel,
        number: 4,
    });
    assert!(matches!(world.next(&file), NextStep::AskPerson { .. }));
}

/// A server of the parent that this node cannot ask never confirms, so only the person can end the
/// wait. Breaks: say nothing where nobody answers, or say it before each cache can use the key.
#[test]
fn a_parent_that_nobody_can_ask_has_a_notice() {
    let silent = vec![
        (at(8), ParentServerSeen::Silent),
        (at(9), ParentServerSeen::Silent),
    ];
    for (file, servers, largest_ttl) in [
        (ksk(), silent.clone(), None),
        (ksk(), vec![], Some(3600)),
        (csk(), silent, Some(3600)),
        (csk(), vec![], None),
    ] {
        for (goal, stays) in [(FINISH, 1), (CANCEL, 0)] {
            let mut world = World::good(&file, goal, &[]);
            world.parent.now.servers = servers.clone();
            world.parent.largest_ttl = largest_ttl;
            if goal == FINISH {
                assert!(matches!(
                    world.next_but(&file, &[Dnskey]),
                    NextStep::Waits(_)
                ));
            }
            let NextStep::AskPerson { notice, waits } = world.next(&file) else {
                panic!("{goal:?}: the person hears nothing");
            };
            let wanted = Notice {
                add: Some(ds(&file, stays)),
                withdraw: vec![vec![ds(&file, 1 - stays)]],
                first: Some(ds(&file, stays)),
                look_at_types: false,
                unseen: true,
            };
            assert_eq!(notice, wanted);
            assert_eq!((kinds(&waits), waits[0].word()), (vec![DS], Word::Silent));

            let about = waits[0].about();
            let fact = BY_THE_DS_ALONE;
            world.stated = vec![RolloverStatement { about, fact }];
            assert!(matches!(
                world.next(&file),
                NextStep::Step { notice: None, .. }
            ));
        }
        // One server that answers and is right says enough.
        let mut world = World::good(&file, FINISH, &[1]);
        world
            .parent
            .now
            .servers
            .push((at(8), ParentServerSeen::Silent));
        assert!(matches!(world.next(&file), NextStep::Waits(_)));
    }
}

/// A server has "no DNSKEY set" or the set of an older copy, and a person states that it is current.
/// Break: the judgment does not read the list of these servers.
#[test]
fn a_statement_does_not_count_for_a_server_without_the_key() {
    let file = csk();
    let mut world = World::good(&file, FINISH, &[1]);
    world.zone.servers.servers[1].1 = ZoneAnswers::default();
    let about = world.judge(&file).unwrap().needs()[0].about();
    let fact = StatedFact::ServerIsCurrent(at(2));
    world.stated = vec![RolloverStatement { about, fact }];
    assert!(matches!(world.next(&file), NextStep::Step { .. }));
    world.zone.without_key = vec![at(2)];
    let NextStep::Waits(left) = world.next(&file) else {
        panic!("the server shows the old thing");
    };
    assert_eq!(kinds(&left), [Dnskey, Signature]);
    for need in &left {
        assert_eq!(need.word(), Word::OldAgain);
        assert_eq!(need.missing(), [Missing::OtherKeys(at(2))]);
    }
}

/// What a look did not judge or did not come to can hide the old thing, so both statements of a person
/// leave the wait where it is.
/// Breaks: a reply that nobody judged reads as silence. The end of a look and its list are one value.
#[test]
fn no_statement_counts_for_what_nobody_judged() {
    type Hides = fn(&mut World);
    let file = csk();
    let rows: [(&str, Hides, &[WaitKind], Word); 6] = [
        ("all is stated", |_| (), &[], Word::Confirms),
        (
            "a reply of the zone",
            |world| world.zone.servers.servers[1].1.has_spoken = true,
            &[Dnskey, Signature],
            Word::Silent,
        ),
        (
            "the look at the zone",
            |world| world.zone.servers.is_ended = false,
            &[Dnskey, Signature],
            Word::Silent,
        ),
        (
            "a reply of the parent",
            |world| world.parent.now.servers[0].1 = ParentServerSeen::Unjudged,
            &[DS],
            Word::Silent,
        ),
        (
            "the look at the parent",
            |world| world.parent.now.is_ended = false,
            &[DS],
            Word::Silent,
        ),
        (
            "too many records",
            |world| world.parent.now.servers[0].1 = ParentServerSeen::TooMany,
            &[DS],
            Word::OldAgain,
        ),
    ];
    for (case, hides, held, word) in rows {
        let mut world = World::good(&file, FINISH, &[1]);
        world.zone.servers.servers[1].1 = ZoneAnswers::default();
        world.parent.now.servers[0].1 = ParentServerSeen::Silent;
        world.parent.now.is_listed = false;
        let about = world.judge(&file).unwrap().needs()[0].about();
        let facts = [StatedFact::ServerIsCurrent(at(2)), BY_THE_DS_ALONE];
        world.stated = (facts.iter())
            .map(|&fact| RolloverStatement { about, fact })
            .collect();
        hides(&mut world);
        let left = match world.next(&file) {
            NextStep::Step { .. } => Vec::new(),
            NextStep::Waits(waits) | NextStep::AskPerson { waits, .. } => waits,
            other => panic!("{case}: {other:?}"),
        };
        assert_eq!(kinds(&left), held, "{case}");
        assert!(
            left.iter().all(|need| need.word() == word),
            "{case}: {left:?}"
        );
    }
}

/// A zone that no parent names, such as one of local use: the look ended, and it has no server of a
/// parent. Only the person can say that no DS is there.
/// Break: such a list counts as a look that did not end.
#[test]
fn a_zone_with_no_parent_ends_with_the_word_of_a_person() {
    for (goal, short) in [
        (FINISH, true),
        (FINISH, false),
        (CANCEL, true),
        (CANCEL, false),
    ] {
        let file = csk();
        let mut world = World::good(&file, goal, &[]);
        world.parent.now.servers.clear();
        world.parent.now.is_listed = false;
        world.parent.largest_ttl = None;
        if !short {
            let about = world.judge(&file).unwrap().needs()[0].about();
            let fact = BY_THE_DS_ALONE;
            world.stated = vec![RolloverStatement { about, fact }];
        }
        let is_step = matches!(world.next(&file), NextStep::Step { .. });
        assert_eq!(is_step, !short, "{goal:?}");
    }
}

/// Nobody here reached one server of the parent, so it can name one more server of the zone. A person who
/// looked at the servers that the parent names speaks for it, in a rollover of the key that the parent
/// names, and for no other gap. A person who looked at the DS records alone does not.
/// Breaks: the statement counts for each gap of the list. It counts for a rollover of a ZSK. It counts
/// for no gap. What the person looked at is not asked.
#[test]
fn a_person_speaks_for_a_server_of_the_parent_that_nobody_reached() {
    let zsk = [zsk_published(), zsk_replaced()].map(|file| (file, None, false));
    let of_parent = [ksk(), csk()].map(|file| (file, FINISH, true));
    for (file, goal, can_be_stated) in zsk.into_iter().chain(of_parent) {
        for (is_listed, lacks_parent_alone) in [(true, false), (false, false), (false, true)] {
            // The parent names the key that stays: the KSK, or the new key of the parent.
            let mut world = World::good(&file, goal, &[usize::from(can_be_stated)]);
            world.zone.servers.is_listed = is_listed;
            world.zone.lacks_parent_alone = lacks_parent_alone;
            for names_servers in [None, Some(false), Some(true)] {
                let about = world.judge(&file).unwrap().needs()[0].about();
                let fact = names_servers
                    .map(|names_servers| StatedFact::ParentNamesStayingKeyAlone { names_servers });
                let stated = fact.map(|fact| RolloverStatement { about, fact });
                world.stated = stated.into_iter().collect();
                let is_stated = names_servers == Some(true);
                let judged = world.judge(&file).unwrap();
                let words = judged.needs().iter().filter(|need| need.kind() != DS);
                let confirms = is_listed || is_stated && can_be_stated && lacks_parent_alone;
                for need in words {
                    assert_eq!(need.word() == Word::Confirms, confirms, "{need:?}");
                }
            }
        }
    }
}

/// A server of the parent has a DS of the key that goes. Then the statement about the parent counts for none of the
/// waits, and it counts again once that DS is gone.
/// Break: the statement still speaks for the servers that the parent names.
#[test]
fn a_statement_that_the_parent_contradicts_counts_for_no_wait() {
    let file = csk();
    let mut world = World::good(&file, FINISH, &[1]);
    world.zone.servers.is_listed = false;
    world.zone.lacks_parent_alone = true;
    world
        .parent
        .now
        .servers
        .push((at(8), ParentServerSeen::Silent));
    let about = world.judge(&file).unwrap().needs()[0].about();
    let fact = StatedFact::ParentNamesStayingKeyAlone {
        names_servers: true,
    };
    world.stated = vec![RolloverStatement { about, fact }];
    let good = world.parent.now.servers[0].1.clone();
    let old = ds(&file, 0);
    let unread = Ds::new(old.key_tag(), old.algorithm(), DigestType::SM3, vec![7; 32]);
    for bad in [old, unread] {
        let set = DsSet::new(vec![ds(&file, 1), bad]).unwrap();
        world.parent.now.servers[0].1 = ParentServerSeen::Names(set);
        let judged = world.judge(&file).unwrap();
        let open = judged
            .needs()
            .iter()
            .filter(|need| need.word() != Word::Confirms);
        assert_eq!(open.count(), 3, "{judged:?}");
        assert!(!judged.parent_can_be_stated());
        world.parent.now.servers[0].1 = good.clone();
        let judged = world.judge(&file).unwrap();
        assert!(judged.parent_can_be_stated());
        assert!(matches!(world.next(&file), NextStep::Step { .. }));
    }
}

/// One server of the parent shows both DS and the other one is silent. The silent one can lack the DS of
/// the key that stays, so a person has to look before the old one goes.
/// Break: the condition goes with the DS to add.
#[test]
fn a_withdraw_names_the_ds_that_has_to_be_there_first() {
    let file = csk();
    let mut world = World::good(&file, FINISH, &[0, 1]);
    let silent = (at(8), ParentServerSeen::Silent);
    world.parent.now.servers.push(silent);
    let NextStep::AskPerson { notice, .. } = world.next(&file) else {
        panic!("the old DS is there");
    };
    let wanted = Notice {
        add: None,
        withdraw: vec![vec![ds(&file, 0)]],
        first: Some(ds(&file, 1)),
        look_at_types: false,
        unseen: false,
    };
    assert_eq!(notice, wanted);
}

/// One server of the parent shows the old DS and the new one. The other one shows the new key by
/// another digest alone. The old DS goes only after each server shows the one that the notice names, so
/// the person hears that it is not there yet.
/// Break: only a server that has something to withdraw can lack the DS.
#[test]
fn a_withdraw_adds_the_ds_that_another_server_shows_by_another_digest() {
    let file = csk();
    let mut world = World::good(&file, FINISH, &[0, 1]);
    let other = ds_of_each_type(&file, 1)
        .into_iter()
        .find(|one| *one != ds(&file, 1))
        .unwrap();
    let set = DsSet::new(vec![other]).unwrap();
    let second = (at(8), ParentServerSeen::Names(set));
    world.parent.now.servers.push(second);
    let NextStep::AskPerson { notice, .. } = world.next(&file) else {
        panic!("the old DS is there");
    };
    let wanted = Notice {
        add: Some(ds(&file, 1)),
        withdraw: vec![vec![ds(&file, 0)]],
        first: Some(ds(&file, 1)),
        look_at_types: false,
        unseen: false,
    };
    assert_eq!(notice, wanted);
}

/// A DS was seen whose TTL nobody could read, and now the parent has none.
/// Breaks: the mark does not count as a DS that was seen. It does not change the length. It hides a
/// larger TTL that is known.
#[test]
fn a_ds_with_an_unknown_ttl_makes_the_wait_longer() {
    let file = csk();
    let mut world = World::good(&file, FINISH, &[]);
    world.parent.is_ttl_unknown = true;
    for (largest_ttl, days) in [(None, 10), (Some(3600), 10), (Some(14 * 86_400), 17)] {
        world.parent.largest_ttl = largest_ttl;
        let judged = world.judge(&file).unwrap();
        assert_eq!(judged.needs()[0].kind(), DS);
        assert_eq!(judged.needs()[0].length(), days * DAY, "{largest_ttl:?}");
        let NextStep::Step { notice, .. } = world.next(&file) else {
            panic!("the parent has no DS");
        };
        let add = notice.expect("the zone had a DS").add;
        assert_eq!(add, Some(ds(&file, 1)));
    }
}

/// In a cancel, the person hears nothing until each server had the old key for the whole first wait.
/// Then the parent has either both DS, or the new one alone.
/// Breaks: the notice comes at once. It comes for another key that is ready.
#[test]
fn a_cancel_gives_no_advice_before_the_old_key_is_ready() {
    for file in [ksk(), csk()] {
        for (named, add) in [(&[0, 1][..], None), (&[1], Some(ds(&file, 0)))] {
            let mut world = World::good(&file, CANCEL, named);
            let ready = world.ready;
            for not_ready in [None, Some([7; 32])] {
                world.ready = not_ready;
                assert!(matches!(world.next(&file), NextStep::Waits(_)), "{named:?}");
            }
            world.ready = ready;
            let NextStep::AskPerson { notice, .. } = world.next(&file) else {
                panic!("the new DS is there");
            };
            assert_eq!(notice.add, add);
            assert_eq!(notice.withdraw, [[ds(&file, 1)]]);
            assert_eq!(notice.first, Some(ds(&file, 0)));
        }
        // A finish has the wait of the new key for this.
        let mut world = World::good(&file, FINISH, &[0]);
        world.ready = None;
        assert!(matches!(world.next(&file), NextStep::AskPerson { .. }));
    }
}

/// The key file of the first step can come from an archive, and another server signed with the new ZSK
/// then. So a cancel waits until no cache has such a signature.
/// Break: a cancel of a ZSK never waits.
#[test]
fn a_cancel_of_a_zsk_waits_where_the_new_key_can_have_signed() {
    let file = zsk_published();
    let mut world = World::good(&file, CANCEL, &[0]);
    world.is_new_zsk_unused = false;
    let judged = world.judge(&file).unwrap();
    assert_eq!(kinds(judged.needs()), [Signature]);
    assert_eq!(judged.needs()[0].length(), 7 * DAY);
    assert!(matches!(
        world.next_but(&file, &[Signature]),
        NextStep::Waits(_)
    ));
    let after = step(world.next(&file)).apply(zsk_published(), 9).unwrap();
    assert_eq!(keys(&after).len(), 2);
    // One server has a version that the new ZSK signed.
    let new = file.keys()[2].key().dnskey().clone();
    world.zone.servers.servers[0].1.denial_signed_by = Some(vec![new]);
    let judged = world.judge(&file).unwrap();
    assert_eq!(judged.needs()[0].word(), Word::OldAgain);
}

/// Break: judge a step that is not settled with the serial of the zone.
#[test]
fn a_step_that_is_not_settled_starts_nothing() {
    for (file, goal, named, ..) in ROWS {
        let mut world = World::good(&file(), goal, named);
        world.brought = None;
        assert!(world.judge(&file()).unwrap().needs().is_empty());
        assert_eq!(world.next(&file()), NextStep::NotSettled);
    }
}

/// After a restore the server does not guess which key the person wanted. Break: take no goal for
/// `Finish`.
#[test]
fn a_doubled_key_with_no_goal_asks_the_person() {
    for file in [ksk(), csk()] {
        for named in [&[0][..], &[1], &[]] {
            assert_eq!(
                World::good(&file, None, named).next(&file),
                NextStep::AskGoal
            );
        }
    }
    let idle = csk_of(1);
    let world = World::good(&idle, FINISH, &[0]);
    assert_eq!(world.next(&idle), NextStep::Idle);
    assert_eq!(world.judge(&idle).unwrap().stage(), RolloverStage::Idle);
}

/// A file of one CSK, the Ed25519 key `number`.
fn csk_of(number: u32) -> KeyFile {
    let key = stored(SigningAlgorithm::Ed25519, Csk, Active, &ed25519(number));
    set(KeyMode::Csk, vec![key])
}

fn set(mode: KeyMode, keys: Vec<StoredKey>) -> KeyFile {
    KeyFile::new(
        1,
        &apex("example.org."),
        SigningAlgorithm::Ed25519,
        mode,
        keys,
    )
    .unwrap()
}

/// Break: ask while a cache can have a DNSKEY set that the new key did not sign.
#[test]
fn the_person_is_asked_once_each_cache_can_use_the_key() {
    for file in [ksk(), csk()] {
        let mut world = World::good(&file, FINISH, &[0]);
        let wanted = Notice {
            add: Some(ds(&file, 1)),
            withdraw: vec![vec![ds(&file, 0)]],
            first: Some(ds(&file, 1)),
            look_at_types: false,
            unseen: false,
        };
        let NextStep::Waits(left) = world.next_but(&file, &[Dnskey]) else {
            panic!("the DS cannot change yet");
        };
        assert_eq!(kinds(&left), [DS, Dnskey]);
        let NextStep::AskPerson { notice, waits } = world.next(&file) else {
            panic!("the DS can change now");
        };
        assert_eq!(notice, wanted);
        assert_eq!(kinds(&waits), [DS]);
        assert_eq!(waits[0].word(), Word::OldAgain);

        // Both are there, so only the old one is left to do.
        world.parent = parent(&file, &[0, 1]);
        let NextStep::AskPerson { notice, .. } = world.next(&file) else {
            panic!("the old DS is there");
        };
        assert_eq!(
            notice,
            Notice {
                add: None,
                ..wanted
            }
        );

        // The old key signed each set, so a cancel asks at once.
        let back = World::good(&file, CANCEL, &[1]);
        let NextStep::AskPerson { notice, .. } = back.next(&file) else {
            panic!("the parent names the new key");
        };
        let wanted = Notice {
            add: Some(ds(&file, 0)),
            withdraw: vec![vec![ds(&file, 1)]],
            first: Some(ds(&file, 0)),
            look_at_types: false,
            unseen: false,
        };
        assert_eq!(notice, wanted);
    }
}

/// Breaks: let a missing DS hold the step, or give the step with no notice.
#[test]
fn a_parent_with_no_ds_ends_the_wait_and_tells_the_person() {
    let file = csk();
    let mut world = World::good(&file, FINISH, &[]);
    let notice = Notice {
        add: Some(ds(&file, 1)),
        withdraw: vec![],
        first: None,
        look_at_types: false,
        unseen: false,
    };
    match world.next_but(&file, &[DS]) {
        NextStep::AskPerson {
            notice: asked,
            waits,
        } => {
            assert_eq!(asked, notice);
            assert_eq!(kinds(&waits), [DS]);
            assert_eq!(waits[0].word(), Word::Confirms);
        }
        other => panic!("{other:?}"),
    }
    // The DS wait can be over before the DNSKEY wait is, so the first notice comes with the step.
    assert!(matches!(
        world.next_but(&file, &[Dnskey]),
        NextStep::Waits(_)
    ));
    match world.next(&file) {
        NextStep::Step { notice: asked, .. } => assert_eq!(asked, Some(notice)),
        other => panic!("{other:?}"),
    }
    // A zone that never had a DS needs none.
    world.parent.largest_ttl = None;
    assert!(matches!(world.next_but(&file, &[DS]), NextStep::Waits(_)));
    assert!(matches!(
        world.next(&file),
        NextStep::Step { notice: None, .. }
    ));
}

/// What the person has to do, for each set of one server. Break: name a DS that confirms.
#[test]
fn the_notice_names_what_keeps_the_parent_from_confirming() {
    let file = csk();
    let (old, new, other) = (ds(&file, 0), ds(&file, 1), ds(&csk_of(9), 0));
    let of = |ds: &Ds<'static>, digest| Ds::new(ds.key_tag(), ds.algorithm(), digest, vec![7; 48]);
    let (sha384, sm3) = (DigestType::SHA384, DigestType::SM3);
    for (set, add, withdraw) in [
        (vec![other.clone()], true, vec![]),
        (
            vec![new.clone(), of(&other, sha384)],
            false,
            vec![of(&other, sha384)],
        ),
        (vec![of(&old, sm3)], true, vec![of(&old, sm3)]),
        (vec![new.clone(), of(&old, sm3)], false, vec![of(&old, sm3)]),
        (vec![of(&new, sm3)], true, vec![]),
        (vec![old.clone(), other], true, vec![old]),
    ] {
        let mut world = World::good(&file, FINISH, &[1]);
        world.parent.now.servers[0].1 = ParentServerSeen::Names(DsSet::new(set).unwrap());
        // The same at a second server is one change.
        let second = world.parent.now.servers[0].1.clone();
        world.parent.now.servers.push((at(8), second));
        let NextStep::AskPerson { notice, .. } = world.next(&file) else {
            panic!("the parent is not right");
        };
        let add = add.then(|| new.clone());
        let first = (!withdraw.is_empty()).then(|| new.clone());
        let withdraw = withdraw.into_iter().map(|ds| vec![ds]).collect();
        let (look_at_types, unseen) = (false, false);
        assert_eq!(
            notice,
            Notice {
                add,
                withdraw,
                first,
                look_at_types,
                unseen
            }
        );
    }
}

/// A digest type that this server cannot compute goes as a whole. Here SM3 has a record of each tag, and
/// the one with the tag of the new key has a wrong digest: alone, it breaks the zone at a validator that
/// reads SM3. Another server has one more of the type. The edit comes after those of neither key.
/// Breaks: only the record of the old key goes. Only the records of one server go. The edit stands first.
#[test]
fn a_type_that_nobody_can_compute_goes_as_a_whole() {
    let file = csk();
    let (old, new) = (ds(&file, 0), ds(&file, 1));
    let sm3 = |ds: &Ds<'static>, octet| {
        let digest = vec![octet; 32];
        Ds::new(ds.key_tag(), ds.algorithm(), DigestType::SM3, digest)
    };
    let other = Ds::new(1, new.algorithm(), DigestType::SHA384, vec![7; 48]);
    let mut world = World::good(&file, FINISH, &[1]);
    let names = |set: Vec<Ds<'static>>| ParentServerSeen::Names(DsSet::new(set).unwrap());
    let first = [new.clone(), other.clone(), sm3(&old, 7), sm3(&new, 8)];
    world.parent.now.servers = vec![
        (at(8), names(first.to_vec())),
        (at(9), names(vec![new.clone(), sm3(&new, 9)])),
    ];
    let NextStep::AskPerson { notice, .. } = world.next(&file) else {
        panic!("the parent is not right");
    };
    let [one, whole] = &notice.withdraw[..] else {
        panic!("{notice:?}");
    };
    assert_eq!(*one, [other]);
    let wanted = [sm3(&old, 7), sm3(&new, 8), sm3(&new, 9)];
    assert_eq!(whole.len(), 3, "{whole:?}");
    assert!(wanted.iter().all(|ds| whole.contains(ds)), "{whole:?}");
    assert_eq!((notice.add, notice.first), (None, Some(new)));
    assert!(!notice.look_at_types);
}

/// The same type, where a server of the parent can have more of it than the look saw. The other edits stay,
/// and the person hears which DS has to be there before the type goes, also with no other edit.
/// Breaks: the edit is there all the same. A list that is not whole counts as one that is, because each
/// known server answered. The DS that has to be there first goes with the last edit.
#[test]
fn a_type_with_unknown_records_is_no_edit() {
    let file = csk();
    let (old, new) = (ds(&file, 0), ds(&file, 1));
    let sm3 = Ds::new(old.key_tag(), old.algorithm(), DigestType::SM3, vec![7; 32]);
    let names = |set: &[Ds<'static>]| ParentServerSeen::Names(DsSet::new(set.to_vec()).unwrap());
    let known = [Some(ParentServerSeen::Absent), None];
    let unknown = [
        Some(ParentServerSeen::Silent),
        Some(ParentServerSeen::Unjudged),
        Some(ParentServerSeen::TooMany),
    ];
    let cases = (known.into_iter().map(|more| (more, true, true, true)))
        .chain(unknown.into_iter().map(|more| (more, true, true, false)))
        .chain([(None, false, true, false), (None, true, false, false)]);
    for (more, is_listed, is_ended, is_known) in cases {
        for computed in [&[new.clone()][..], &[new.clone(), old.clone()]] {
            let case = format!("{more:?}, {is_listed}, {is_ended}, {computed:?}");
            let mut world = World::good(&file, FINISH, &[1]);
            let set = [computed, std::slice::from_ref(&sm3)].concat();
            let mut servers = vec![(at(8), names(&set))];
            servers.extend(more.clone().map(|more| (at(9), more)));
            world.parent.now = SeenServers {
                is_listed,
                is_ended,
                servers,
            };
            let NextStep::AskPerson { notice, .. } = world.next(&file) else {
                panic!("the parent is not right: {case}");
            };
            let goes = |ds: &Ds<'static>| notice.withdraw.contains(&vec![ds.clone()]);
            assert_eq!(goes(&sm3), is_known, "{case}");
            assert_eq!(goes(&old), computed.contains(&old), "{case}");
            assert_eq!(notice.look_at_types, !is_known, "{case}");
            assert_eq!(notice.first, Some(new.clone()), "{case}");
        }
    }
}

/// The digest types of `set` that name no key of the zone. A validator can take the strongest type
/// that it reads alone, so each of them is a zone that fails somewhere.
fn broken(set: &[Ds<'static>], good: &[Ds<'static>]) -> Vec<u8> {
    let is_named = |of: &Ds<'static>| {
        let mut same_type = set.iter().filter(|ds| ds.digest_type() == of.digest_type());
        same_type.any(|ds| good.contains(ds))
    };
    let mut types: Vec<u8> = (set.iter().filter(|ds| !is_named(ds)))
        .map(|ds| ds.digest_type().value())
        .collect();
    types.sort_unstable();
    types.dedup();
    types
}

/// A person makes each edit of a notice on its own, and a cache can take the DS set between two of
/// them. Here each set of up to 11 records gets each edit. The records stand in the order of their
/// key tags, so the third key has one below that of the old key and then one above it. Breaks:
/// withdraw in the order of the records, or leave the DS of neither key out where it would stay
/// alone in its type.
#[test]
fn no_edit_of_a_notice_breaks_a_digest_type() {
    let tag = |number| csk_of(number).keys()[0].key().dnskey().key_tag();
    for is_above in [false, true] {
        let mut others = 3..;
        let other =
            others.find(|number| tag(*number) != tag(1) && (tag(*number) > tag(1)) == is_above);
        each_edit_is_good(&csk_of(other.unwrap()));
    }
}

fn each_edit_is_good(foreign: &KeyFile) {
    let file = csk();
    let sm3 = |ds: &Ds<'static>| {
        let digest = vec![7; 32];
        Ds::new(ds.key_tag(), ds.algorithm(), DigestType::SM3, digest)
    };
    let of_key = |file: &KeyFile, number: usize| {
        let mut all = ds_of_each_type(file, number);
        all.push(sm3(&all[0]));
        all
    };
    let (old, new) = (of_key(&file, 0), of_key(&file, 1));
    let good: Vec<_> = old.iter().chain(&new).cloned().collect();
    // Without SHA-1 of the new key, so that the number of the sets stays small.
    let records: Vec<_> = (old.iter())
        .chain(&new[1..])
        .chain(&of_key(foreign, 0))
        .cloned()
        .collect();
    let keys = DsKeys::new(&file, &file.keys()[0], &file.keys()[1]).unwrap();
    let mut edits = 0;
    for chosen in 1_u32..1 << records.len() {
        let set: Vec<_> = (records.iter().enumerate())
            .filter(|(number, _)| chosen >> number & 1 == 1)
            .map(|(_, ds)| ds.clone())
            .collect();
        let seen = ParentSeen {
            now: SeenServers {
                is_listed: true,
                is_ended: true,
                servers: vec![(
                    at(9),
                    ParentServerSeen::Names(DsSet::new(set.clone()).unwrap()),
                )],
            },
            largest_ttl: Some(3600),
            is_ttl_unknown: false,
        };
        let before = broken(&set, &good);
        let mut now = set.clone();
        let Some(notice) = seen.notice(&keys, false) else {
            continue;
        };
        now.extend(notice.add);
        assert!(broken(&now, &good).iter().all(|one| before.contains(one)));
        for gone in &notice.withdraw {
            now.retain(|ds| !gone.contains(ds));
            edits += 1;
            let after = broken(&now, &good);
            assert!(
                after.iter().all(|one| before.contains(one)),
                "{set:?}\nwithout {gone:?}: {after:?}"
            );
        }
        // The edits are enough.
        let done = ParentSeen {
            now: SeenServers {
                is_listed: true,
                is_ended: true,
                servers: vec![(at(9), ParentServerSeen::Names(DsSet::new(now).unwrap()))],
            },
            ..seen
        };
        assert_eq!(done.left(&keys, false).word, Word::Confirms, "{set:?}");
    }
    assert!(edits > 1000, "{edits}");
}

/// The DS of a key with SHA-1, SHA-256 and SHA-384.
fn ds_of_each_type(file: &KeyFile, number: usize) -> Vec<Ds<'static>> {
    let public = file.keys()[number].key().dnskey().clone();
    let mut input = Vec::new();
    file.apex().write_canonical(&mut input);
    let (tag, algorithm) = (public.key_tag(), public.algorithm());
    RData::Dnskey(public).write_canonical(&mut input).unwrap();
    [
        (
            DigestType::SHA1,
            &ring::digest::SHA1_FOR_LEGACY_USE_ONLY as &'static ring::digest::Algorithm,
        ),
        (DigestType::SHA256, &ring::digest::SHA256),
        (DigestType::SHA384, &ring::digest::SHA384),
    ]
    .into_iter()
    .map(|(digest, hash)| {
        let octets = ring::digest::digest(hash, &input).as_ref().to_vec();
        Ds::new(tag, algorithm, digest, octets)
    })
    .collect()
}

/// Break: leave the DS that stays longer in a cache out of the length.
#[test]
fn the_ds_wait_has_the_largest_ttl() {
    let file = ksk();
    let mut world = World::good(&file, FINISH, &[1]);
    world.parent.largest_ttl = Some(7 * 86_400);
    let judged = world.judge(&file).unwrap();
    assert_eq!(judged.needs()[0].length(), 10 * DAY);
    // The wait was started before the larger TTL was seen.
    let mut waited = whole(&judged);
    waited[0].length = 7 * DAY;
    assert!(matches!(judged.next(&waited), NextStep::Waits(_)));
}

/// The goal can change between the judgment and the commit, and then another key goes. Break: leave
/// the goal and the keys out of `Step`.
#[test]
fn two_judgments_agree_only_where_the_goal_stood() {
    let file = csk();
    let now = |goal, named| step(World::good(&file, goal, named).next(&file));
    let first = now(FINISH, &[1]);
    assert_eq!(first, now(FINISH, &[1]));
    assert_ne!(first, now(CANCEL, &[]));
    let later = Some(RolloverGoal {
        choice: RolloverChoice::Finish,
        number: 3,
    });
    assert_ne!(first, now(later, &[1]));
}

/// Break: apply a step by the state of the keys alone.
#[test]
fn a_step_changes_the_file_that_it_was_judged_on() {
    let file = csk();
    let first = step(World::good(&file, FINISH, &[1]).next(&file));
    let done = first.clone().apply(csk(), 8).unwrap();
    assert_eq!(
        first.clone().apply(done, 9).unwrap_err(),
        RolloverError::OtherFile
    );
    assert_eq!(
        first.clone().apply(csk_of(1), 2).unwrap_err(),
        RolloverError::OtherFile
    );
    for revision in [0, csk().revision()] {
        assert_eq!(
            first.clone().apply(csk(), revision).unwrap_err(),
            RolloverError::OldRevision
        );
    }
    let past = first.apply(csk(), KeyFile::MAX_REVISION + 1);
    assert_eq!(past.unwrap_err(), RolloverError::Set(KeySetError::Revision));
}

/// The key file allows it, and the waits of a zone have no place for it. Break: judge the first of
/// the two.
#[test]
fn two_rollovers_at_once_are_refused() {
    let states = [
        (Ksk, Active),
        (Ksk, Incoming),
        (Zsk, Active),
        (Zsk, Incoming),
    ];
    let both = ed25519_file(KeyMode::KskZsk, &states).unwrap();
    let world = World::good(&both, FINISH, &[1]);
    assert_eq!(world.judge(&both).unwrap_err(), RolloverError::Two);
    assert_eq!(can_choose_goal(&both).unwrap_err(), RolloverError::Two);
}

fn made(role: KeyRole, number: u32) -> StoredKey {
    stored(SigningAlgorithm::Ed25519, role, Active, &ed25519(number))
}

/// Breaks: leave one refusal out, or keep the state that the caller gave.
#[test]
fn a_rollover_starts_with_one_new_key() {
    let split = || ed25519_file(KeyMode::KskZsk, &[(Ksk, Active), (Zsk, Active)]).unwrap();
    for (file, role, stage) in [
        (split(), Ksk, RolloverStage::KskDoubled),
        (split(), Zsk, RolloverStage::ZskPublished),
        (csk_of(1), Csk, RolloverStage::CskDoubled),
    ] {
        let before = keys(&file);
        // The active file came from an archive, and a retired one has the revision after it.
        let revision = file.revision() + 2;
        let after = start_rollover(file, made(role, 9), NewKeyOrigin::Made, revision).unwrap();
        assert_eq!(keys(&after)[..before.len()], before);
        assert_eq!(after.keys().last().unwrap().state(), Incoming);
        assert_eq!(after.revision(), revision);
        let world = World::good(&after, FINISH, &[0]);
        assert_eq!(world.judge(&after).unwrap().stage(), stage);
        let again = start_rollover(after, made(role, 10), NewKeyOrigin::Made, revision + 1);
        assert_eq!(again.unwrap_err(), RolloverError::Runs);
    }
    let other = stored(SigningAlgorithm::EcdsaP256Sha256, Csk, Active, &p256());
    for (file, key, expected) in [
        (split(), made(Csk, 9), RolloverError::OtherRole),
        (csk_of(1), made(Zsk, 9), RolloverError::OtherRole),
        (csk_of(1), other, RolloverError::OtherAlgorithm),
        (csk_of(1), made(Csk, 1), RolloverError::SameKey),
        (split(), made(Ksk, 2), RolloverError::SameKey),
    ] {
        assert_eq!(
            start_rollover(file, key, NewKeyOrigin::Imported, 2).unwrap_err(),
            expected
        );
    }
    let old = start_rollover(csk_of(1), made(Csk, 9), NewKeyOrigin::Made, 1);
    assert_eq!(old.unwrap_err(), RolloverError::OldRevision);
}

/// A rollover that begins has a revision for each of its steps. Break: ask for the one of the start
/// alone.
#[test]
fn a_rollover_starts_only_where_it_can_end() {
    const MAX: u64 = KeyFile::MAX_REVISION;
    let split = || ed25519_file(KeyMode::KskZsk, &[(Ksk, Active), (Zsk, Active)]).unwrap();
    let one = || csk_of(1);
    let cases: [(&dyn Fn() -> KeyFile, KeyRole, u64); 3] =
        [(&split, Zsk, 2), (&split, Ksk, 1), (&one, Csk, 1)];
    for (file, role, later) in cases {
        for revision in [MAX - later + 1, MAX, u64::MAX] {
            let refused = start_rollover(file(), made(role, 9), NewKeyOrigin::Made, revision);
            assert_eq!(refused.unwrap_err(), RolloverError::NoRevisionLeft);
        }
        let start = start_rollover(file(), made(role, 9), NewKeyOrigin::Made, MAX - later);
        let mut file = start.unwrap();
        for revision in MAX - later + 1..=MAX {
            let named = usize::from(role == Csk) + 2 * usize::from(role == Ksk);
            file = step(World::good(&file, FINISH, &[named]).next(&file))
                .apply(file, revision)
                .unwrap();
        }
        assert!(file.keys().iter().all(|key| key.state() == Active));
    }
    // A retired file can have taken the revision between, and then the old ZSK could never go.
    let replace = step(World::good(&zsk_published(), FINISH, &[0]).next(&zsk_published()));
    let refused = replace.apply(zsk_published(), MAX);
    assert_eq!(refused.unwrap_err(), RolloverError::NoRevisionLeft);
}

/// Break: refuse an imported key for its tag, or take a made one with it.
#[test]
fn a_made_key_has_a_tag_of_its_own() {
    let mut seen = HashMap::new();
    let (first, second) = (1..)
        .find_map(|number| {
            let tag = csk_of(number).keys()[0].key().dnskey().key_tag();
            seen.insert(tag, number).map(|before| (before, number))
        })
        .unwrap();
    let made_one = start_rollover(csk_of(first), made(Csk, second), NewKeyOrigin::Made, 2);
    assert_eq!(made_one.unwrap_err(), RolloverError::TagTaken);
    let file = start_rollover(csk_of(first), made(Csk, second), NewKeyOrigin::Imported, 2).unwrap();
    // The step takes the key and not the tag.
    let done = step(World::good(&file, FINISH, &[1]).next(&file))
        .apply(file, 3)
        .unwrap();
    let left = done.keys()[0].key().dnskey();
    assert_eq!(left, csk_of(second).keys()[0].key().dnskey());
}

/// Break: let a cancel begin after the new ZSK signs.
#[test]
fn a_person_can_choose_until_the_old_key_is_no_use() {
    for file in [zsk_published(), ksk(), csk()] {
        assert_eq!(can_choose_goal(&file), Ok(()));
    }
    assert_eq!(
        can_choose_goal(&zsk_replaced()),
        Err(RolloverError::TooLate)
    );
    assert_eq!(can_choose_goal(&csk_of(1)), Err(RolloverError::NoRollover));
}
