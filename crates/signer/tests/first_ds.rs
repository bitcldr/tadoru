//! When the first DS of a zone can go to the parent, by what each look shows.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{Dnskey, Ds, Serial};
use signer::KeyRole::{Csk, Ksk, Zsk};
use signer::RolloverState::{Active, Incoming, Outgoing};
use signer::{
    ClockSays, DsSet, FIRST_DS_WAIT, FirstDs, FirstDsFacts, FirstDsWait, KeyFile, KeyMode,
    KeysSeen, Lengths, Missing, ParentServerSeen, RolloverChoice, RolloverGoal, SeenServers,
    SoaSeen, StepIdentity, WaitKind, Waited, Word, ZoneAnswers, ZoneSeen, first_ds_key,
    judge_first_ds,
};
use support::{apex, ed25519_file, stored};

/// The serial of the version in force.
const N: Serial = Serial::new(20);

fn at(number: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, number], 53))
}

fn csk() -> KeyFile {
    ed25519_file(KeyMode::Csk, &[(Csk, Active)]).unwrap()
}

/// The same zone with another key.
fn other_csk() -> KeyFile {
    let algorithm = signer::SigningAlgorithm::Ed25519;
    let key = stored(algorithm, Csk, Active, &support::ed25519(77));
    KeyFile::new(7, &apex("example.org."), algorithm, KeyMode::Csk, vec![key]).unwrap()
}

fn key(file: &KeyFile, number: usize) -> Dnskey<'static> {
    file.keys()[number].key().dnskey().clone()
}

/// A server at `serial` with the DNSKEY set `keys`, signed by `by`.
fn shows(serial: u32, keys: Vec<Dnskey<'static>>, by: Vec<Dnskey<'static>>) -> ZoneAnswers {
    let soa = Some(SoaSeen {
        serial: Serial::new(serial),
        signed_by: by.clone(),
    });
    ZoneAnswers {
        denial_signed_by: Some(by.clone()),
        keys: Some(KeysSeen {
            keys,
            signed_by: by,
        }),
        soa: [soa.clone(), soa],
        has_spoken: true,
    }
}

/// A server of the zone of `file`, which has one key.
fn good(file: &KeyFile, serial: u32) -> ZoneAnswers {
    shows(serial, vec![key(file, 0)], vec![key(file, 0)])
}

fn zone(servers: Vec<ZoneAnswers>, without_key: &[u8]) -> ZoneSeen {
    ZoneSeen {
        servers: SeenServers {
            is_listed: true,
            is_ended: true,
            servers: (1..).map(at).zip(servers).collect(),
        },
        without_key: without_key.iter().map(|number| at(*number)).collect(),
        not_ended: Vec::new(),
        lacks_parent_alone: false,
    }
}

fn parent(servers: Vec<ParentServerSeen>) -> SeenServers<ParentServerSeen> {
    SeenServers {
        is_listed: true,
        is_ended: true,
        servers: (100..).map(at).zip(servers).collect(),
    }
}

fn unnamed() -> SeenServers<ParentServerSeen> {
    parent(vec![ParentServerSeen::Absent])
}

fn facts(file: &KeyFile) -> FirstDsFacts<'_> {
    FirstDsFacts {
        file,
        ready: None,
        goal: None,
        running: None,
        serving: N,
    }
}

fn is_ready(file: &KeyFile) -> FirstDsFacts<'_> {
    FirstDsFacts {
        ready: Some(first_ds_key(file).unwrap()),
        ..facts(file)
    }
}

fn waits(facts: &FirstDsFacts<'_>, seen: &ZoneSeen) -> FirstDsWait {
    match judge_first_ds(facts, seen, &unnamed()).unwrap() {
        FirstDs::Waits(wait) => wait,
        other => panic!("{other:?}"),
    }
}

/// The wait has room for the largest TTL of a signed zone and for a stale answer after it.
/// Break: another length.
#[test]
fn the_wait_covers_the_largest_ttl_and_a_stale_answer() {
    let longest = Duration::from_secs(u64::from(zone::sign::LONGEST_TTL.seconds()));
    assert_eq!(FIRST_DS_WAIT, longest + Lengths::default().stale);
}

/// A resolver took "no DNSKEY set" from the unsigned zone just before the last server changed, and
/// serves it stale. The wait holds until the full length is proved.
/// Breaks: the wait is over with less. The kind, the version or the clock of the wait is not read.
#[test]
fn the_wait_ends_only_after_its_whole_length() {
    let file = csk();
    let wait = waits(&facts(&file), &zone(vec![good(&file, 20); 2], &[]));
    assert_eq!(
        (wait.word(), wait.length()),
        (Word::Confirms, FIRST_DS_WAIT)
    );
    let over = Waited {
        kind: WaitKind::Dnskey,
        about: wait.about(),
        length: FIRST_DS_WAIT,
        proved: FIRST_DS_WAIT,
        clock: ClockSays::MayEnd,
    };
    assert_eq!(wait.ends(&over), Some(first_ds_key(&file).unwrap()));
    let earlier = StepIdentity {
        brought: Serial::new(19),
        ..wait.about()
    };
    let short = FIRST_DS_WAIT - Duration::from_millis(1);
    for not_over in [
        Waited {
            proved: short,
            ..over
        },
        Waited {
            length: short,
            ..over
        },
        Waited {
            kind: WaitKind::Ds,
            ..over
        },
        Waited {
            about: earlier,
            ..over
        },
        Waited {
            clock: ClockSays::Held,
            ..over
        },
    ] {
        assert_eq!(wait.ends(&not_over), None, "{not_over:?}");
    }
    let silent = zone(vec![good(&file, 20), ZoneAnswers::default()], &[]);
    let silent = waits(&facts(&file), &silent);
    assert_eq!(silent.word(), Word::Silent);
    assert_eq!(silent.ends(&over), None);
}

/// Breaks: "no DNSKEY set" reads as silence. A silent server beside it hides it.
#[test]
fn a_server_with_no_key_set_starts_the_wait_again() {
    let file = csk();
    let silent = ZoneAnswers::default;
    let seen = zone(vec![good(&file, 20), silent(), silent()], &[2]);
    let wait = waits(&facts(&file), &seen);
    assert_eq!(wait.word(), Word::OldAgain);
    let missing = [Missing::Silent(at(3)), Missing::OtherKeys(at(2))];
    assert_eq!(wait.missing(), missing);
}

/// The running wait keeps its serial through later versions, so a server at the version that it began
/// with still confirms. A wait of another key file gives nothing.
/// Breaks: the serial is always that of now. The key file of the wait is not compared.
#[test]
fn a_running_wait_keeps_its_serial() {
    let file = csk();
    let running = |of: &KeyFile| {
        Some(StepIdentity {
            file: of.identity(),
            brought: Serial::new(15),
            goal: None,
        })
    };
    let seen = zone(vec![good(&file, 16)], &[]);
    let own = FirstDsFacts {
        running: running(&file),
        ..facts(&file)
    };
    let wait = waits(&own, &seen);
    assert_eq!(wait.word(), Word::Confirms);
    assert_eq!(wait.about(), running(&file).unwrap());
    let other = FirstDsFacts {
        running: running(&other_csk()),
        ..facts(&file)
    };
    let wait = waits(&other, &seen);
    assert_eq!(wait.word(), Word::OldAgain);
    assert_eq!(
        (wait.about().brought, wait.about().file),
        (N, file.identity())
    );
}

/// The serial of the zone went back, so no server comes to the serial of the row. The wait begins again
/// with the serial of now, and the next look has that one in its row.
/// Break: the serial of the row stays always.
#[test]
fn a_zone_whose_serial_went_back_begins_a_wait_that_can_end() {
    let file = csk();
    let of_row = |brought| StepIdentity {
        file: file.identity(),
        brought: Serial::new(brought),
        goal: None,
    };
    for (row, brought) in [(20, 5), (5, 5), (4, 4)] {
        let facts = FirstDsFacts {
            running: Some(of_row(row)),
            serving: Serial::new(5),
            ..facts(&file)
        };
        let wait = waits(&facts, &zone(vec![good(&file, 5)], &[]));
        assert_eq!(
            (wait.word(), wait.about()),
            (Word::Confirms, of_row(brought))
        );
    }
}

/// Break: the key of the end is not compared, so the DS of a new key is ready at once.
#[test]
fn another_key_waits_again() {
    let (file, other) = (csk(), other_csk());
    let facts = FirstDsFacts {
        ready: Some(first_ds_key(&other).unwrap()),
        ..facts(&file)
    };
    let wait = waits(&facts, &zone(vec![good(&file, 20)], &[]));
    assert_eq!(wait.word(), Word::Confirms);
}

/// After the end, a server that is silent, that is behind, or that lacks a new ZSK changes nothing.
/// Breaks: the serial counts. The whole key set is compared. A silent server takes the state back.
#[test]
fn a_server_that_has_the_key_or_says_nothing_keeps_the_end() {
    let states = [(Ksk, Active), (Zsk, Active), (Zsk, Incoming)];
    let file = ed25519_file(KeyMode::KskZsk, &states).unwrap();
    let (ksk, zsk) = (key(&file, 0), key(&file, 1));
    let before = shows(19, vec![ksk.clone(), zsk], vec![ksk]);
    for seen in [
        zone(vec![before], &[]),
        zone(vec![ZoneAnswers::default()], &[]),
        zone(vec![], &[]),
    ] {
        let judged = judge_first_ds(&is_ready(&file), &seen, &unnamed());
        assert_eq!(judged, Ok(FirstDs::Stands), "{seen:?}");
    }
}

/// After the end, one server without the key takes the state back, and the wait says whether the parent
/// names the key.
/// Breaks: the end is not judged again. A set that the key did not sign counts as good. The key stays
/// ready where the parent names it. The parent is not read. A DS of another key counts as this one. A
/// silent parent counts as one that names it.
#[test]
fn a_server_without_the_key_takes_the_end_back() {
    let (file, other) = (csk(), other_csk());
    let (own, old) = (key(&file, 0), key(&other, 0));
    let good = || good(&file, 20);
    let lacks = shows(21, vec![old.clone()], vec![old.clone()]);
    let unsigned = shows(21, vec![own, old.clone()], vec![old]);
    let ds = |of: &KeyFile| -> Ds<'static> { of.keys()[0].key().ds(of.apex()).unwrap() };
    let has = |of: &[&KeyFile]| {
        let set = DsSet::new(of.iter().map(|file| ds(file)).collect()).unwrap();
        ParentServerSeen::Names(set)
    };
    for seen in [
        zone(vec![good(), ZoneAnswers::default()], &[2]),
        zone(vec![good(), lacks], &[]),
        zone(vec![good(), unsigned], &[]),
    ] {
        for (parent, is_named) in [
            (unnamed(), false),
            (parent(vec![ParentServerSeen::Silent]), false),
            (parent(vec![has(&[&other])]), false),
            (
                parent(vec![ParentServerSeen::Silent, has(&[&other, &file])]),
                true,
            ),
        ] {
            let judged = judge_first_ds(&is_ready(&file), &seen, &parent).unwrap();
            let FirstDs::GoesBack(wait) = judged else {
                panic!("{judged:?}")
            };
            assert_eq!(wait.word(), Word::OldAgain);
            assert_eq!(wait.missing(), [Missing::OtherKeys(at(2))]);
            assert_eq!(wait.about().brought, N);
            assert_eq!(wait.parent_names_key(), is_named);
        }
    }
    // The key is not ready after that look. The person repairs the servers and takes the DS back, and
    // the state still waits, with a warning for as long as the DS is there.
    let repaired = zone(vec![good(), good()], &[]);
    for (parent, is_named) in [(parent(vec![has(&[&file])]), true), (unnamed(), false)] {
        let judged = judge_first_ds(&facts(&file), &repaired, &parent).unwrap();
        let FirstDs::Waits(wait) = judged else {
            panic!("{judged:?}")
        };
        assert_eq!(
            (wait.word(), wait.parent_names_key()),
            (Word::Confirms, is_named)
        );
    }
}

/// In a rollover of the key that the parent names, the old key is judged, whatever a person chose. The
/// parent names it, and a cancel comes back to it.
/// Breaks: the new key is judged. The file of a rollover is not judged. The wait of a goal counts for
/// another one.
#[test]
fn a_rollover_of_the_named_key_judges_the_old_one() {
    let goals = [RolloverChoice::Finish, RolloverChoice::Cancel];
    let goals = goals.map(|choice| Some(RolloverGoal { choice, number: 4 }));
    let file = ed25519_file(KeyMode::Csk, &[(Csk, Active), (Csk, Incoming)]).unwrap();
    let old_file = ed25519_file(KeyMode::Csk, &[(Csk, Active)]).unwrap();
    let (old, new) = (key(&file, 0), key(&file, 1));
    assert_eq!(first_ds_key(&file), first_ds_key(&old_file));
    let both = || vec![old.clone(), new.clone()];
    for goal in [None, goals[0], goals[1]] {
        let facts = FirstDsFacts {
            goal,
            ..facts(&file)
        };
        let good = zone(vec![shows(20, both(), both())], &[]);
        let wait = waits(&facts, &good);
        assert_eq!((wait.word(), wait.about().goal), (Word::Confirms, goal));
        // A version from before the old key, which a rollover of another server can have left.
        let without_old = shows(20, vec![new.clone()], vec![new.clone()]);
        let lacks = zone(vec![shows(20, both(), both()), without_old], &[]);
        assert_eq!(waits(&facts, &lacks).word(), Word::OldAgain);
        let ready = FirstDsFacts {
            ready: first_ds_key(&file).ok(),
            ..facts
        };
        let judged = |seen| judge_first_ds(&ready, seen, &unnamed()).unwrap();
        assert_eq!(judged(&good), FirstDs::Stands);
        assert!(matches!(judged(&lacks), FirstDs::GoesBack(_)));
        // A server with the version from before the new key has the old one.
        let before_new = zone(vec![shows(19, vec![old.clone()], vec![old.clone()])], &[]);
        assert_eq!(judged(&before_new), FirstDs::Stands);
    }
    // A rollover of a ZSK leaves that key alone.
    let states = [(Ksk, Active), (Zsk, Outgoing), (Zsk, Active)];
    let split = ed25519_file(KeyMode::KskZsk, &states).unwrap();
    let judged = judge_first_ds(&facts(&split), &zone(vec![], &[]), &unnamed());
    assert!(matches!(judged, Ok(FirstDs::Waits(_))));
    // The serial of a row counts only for the goal of the row.
    let mut running = facts(&file);
    running.goal = goals[1];
    let about = waits(&running, &zone(vec![], &[])).about();
    let later = FirstDsFacts {
        running: Some(about),
        serving: Serial::new(25),
        ..running
    };
    assert_eq!(waits(&later, &zone(vec![], &[])).about(), about);
    let other = FirstDsFacts {
        goal: goals[0],
        ..later
    };
    let brought = waits(&other, &zone(vec![], &[])).about().brought;
    assert_eq!(brought, Serial::new(25));
}
