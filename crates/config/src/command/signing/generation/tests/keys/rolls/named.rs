//! The last step of a rollover of the key that the parent names: each wait, the parent, the goal, the
//! statements and the list of the servers that it rests on, and what it leaves.

use signer::{DsSet, NextStep, ParentServerSeen, RolloverChoice, RolloverGoal};
use state::{GoalChoice, LookWrite, SaidFact, SaidStep};

use super::*;
use crate::command::LookNotWritten;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const HOUR: Duration = Duration::from_secs(60 * 60);
pub(super) const AT_ZONE: [u8; 4] = [192, 0, 2, 53];

/// The modes with their role of the key that the parent names.
pub(super) const MODES: [KeyMode; 2] = [KeyMode::KskZsk, KeyMode::Csk];
const CHOICES: [GoalChoice; 2] = [GoalChoice::Finish, GoalChoice::Cancel];

pub(super) fn address(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 53))
}

impl Zoned {
    /// A zone in the middle of a rollover of the key that the parent names, which `choice` ends.
    pub(super) fn doubled(mode: KeyMode, choice: GoalChoice) -> (Self, Server) {
        let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
        let key = |role, state| StoredKey::generate(algorithm, role, state).unwrap();
        let (active, incoming) = (RolloverState::Active, RolloverState::Incoming);
        let (keys, policy) = match mode {
            KeyMode::Csk => {
                let keys = vec![key(KeyRole::Csk, active), key(KeyRole::Csk, incoming)];
                (keys, replace(META, &signed_for(14)))
            }
            KeyMode::KskZsk => {
                let mut keys = vec![key(KeyRole::Ksk, active), key(KeyRole::Ksk, incoming)];
                keys.push(key(KeyRole::Zsk, active));
                (keys, split_for(0))
            }
        };
        let zone = Self::signed_by(mode, keys, policy);
        let server = zone.start();
        server.choose(choice);
        (zone, server)
    }
}

/// The two keys of the rollover in `file`: the old one and the new one.
fn both(file: &KeyFile) -> [&StoredKey; 2] {
    [RolloverState::Active, RolloverState::Incoming].map(|state| {
        let mut keys = file.keys().iter();
        keys.find(|key| key.key().role() != KeyRole::Zsk && key.state() == state)
            .unwrap()
    })
}

/// The key that stays in `file` where `choice` ends its rollover, and the one that goes.
fn staying(file: &KeyFile, choice: GoalChoice) -> [&StoredKey; 2] {
    let [old, new] = both(file);
    match choice {
        GoalChoice::Finish => [new, old],
        GoalChoice::Cancel => [old, new],
    }
}

fn names(file: &KeyFile, keys: &[&StoredKey]) -> ParentServerSeen {
    let set = keys.iter().map(|key| key.key().ds(file.apex()).unwrap());
    ParentServerSeen::Names(DsSet::new(set.collect()).unwrap())
}

/// A parent with these servers. The TTL is that of the store.
fn parent(servers: Vec<ParentServerSeen>, ttl: DsTtlSeen) -> ParentSeen {
    let servers = (servers.into_iter().zip(1..)).map(|(seen, last)| (address(last), seen));
    ParentSeen {
        now: SeenServers {
            is_listed: true,
            is_ended: true,
            servers: servers.collect(),
        },
        largest_ttl: ttl.largest,
        is_ttl_unknown: ttl.is_unknown,
    }
}

impl Server {
    fn said<T>(
        &self,
        name: &str,
        say: impl FnOnce(&SerialWitness, &SaidStep<'_>, &SigningBasis) -> Result<T, StoreError>,
    ) -> T {
        let (served, goal) = (self.served(), self.goal());
        let command = CommandId::new(name).unwrap();
        let step = SaidStep {
            command: &command,
            audit: [1; 16],
            apex: &served.apex,
            zone_id: "own",
            key_identity: served.key.unwrap(),
            serial: served.brought.map(|brought| brought.serial),
            goal: goal.map_or(0, |goal| goal.number),
        };
        let said = self.on_basis(|store, basis| say(store, &step, basis));
        // The receipt goes once the ledger has the end of the command.
        self.on_basis(|store, basis| store.forget_decision(&command, basis));
        said
    }

    pub(super) fn choose(&self, choice: GoalChoice) {
        let name = format!("goal-{}", self.goal().map_or(0, |goal| goal.number));
        self.said(&name, |store, step, basis| {
            store.choose_goal(step, choice, basis, at(1))
        });
    }

    fn states(&self, fact: SaidFact) {
        self.said("fact", |store, step, basis| {
            store.state_fact(step, fact, basis, at(2))
        });
    }

    pub(super) fn goal(&self) -> Option<RolloverGoal> {
        let rows = self.on_basis(|store, _| store.read_all());
        rows.signing.rollovers.first().map(|row| RolloverGoal {
            choice: match row.choice {
                GoalChoice::Finish => RolloverChoice::Finish,
                GoalChoice::Cancel => RolloverChoice::Cancel,
            },
            number: row.goal,
        })
    }

    fn ttl(&self) -> DsTtlSeen {
        let rows = self.on_basis(|store, _| store.read_all());
        let row = rows.signing.parents.first();
        row.map(|row| row.ds_ttl).unwrap_or_default()
    }

    /// A look at which each server is current and the parent names the key that stays, after the whole
    /// of each wait of the step. With no goal it is one to finish, as for a ZSK.
    pub(super) fn whole_look(&self, file: &KeyFile) -> Look {
        let goal = self.goal().unwrap_or(RolloverGoal {
            choice: RolloverChoice::Finish,
            number: 0,
        });
        let brought = self.served().brought.unwrap().serial;
        let choice = match goal.choice {
            RolloverChoice::Finish => GoalChoice::Finish,
            RolloverChoice::Cancel => GoalChoice::Cancel,
        };
        let is_of_zsk = (file.keys().iter())
            .any(|key| key.key().role() == KeyRole::Zsk && key.state() != RolloverState::Active);
        let shown = match is_of_zsk {
            true => Vec::new(),
            false => vec![names(file, &[staying(file, choice)[0]])],
        };
        let (seen, parent) = (seen(file, brought), parent(shown, self.ttl()));
        let facts = RolloverFacts {
            file,
            brought: Some(brought),
            goal: self.goal(),
            zone: &seen,
            parent: &parent,
            stated: &[],
            ready: None,
            is_new_zsk_unused: self.served().started == Some(*file.identity().octets()),
            lengths: Lengths::default(),
        };
        let judged = signer::judge_rollover(&facts).unwrap();
        let mut waits = Vec::new();
        let mut waited = Vec::new();
        for need in judged.needs() {
            let kind = match need.kind() {
                signer::WaitKind::Dnskey => WaitKind::Dnskey,
                signer::WaitKind::Signature => WaitKind::Signature,
                signer::WaitKind::Ds => WaitKind::Ds,
            };
            let wait = SigningWait {
                goal: goal.number,
                ..self.wait(kind, need.length())
            };
            let old = self.waits().into_iter().find(|old| old.kind == kind);
            waits.push(self.put(&wait, old.as_ref()));
            waited.push(signer::Waited {
                kind: need.kind(),
                about: need.about(),
                length: need.length(),
                proved: need.length(),
                clock: signer::ClockSays::MayEnd,
            });
        }
        let NextStep::Step { step, .. } = judged.next(&waited) else {
            panic!("no step");
        };
        Look {
            of: self.read_for_a_look(),
            step,
            seen,
            parent,
            waits,
            at: self.look_at_the_clock(),
        }
    }
}

/// `look` gives no step: nothing is written, and the zone keeps both keys.
pub(super) fn needs_another(zone: &Zoned, server: &Server, look: &Look, case: &str) {
    let before = (stands(zone, server), zone.steps());
    let refused = server.step(look).unwrap_err();
    assert!(
        matches!(refused, NotRolled::LookAgain(_)),
        "{case}: {refused:?}"
    );
    assert_eq!((stands(zone, server), zone.steps()), before, "{case}");
}

/// The last step takes the key that leaves out of the file, whose private key a retired name keeps. A
/// finish makes the new key the one whose first DS wait is over. A cancel changes nothing of that wait.
/// The goal, the statements and the waits go, and a start of the server changes none of it.
/// Breaks: a finish says no ready key. A cancel says one. The step is that of a ZSK.
#[test]
fn the_last_step_leaves_the_key_that_stays() {
    for (mode, choice) in MODES
        .into_iter()
        .flat_map(|mode| CHOICES.map(|to| (mode, to)))
    {
        let case = format!("{mode:?}, {choice:?}");
        let (zone, server) = Zoned::doubled(mode, choice);
        let file = zone.file();
        server.states(SaidFact::Server(address(77)));
        let [stays, goes] = staying(&file, choice).map(|key| key.key().dnskey().clone());
        let look = server.whole_look(&file);
        let kinds: Vec<_> = look.waits.iter().map(|wait| wait.kind).collect();
        let expected = match (choice, mode) {
            (GoalChoice::Cancel, _) => vec![WaitKind::Ds],
            (_, KeyMode::KskZsk) => vec![WaitKind::Ds, WaitKind::Dnskey],
            (_, KeyMode::Csk) => vec![WaitKind::Ds, WaitKind::Dnskey, WaitKind::Signature],
        };
        assert_eq!(kinds, expected, "{case}");
        server.step(&look).unwrap();
        drop(server);
        let server = zone.start();
        let now = zone.file();
        let keys: Vec<_> = now.keys().iter().map(|key| key.key().dnskey()).collect();
        assert!(keys.contains(&&stays) && !keys.contains(&&goes), "{case}");
        assert!(
            now.keys()
                .iter()
                .all(|key| key.state() == RolloverState::Active)
        );
        assert_eq!(zone.keys.names().len(), 2, "{case}");
        let ready = server.served().ds_ready.map(|ready| ready.key);
        let expected = (choice == GoalChoice::Finish).then(|| signer::first_ds_key(&now).unwrap());
        assert_eq!(ready, expected, "{case}");
        let rows = server.on_basis(|store, _| store.read_all()).signing;
        assert!(rows.rollovers.is_empty() && rows.facts.is_empty() && rows.waits.is_empty());
        let [(command, origin)] = &zone.steps()[..] else {
            panic!("{case}: one row");
        };
        assert_eq!(origin, "signing");
        assert_eq!(server.state(command), CommandState::Activated, "{case}");
        let row = KeysRow::of(&server.row(command)).unwrap();
        let what = match choice {
            GoalChoice::Finish => "take the old key away",
            GoalChoice::Cancel => "take the new key away",
        };
        assert_eq!((row.kind, row.what.as_str()), (KeysKind::KeyRollover, what));
        zone.is_clean(&case);
    }
}

/// Each of the three waits of a CSK has to be over, to be the row of now, and to have no mark, also
/// where the change comes between the check and the decision. The whole look gives the step after that.
/// Breaks: the first wait alone is asked for its time. The marks, the rows or the decision ask for the
/// first wait alone.
#[test]
fn each_wait_of_the_last_step_counts() {
    for at_wait in 0..3 {
        for case in [
            "short",
            "gone",
            "other row",
            "mark",
            "other serial",
            "late mark",
            "late row",
        ] {
            let name = format!("{at_wait}, {case}");
            let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
            let server = Arc::new(server);
            let mut look = server.whole_look(&zone.file());
            let wait = look.waits[at_wait].clone();
            let mut mark = None;
            let mut put = |changed: SigningWait| {
                look.waits[at_wait] = server.put(&changed, Some(&wait));
            };
            match case {
                "short" => put(SigningWait {
                    proved_ms: wait.needed_ms - u64::try_from(HOUR.as_millis()).unwrap(),
                    ..wait.clone()
                }),
                "gone" => drop(look.waits.remove(at_wait)),
                "other row" => drop(server.put(&wait, Some(&wait))),
                "mark" => mark = Some(server.manager.zones().signing().saw_old(&wait)),
                // Its time is that of another version, which a server can have in place of this one.
                "other serial" => put(SigningWait {
                    serial: wait.serial.map(|serial| serial + 1),
                    ..wait.clone()
                }),
                _ => {
                    let (own, wait) = (Arc::clone(&server), wait.clone());
                    zone.keys.before("prepare", move || match case {
                        "late mark" => drop(own.manager.zones().signing().saw_old(&wait)),
                        _ => drop(own.put(&wait, Some(&wait))),
                    });
                    let before = stands(&zone, &server);
                    IN_WRITE.set(Some(Box::new(|| {})));
                    let refused = server.step(&look).unwrap_err();
                    // The rename asks for the marks too, so only the write tells who refused it.
                    let is_unwritten = IN_WRITE.take().is_some();
                    assert!(case == "late row" || is_unwritten, "{name}: decided");
                    assert!(matches!(refused, NotRolled::Keys(_)), "{name}: {refused:?}");
                    assert_eq!(stands(&zone, &server), before, "{name}");
                    zone.is_clean(&name);
                    let signing = server.manager.zones().signing();
                    for mark in signing.old_marks(&wire(APEX), &server.waits()) {
                        signing.old_written(&mark);
                    }
                }
            }
            if !case.starts_with("late") {
                needs_another(&zone, &server, &look, &name);
            }
            if let Some(mark) = mark {
                server.manager.zones().signing().old_written(&mark);
            }
            server.step(&server.whole_look(&zone.file())).unwrap();
            assert_eq!(zone.stage(), RolloverStage::Idle, "{name}");
        }
    }
}

/// One server of the parent that shows the DS of the key that leaves stops the step, also where a person
/// said that the parent names the other key alone. That word stands for a silent server only. A server of
/// the zone that is silent stops the step until a person says that it is current, and one that went back
/// to a version with no new key stops it in each case.
/// Breaks: the parent of the look is not judged. The statements are not judged.
#[test]
fn what_one_server_shows_stops_the_last_step() {
    for (mode, choice) in MODES
        .into_iter()
        .flat_map(|mode| CHOICES.map(|to| (mode, to)))
    {
        let case = format!("{mode:?}, {choice:?}");
        let (zone, server) = Zoned::doubled(mode, choice);
        let file = zone.file();
        let [stays, goes] = staying(&file, choice);
        let look = |servers| {
            let mut look = server.whole_look(&file);
            look.parent = parent(servers, server.ttl());
            look
        };
        let good = || names(&file, &[stays]);
        let old = look(vec![good(), names(&file, &[goes, stays])]);
        needs_another(&zone, &server, &old, &format!("{case}, the old DS"));
        let silent = look(vec![good(), ParentServerSeen::Silent]);
        needs_another(&zone, &server, &silent, &format!("{case}, silent"));

        server.states(SaidFact::Parent {
            names_servers: false,
        });
        let old = look(vec![good(), names(&file, &[goes, stays])]);
        needs_another(
            &zone,
            &server,
            &old,
            &format!("{case}, the old DS and a word"),
        );
        if choice == GoalChoice::Finish {
            // A server with a version from before the new key.
            let mut back = look(vec![good()]);
            let [_, new] = both(&file);
            let shown = &mut back.seen.servers.servers[0].1;
            let keys = shown.keys.as_mut().unwrap();
            keys.keys.retain(|key| key != new.key().dnskey());
            needs_another(&zone, &server, &back, &format!("{case}, went back"));
        }
        let silent = look(vec![good(), ParentServerSeen::Silent]);
        server.step(&silent).unwrap();
        assert_eq!(zone.stage(), RolloverStage::Idle, "{case}");
    }

    let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
    let of_zone = |is_said: bool| {
        if is_said {
            server.states(SaidFact::Server(address(AT_ZONE[3])));
        }
        let mut look = server.whole_look(&zone.file());
        look.seen.servers.servers[0].1 = ZoneAnswers::default();
        look
    };
    needs_another(&zone, &server, &of_zone(false), "a silent server");
    let mut look = of_zone(true);
    // No look proved the time of a wait for it yet, so the word alone gives no step.
    let begun = SigningWait {
        proved_ms: 0,
        ..look.waits[1].clone()
    };
    let whole = look.waits[1].clone();
    look.waits[1] = server.put(&begun, Some(&whole));
    needs_another(&zone, &server, &look, "a silent server with no time");
    look.waits[1] = server.put(&whole, Some(&look.waits[1]));
    server.step(&look).unwrap();
}

/// The wait for the DS is as long as the TTL that the store saw and 3 days, whatever the look says of
/// the TTL now. A wait of before gets longer and keeps its time.
/// Breaks: the TTL comes from the look alone. The TTL is not compared.
#[test]
fn the_ds_wait_is_as_long_as_the_ttl_that_was_seen() {
    let week = DsTtlSeen {
        largest: Some(7 * 24 * 60 * 60),
        is_unknown: false,
    };
    for ttl in [
        week,
        DsTtlSeen {
            largest: None,
            is_unknown: true,
        },
    ] {
        let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
        let mut look = server.whole_look(&zone.file());
        let short = look.waits[0].clone();
        assert_eq!(Duration::from_millis(short.needed_ms), 7 * DAY);
        let revision =
            server.on_basis(|store, basis| store.put_wait(basis, &short, Some(&short), ttl));
        look.waits[0].revision = revision;
        needs_another(&zone, &server, &look, "the TTL of before");
        look.parent.largest_ttl = ttl.largest;
        look.parent.is_ttl_unknown = ttl.is_unknown;
        needs_another(&zone, &server, &look, "the length of before");

        let ten_days = u64::try_from((10 * DAY).as_millis()).unwrap();
        let longer = SigningWait {
            needed_ms: ten_days,
            ..look.waits[0].clone()
        };
        let write = LookWrite::PutWait {
            wait: &longer,
            expect: Some(&look.waits[0]),
            ds_ttl: DsTtlSeen::default(),
        };
        let signing = server.manager.zones().signing();
        let revision = signing.write_look(&look.of, write).unwrap().unwrap();
        look.waits[0] = SigningWait { revision, ..longer };
        needs_another(&zone, &server, &look, "7 days of 10");
        let over = SigningWait {
            proved_ms: ten_days,
            ..look.waits[0].clone()
        };
        look.waits[0] = server.put(&over, Some(&look.waits[0]));
        server.step(&look).unwrap();
        assert_eq!(zone.stage(), RolloverStage::Idle);
    }
}

/// A look that began before a person said something gives no step and adds no time to a wait, but what it
/// takes away is written. The next look gives the step.
/// Breaks: a write asks for no goal, or for no statement. A step asks for neither.
#[test]
fn a_look_over_a_word_of_a_person_adds_nothing() {
    for (case, choice) in [
        ("cancel", Some(GoalChoice::Cancel)),
        ("the same goal", Some(GoalChoice::Finish)),
        ("statement", None),
    ] {
        let (zone, server) = Zoned::doubled(KeyMode::KskZsk, GoalChoice::Finish);
        let look = server.whole_look(&zone.file());
        match choice {
            Some(choice) => server.choose(choice),
            None => server.states(SaidFact::Server(address(77))),
        }
        needs_another(&zone, &server, &look, case);
        let old = &look.waits[1];
        let write = |wait: &SigningWait| {
            let write = LookWrite::PutWait {
                wait,
                expect: Some(old),
                ds_ttl: DsTtlSeen::default(),
            };
            server.manager.zones().signing().write_look(&look.of, write)
        };
        let more = SigningWait {
            proved_ms: old.proved_ms + 1,
            ..old.clone()
        };
        let refused = write(&more);
        assert!(
            matches!(refused, Err(LookNotWritten::Changed)),
            "{case}: {refused:?}"
        );
        let begun = SigningWait {
            proved_ms: 0,
            boot_id: [0; 16],
            ..old.clone()
        };
        write(&begun).unwrap();
        server.step(&server.whole_look(&zone.file())).unwrap();
        assert_eq!(zone.stage(), RolloverStage::Idle, "{case}");
    }
}

/// A look that asked the servers of another list gives no step, also where only the parent names the
/// server whose address in the zone is another one. A zone that is read again after the look has no
/// names, and gives none either.
/// Breaks: the sources of the list are not compared. The addresses of the names of the look are not. A
/// zone with no names passes.
#[test]
fn a_step_needs_a_look_at_the_servers_of_now() {
    let targets = format!(
        "{PLAIN}notify = [\"192.0.2.77\"]\n[signing]\nenabled = true\nsignature_days = 14\n"
    );
    for case in ["target", "name", "address", "parent-name"] {
        let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
        let serial = zone.serial + 100;
        let with_ns2 = |serial, last| {
            let records = records_at(APEX, serial, 1);
            replace(RECORDS, &format!("{records}ns2 IN A 192.0.2.{last}\n"))
        };
        server.save("ns2", with_ns2(serial - 50, 8)).unwrap();
        let look = server.whole_look(&zone.file());
        let named = format!("{}@ IN NS ns.example.net.\n", records_at(APEX, serial, 1));
        let payload = match case {
            "target" => replace(META, &targets),
            "name" => replace(RECORDS, &named),
            "parent-name" => with_ns2(serial, 9),
            _ => replace(RECORDS, &records_at(APEX, serial, 9)),
        };
        server.save(case, payload).unwrap();
        needs_another(&zone, &server, &look, case);
        let mut again = server.whole_look(&zone.file());
        let named = std::mem::replace(&mut again.of, server.read_with_no_names());
        needs_another(&zone, &server, &again, "no names");
        again.of = named;
        server.step(&again).unwrap();
        assert_eq!(zone.stage(), RolloverStage::Idle, "{case}");
    }
}

/// The server stops between the decision of the last step and the name of its key file. Nobody looked at
/// the parent since, so the start fails the step, and the zone has both keys, its goal and its waits.
/// With the new file in its place, the start ends the step, and the new key is ready.
/// Break: a start knows no step of such a rollover by its name.
#[test]
fn a_start_keeps_both_keys_where_the_last_step_was_cut() {
    for (cut, is_named) in CUTS {
        let (zone, server) = Zoned::doubled(KeyMode::Csk, GoalChoice::Finish);
        let before = stands(&zone, &server);
        let look = server.whole_look(&zone.file());
        match cut {
            "the old name" => zone.keys.fail("retire", STEP, usize::MAX),
            "the retired name" => zone.keys.fail("retired", STEP, usize::MAX),
            "the new name" => zone.keys.fail("commit", STEP, usize::MAX),
            _ => zone.keys.fail_the_sync(),
        }
        assert!(server.step(&look).is_err(), "{cut}");
        drop(server);
        zone.keys.heal();
        let server = zone.start();
        if is_named {
            assert_eq!(zone.stage(), RolloverStage::Idle, "{cut}");
            let ready = server.served().ds_ready.map(|ready| ready.key);
            assert_eq!(ready, signer::first_ds_key(&zone.file()).ok(), "{cut}");
            continue;
        }
        let (command, _) = zone.steps().pop().unwrap();
        assert_eq!(server.state(&command), CommandState::Failed, "{cut}");
        assert_eq!(stands(&zone, &server), before, "{cut}");
        assert_eq!(server.waits().len(), 3, "{cut}");
        assert!(
            server.goal().is_some() && server.served().ds_ready.is_none(),
            "{cut}"
        );
        server.step(&server.whole_look(&zone.file())).unwrap();
    }
}
