//! The serial that the SOA of an update asks for in a signed zone, and what the clients that hold the
//! version before get as the difference.

use dns_proto::{Class, Name, RData, Record, RecordType, Soa, Ttl, Update, UpdateRecord};
use zone::testing::{Secondary, apply_strict};

use super::*;
use crate::command::signing::guard::tests::{META, signed_meta};
use crate::command::signing::run::TurnBudget;
use crate::command::signing::turn::hooks as turns;
use crate::command::witness::lists::DifferenceLists;

/// From the first serial of the zone, the distance of the first serial that is out of the bound.
const HALF: u32 = 1 << 31;

fn name(owner: &str) -> Name<'static> {
    Name::from_text(
        match owner {
            "@" => APEX.to_owned(),
            owner => format!("{owner}.{APEX}"),
        }
        .as_str(),
    )
    .unwrap()
    .into_owned()
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
}

fn address(owner: &str, last: u8) -> UpdateRecord<'static> {
    let address = std::net::Ipv4Addr::new(192, 0, 2, last);
    UpdateRecord::Add(record(owner, RData::A(address)))
}

fn update_with(changes: &[UpdateRecord<'_>]) -> Update<'static> {
    Update::build(1, &name("@"), changes).unwrap()
}

/// The add of the SOA of `zone` with `serial` and what `change` makes of its other fields.
fn soa(
    zone: &Zone,
    serial: Serial,
    change: impl FnOnce(&mut Soa<'static>),
) -> UpdateRecord<'static> {
    let mut soa = zone.served_soa().clone().into_owned();
    soa.serial = serial;
    change(&mut soa);
    UpdateRecord::Add(record("@", RData::Soa(soa)))
}

/// What a write leaves: the served serial, the serial of the source, the row and the frames.
fn seen(server: &Updated, fixture: &Fixture) -> (u32, u32, u32, usize) {
    let zone = server.run.zone();
    let (served, source) = (zone.served_soa().serial, zone.soa().serial);
    (
        served.value(),
        source.value(),
        fixture.serial(),
        frames(fixture),
    )
}

/// A key of a client, and the rule that lets it change the SOA of the zone. A rule by address never
/// covers that set.
const KEY: &str = "client.test.";
const RULE: &str = "[[update.allow]]\nkey = [\"client.test\"]\nnames = [\"example.test\", \
                    \"*.example.test\"]\ntypes = [\"*\"]\n";

/// A server whose signed zone takes an SOA from [`KEY`].
fn keyed(fixture: &Fixture, keys: &[u8]) -> Updated {
    keyed_with(fixture, keys, "")
}

/// [`keyed`], where the file of the zone says `more` too.
fn keyed_with(fixture: &Fixture, keys: &[u8], more: &str) -> Updated {
    let server = Updated::of(fixture, keys);
    let ruled = replace(META, &format!("{more}{}{RULE}", signed_meta()));
    let ruled = crate::command::tests::command("rule", ruled);
    let saved = server.run.manager.submit(ruled, UnixSeconds::new(NOW + 60));
    assert!(saved.is_ok(), "{saved:?}");
    server
}

/// The update `name` of `change`, signed by [`KEY`].
fn by_key(name: &str, change: Update<'static>) -> Command {
    let mut command = update(name, change);
    let Payload::ZoneUpdate { sender, .. } = &mut command.payload else {
        panic!("{command:?}");
    };
    let from = zone::Sender::new([192, 0, 2, 1].into(), zone::Transport::Stream);
    *sender = from.with_key(Name::from_text(KEY).unwrap());
    command
}

fn sent(server: &Updated, name: &str, changes: &[UpdateRecord<'_>]) -> Done {
    let command = by_key(name, update_with(changes));
    server.send_command(command, &|| Some(server.shares.one()))
}

fn is_applied(done: &Done) -> bool {
    matches!(done, Ok(UpdateDone::Applied))
}

/// Take the budget and the hook of this thread away at the end of a test.
struct Outside;

impl Drop for Outside {
    fn drop(&mut self) {
        turns::clear();
    }
}

/// Have each version made with no lock held, where `first` runs right before the first run. It gives
/// the count of the runs.
fn outside(
    first: impl FnOnce(&ConfigManager) + 'static,
) -> (Outside, std::rc::Rc<std::cell::Cell<usize>>) {
    turns::set_budget(Some(TurnBudget::RENEWAL));
    let runs = std::rc::Rc::<std::cell::Cell<usize>>::default();
    let (own, mut first) = (std::rc::Rc::clone(&runs), Some(first));
    turns::before_each_run(move |manager| {
        own.set(own.get() + 1);
        if let Some(first) = first.take() {
            first(manager);
        }
    });
    (Outside, runs)
}

/// An SOA that is ahead of the served serial gives the zone that serial, also where it changes the serial
/// alone, and its other fields. One at or behind it changes nothing: the client that repeats its update,
/// and the client that read the serial of the source. One outside the bound of the row gives the next
/// serial. The source counts by one for each of them, and a restart serves the same version.
/// Breaks: the serial asked for does not reach the version. The file that is there counts as the version
/// of an SOA that changes its serial alone.
#[test]
fn an_soa_asks_for_the_serial_that_the_clients_get() {
    let (fixture, keys, serial) = signed();
    let server = keyed(&fixture, &keys);
    let first = seen(&server, &fixture);
    let (source, frames) = (first.1, first.3);
    let ahead = serial + 100;
    let zone = server.run.zone();
    let minimum = |serial: u32| soa(&zone, Serial::new(serial), |soa| soa.minimum = 60);
    let alone = |serial: u32| soa(&zone, Serial::new(serial), |_| {});
    let last = fixture.row().first.value().wrapping_add(HALF);
    let largest = last - 1 - zone::SIGNED_ROOM;
    let steps: [(&str, UpdateRecord<'_>, bool, u32); 9] = [
        ("alone", alone(ahead), true, ahead),
        ("repeat", alone(ahead), false, ahead),
        ("source", alone(source + 2), false, ahead),
        ("behind", minimum(ahead - 1), false, ahead),
        ("fields", minimum(ahead + 20), true, ahead + 20),
        (
            "repeat of the fields",
            minimum(ahead + 20),
            false,
            ahead + 20,
        ),
        ("bound", alone(last), true, ahead + 21),
        ("inside", alone(largest), true, largest),
        (
            "undefined",
            alone(largest.wrapping_add(HALF)),
            false,
            largest,
        ),
    ];
    let mut writes = 0;
    for (at, (case, change, writes_one, serves)) in steps.into_iter().enumerate() {
        let done = sent(&server, &format!("s{at}"), &[change]);
        writes += u32::from(writes_one);
        match writes_one {
            true => assert!(is_applied(&done), "{case}: {done:?}"),
            false => assert!(
                matches!(done, Ok(UpdateDone::Unchanged)),
                "{case}: {done:?}"
            ),
        }
        let wanted = (serves, source + writes, serves, frames + writes as usize);
        assert_eq!(seen(&server, &fixture), wanted, "{case}");
    }
    assert_eq!(server.run.zone().served_soa().minimum, 300);
    let before = seen(&server, &fixture);
    drop(server);

    let server = Updated::of(&fixture, &keys);
    let renewed = server.run.renew(T0);
    assert!(matches!(renewed, Renewed::Same), "{renewed:?}");
    assert_eq!(seen(&server, &fixture), before);
    assert!(is_applied(&server.send("after", 9)));
    assert_eq!(server.run.serves(), Ok(largest + 1));
}

/// A client asks for the largest serial that leaves the room of later signatures, and gets it. One more is
/// refused with all of its update, and the log says it once in a minute. Nothing of it is there, after a
/// restart too. The zone still takes changes and new signatures then, and an SOA of one serial more.
/// Breaks: each serial inside the bound is taken. The refusal comes after the frame. Each refusal has a
/// line. The own step of the zone is refused too.
#[test]
fn an_soa_leaves_serials_for_later_signatures() {
    let (fixture, keys, _) = signed();
    let server = keyed(&fixture, &keys);
    let zone = server.run.zone();
    let alone = |serial: u32| soa(&zone, Serial::new(serial), |_| {});
    let largest = fixture.row().first.value() + HALF - 1 - zone::SIGNED_ROOM;
    let is_refused = |name: &str, changes: &[UpdateRecord<'_>]| {
        let before = seen(&server, &fixture);
        let refused = sent(&server, name, changes).unwrap_err();
        assert_eq!(refused.rcode(), dns_proto::Rcode::REFUSED, "{name}");
        assert!(matches!(refused, UpdateFailed::Refused { .. }), "{name}");
        let left = format!("which leaves {} serials", zone::SIGNED_ROOM - 1);
        assert!(refused.to_string().contains(&left), "{name}: {refused}");
        assert_eq!(seen(&server, &fixture), before, "{name}");
    };
    let log = crate::testing::logged(|| {
        for name in ["r1", "r2", "r3"] {
            is_refused(name, &[address("late", 7), alone(largest + 1)]);
        }
    });
    let line = "its SOA serial leaves too few serials";
    assert_eq!(log.matches(line).count(), 1, "{log}");
    assert!(log.contains(&(largest + 1).to_string()), "{log}");
    let late = name("late");
    assert!(server.run.zone().holds().all(|record| record.name != late));

    assert!(is_applied(&sent(&server, "largest", &[alone(largest)])));
    assert_eq!(server.run.serves(), Ok(largest));
    drop(server);
    let server = Updated::of(&fixture, &keys);
    assert_eq!(server.run.serves(), Ok(largest));
    assert!(is_applied(&server.send("no-soa", 9)));
    assert_eq!(server.run.serves(), Ok(largest + 1));
    assert!(is_applied(&sent(&server, "one", &[alone(largest + 2)])));
    assert_eq!(server.run.serves(), Ok(largest + 2));
    let two = sent(&server, "two", &[alone(largest + 4)]);
    assert!(matches!(two, Err(UpdateFailed::Refused { .. })), "{two:?}");
    assert_eq!(moved(&server.run.renew(T0 + 20 * DAY)), largest + 3);
}

/// An update that waits for its turn is judged at the time of that turn. The zone counts by the time and
/// has few serials left. The serial that it would take in this turn passes, though it was ahead of the
/// own one when the update arrived. One more is refused.
/// Break: the room is judged at the arrival of the update.
#[test]
fn an_update_that_waits_is_judged_in_its_turn() {
    let (fixture, keys, _) = signed();
    let server = keyed_with(&fixture, &keys, "serial = \"unixtime\"\n");
    assert!(is_applied(&sent(&server, "first", &[address("a", 9)])));
    drop(server);
    let row = fixture.row();
    assert!(row.serial.value() > u32::try_from(NOW).unwrap());
    let first = Serial::new(row.serial.value().wrapping_sub(HALF - 100_000));
    let near = state::WitnessRow { first, ..row };
    fixture.store().write_row_as_is(&near).unwrap();
    let server = Updated::of(&fixture, &keys);
    let zone = server.run.zone();
    let own = zone.served_soa().serial.value() + 100;
    let [arrives, turn] = [own - 30, own].map(|at| UnixSeconds::new(i64::from(at)));
    let send = |name: &str, asked: u32| {
        let update = by_key(name, update_with(&[soa(&zone, Serial::new(asked), |_| {})]));
        let zones = server.run.manager.zones();
        zones.submit_update_while(update, arrives, Client::OF_THE_SERVER, &|| turn)
    };
    let more = send("more", own + 1);
    assert!(
        matches!(more, Err(UpdateFailed::Refused { .. })),
        "{more:?}"
    );
    let done = send("own", own);
    assert!(is_applied(&done), "{done:?}");
    assert_eq!(server.run.serves(), Ok(own));
}

/// A date and a small step pass as before, from a history that began at a small serial.
/// Break: the room is so large that a date does not fit.
#[test]
fn a_usual_step_of_the_serial_passes() {
    let (fixture, keys, serial) = signed();
    let server = keyed(&fixture, &keys);
    assert!(fixture.row().first.value() < 100);
    let zone = server.run.zone();
    for (name, asked) in [("step", serial + 100), ("date", 2_026_122_700)] {
        let change = soa(&zone, Serial::new(asked), |_| {});
        assert!(is_applied(&sent(&server, name, &[change])), "{name}");
        assert_eq!(server.run.serves(), Ok(asked), "{name}");
    }
}

/// Each turn judges the serial again, against the version that serves then. Another update that lands
/// during the run can pass the serial. Then the SOA changes nothing, and the rest of its update gets the
/// next serial. Where the serial is still ahead, the update gets it, from a second run.
/// Breaks: the serial of the first turn is kept. The run of the first turn is taken.
#[test]
fn each_turn_judges_the_serial_again() {
    for (passes, serves) in [(true, 151), (false, 100)] {
        let (fixture, keys, serial) = signed();
        let server = keyed(&fixture, &keys);
        let zone = server.run.zone();
        let own = soa(&zone, Serial::new(serial + 100), |_| {});
        let other = match passes {
            true => update_with(&[soa(&zone, Serial::new(serial + 150), |_| {})]),
            false => add("c", 9),
        };
        let (hooked, runs) = outside(move |manager| {
            let at = UnixSeconds::new(NOW + 70);
            let zones = manager.zones();
            let other = by_key("other", other);
            let done = zones.submit_update_while(other, at, Client::OF_THE_SERVER, &|| at);
            assert!(is_applied(&done), "{done:?}");
        });
        let done = sent(&server, "b", &[own, address("b", 9)]);
        assert!(is_applied(&done), "{passes}: {done:?}");
        assert_eq!(runs.get(), 2, "{passes}");
        drop(hooked);
        assert_eq!(server.run.serves(), Ok(serial + serves), "{passes}");
        assert!(server.has("b"), "{passes}");
        assert_eq!(server.has("c"), !passes);
    }
}

/// An SOA that another update passed during its run leaves nothing to write.
/// Break: the turn that finds a run writes with no judgment.
#[test]
fn a_serial_that_is_passed_during_the_run_writes_nothing() {
    let (fixture, keys, serial) = signed();
    let server = keyed(&fixture, &keys);
    let zone = server.run.zone();
    let own = soa(&zone, Serial::new(serial + 100), |_| {});
    let other = update_with(&[soa(&zone, Serial::new(serial + 100), |_| {})]);
    let earlier = frames(&fixture);
    let (_hooked, runs) = outside(move |manager| {
        let at = UnixSeconds::new(NOW + 70);
        let other = by_key("other", other);
        let zones = manager.zones();
        let done = zones.submit_update_while(other, at, Client::OF_THE_SERVER, &|| at);
        assert!(is_applied(&done), "{done:?}");
    });
    let done = sent(&server, "b", &[own]);
    assert!(matches!(done, Ok(UpdateDone::Unchanged)), "{done:?}");
    assert_eq!((runs.get(), frames(&fixture)), (1, earlier + 1));
    assert_eq!(server.run.serves(), Ok(serial + 100));
}

/// A stop after the frame of an update that asks for a serial. The start serves the prepared version
/// with that serial. Where the version is lost, the frame gives the records and the serial of the source.
/// The zone takes the next serial of its row, or the one of the source where that is ahead. No client heard
/// of the one asked for.
/// Breaks: the frame carries the serial asked for. The start takes back the frame.
#[test]
fn a_lost_version_does_not_take_the_serial_asked_for() {
    for case in ["kept", "source behind", "source ahead"] {
        let (fixture, keys, _) = signed();
        let more = match case {
            "source ahead" => "serial = \"unixtime\"\n",
            _ => "",
        };
        let server = keyed_with(&fixture, &keys, more);
        if case == "source behind" {
            let zone = server.run.zone();
            let far = zone.served_soa().serial.plus(50);
            assert!(is_applied(&sent(
                &server,
                "far",
                &[soa(&zone, far, |_| {})]
            )));
        }
        let zone = server.run.zone();
        let (source, row) = (zone.soa().serial, fixture.serial());
        let ahead = soa(&zone, Serial::new(row + 100), |soa| soa.minimum = 60);
        STOP_AFTER.set(Some(Step::Frame));
        let changes = [ahead, address("b", 9)];
        let stopped = catch_unwind(AssertUnwindSafe(|| sent(&server, "b", &changes)));
        assert!(stopped.is_err());
        assert_eq!(fixture.serial(), row, "{case}");
        drop(server);
        if case != "kept" {
            std::fs::remove_file(fixture.path(Which::Next)).unwrap();
        }

        let server = Updated::of(&fixture, &keys);
        let renewed = server.run.renew(T0);
        let (from, serves) = match case {
            "kept" => (source.plus(1).value(), row + 100),
            "source behind" => (source.plus(1).value(), row + 1),
            _ => {
                let at = u32::try_from(NOW + 70).unwrap();
                assert!(at > row + 100, "{case}");
                (at, at)
            }
        };
        if case != "kept" {
            assert_eq!(moved(&renewed), serves, "{case}");
        }
        assert_eq!(server.run.serves(), Ok(serves), "{case}");
        assert_eq!(fixture.serial(), serves, "{case}");
        let zone = server.run.zone();
        assert_eq!(zone.soa().serial.value(), from, "{case}");
        assert_eq!(zone.served_soa().minimum, 60, "{case}");
        assert!(server.has("b"), "{case}");
        assert_eq!(server.state("b"), CommandState::Activated, "{case}");
        assert!(!server.shares.is_in_doubt(), "{case}");
        assert!(is_applied(&server.send("d", 9)), "{case}");
        assert_eq!(server.run.serves(), Ok(serves + 1), "{case}");
    }
}

/// The difference of an update holds each served record that changed, and not the owners of the update
/// alone: a new MINIMUM changes each record of the chain, and a cut above a name takes the signatures and
/// the NSEC record of that name away. The same where a later turn ends the update.
/// Breaks: the difference walks the owners of the update. The later turn starts the list again.
#[test]
fn the_difference_of_an_update_holds_each_served_record_that_changed() {
    let server_of = |name: &str| RData::Ns(self::name(name));
    for is_later in [false, true] {
        let (fixture, keys, _) = signed();
        let mut server = keyed(&fixture, &keys);
        server.run.manager = (server.run.manager).with_difference_lists(DifferenceLists::Kept);
        // A list keeps no difference that is larger than the whole zone, so one wide set makes room.
        let wide = (0..20).map(|at| {
            let mut text = vec![200; 201];
            text[1] = at;
            let text = dns_proto::TxtData::new(&text).unwrap().into_owned();
            UpdateRecord::Add(record("wide", RData::Txt(text)))
        });
        let first: Vec<_> = wide.chain([address("host.sub", 7)]).collect();
        assert!(is_applied(&sent(&server, "first", &first)));
        let zone = server.run.zone();
        let next = zone.served_soa().serial.plus(5);
        let cut = record("sub", server_of("host.sub"));
        let steps = [
            ("minimum", soa(&zone, next, |soa| soa.minimum = 60), "x"),
            ("cut", UpdateRecord::Add(cut.clone()), "host.sub"),
            ("no cut", UpdateRecord::DeleteRecord(cut), "host.sub"),
        ];
        for (at, (case, change, other)) in steps.into_iter().enumerate() {
            let says = (case, is_later);
            let before = server.run.zone();
            let id = format!("d{at}");
            let done = match is_later {
                false => sent(&server, &id, &[change]),
                true => {
                    let done = server.send_command(by_key(&id, update_with(&[change])), &|| {
                        state(&fixture, NO_ROW);
                        Some(server.shares.one())
                    });
                    assert!(is_not_known(&done), "{says:?}: {done:?}");
                    state(&fixture, "DROP TRIGGER no_row");
                    let signing = server.run.manager.zones().signing();
                    signing.settle_open(UnixSeconds::new(NOW + 80));
                    Ok(UpdateDone::Applied)
                }
            };
            assert!(is_applied(&done), "{says:?}: {done:?}");
            let zones = server.run.live.snapshot().zones.clone();
            let after = zones.iter().find(|zone| *zone.id() == self::id()).unwrap();
            assert!(
                after
                    .served_soa()
                    .serial
                    .is_ahead_of(before.served_soa().serial)
            );
            let list = zones.differences(after).unwrap();
            let from = list.since(before.served_soa().serial);
            let from = from.unwrap_or_else(|| panic!("{says:?}: {:?}", list.started()));
            assert_eq!(from.len(), 1, "{says:?}");
            let got = apply_strict(&Secondary::of(&before), from.iter().map(AsRef::as_ref));
            assert_eq!(got.unwrap(), Secondary::of(after), "{says:?}");
            // An owner that the update does not name is in the difference.
            let moved = from
                .iter()
                .flat_map(|one| one.deleted().iter().chain(one.added()));
            let mut others = moved.filter(|record| match other {
                "x" => record.name == name("ns"),
                other => record.name == name(other),
            });
            assert!(
                others.any(|record| record.record_type() == RecordType::NSEC),
                "{says:?}"
            );
        }
    }
}
