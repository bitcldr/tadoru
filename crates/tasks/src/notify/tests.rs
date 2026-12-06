//! The states and the transitions of the plan, with the instants and the places that each test
//! gives, each rule beside its control.

use super::*;
use dns_proto::Serial;

const T: &str = "192.0.2.53:53";

fn at(t0: Instant, seconds: u64) -> Instant {
    t0 + Duration::from_secs(seconds)
}

fn target(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn zone(n: u32) -> ZoneId {
    ZoneId::new(&format!("z{n}")).unwrap()
}

fn apex(n: u32) -> Name<'static> {
    Name::from_text(&format!("z{n}.test.")).unwrap()
}

/// The zone `z<n>` at its serial, with a REFRESH of one hour, notifying `targets`.
fn sender(n: u32, serial: u32, targets: &[&str]) -> Sender {
    Sender {
        zone: zone(n),
        apex: apex(n),
        serial: Serial::new(serial),
        serving: 1,
        refresh: Duration::from_secs(3600),
        targets: targets.iter().map(|one| target(one)).collect(),
    }
}

fn aim(n: u32, to: &str) -> Aim {
    Aim {
        zone: zone(n),
        apex: apex(n),
        target: target(to),
    }
}

fn none(_: IpAddr) -> TransferPlaces {
    TransferPlaces::default()
}

fn transfers(address: usize, prefix: usize) -> impl Fn(IpAddr) -> TransferPlaces {
    move |_| TransferPlaces { address, prefix }
}

/// The zones of `starts`, in their order.
fn zones(starts: &[Start]) -> Vec<String> {
    starts
        .iter()
        .map(|start| start.aim.zone.as_str().to_owned())
        .collect()
}

/// A change of times alone keeps the serial, and starts no round. Control: a change of the
/// serial starts one change round.
#[test]
fn only_a_change_of_the_serial_starts_a_round() {
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    rounds.observe(&[sender(1, 7, &[T])], t0);
    let first = rounds.due(t0, none).starts;
    assert_eq!(first.len(), 1);
    assert_eq!(
        (first[0].serial, first[0].kind),
        (Serial::new(7), Kind::Start)
    );
    assert!(rounds.end(first[0].round, End::Other, at(t0, 1)));
    rounds.observe(&[sender(1, 7, &[T])], at(t0, 100));
    assert_eq!(rounds.due(at(t0, 100), none).starts, vec![]);
    assert_eq!(rounds.view(&aim(1, T)), Some(View::Idle(7)));
    rounds.observe(&[sender(1, 8, &[T])], at(t0, 200));
    let next = rounds.due(at(t0, 200), none).starts;
    assert_eq!(next.len(), 1);
    assert_eq!(
        (next[0].serial, next[0].kind),
        (Serial::new(8), Kind::Change)
    );
}

/// A zone whose number of serving moved stopped and served again between two reads: an idle entry
/// at the same serial starts a start round, and a round in flight is cancelled as a zone that left,
/// with a start round after it. Control: the same serial at the same number starts nothing. Break:
/// keep the entry whatever its number, and nothing starts.
#[test]
fn a_zone_that_serves_again_at_the_same_serial_starts_a_start_round() {
    let again = |serial, serving| Sender {
        serving,
        ..sender(1, serial, &[T])
    };
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    rounds.observe(&[again(7, 1)], t0);
    let first = rounds.due(t0, none).starts;
    assert!(rounds.end(first[0].round, End::Other, at(t0, 1)));
    assert_eq!(rounds.observe(&[again(7, 1)], at(t0, 100)), vec![]);
    assert_eq!(rounds.due(at(t0, 100), none).starts, vec![], "the control");

    assert_eq!(rounds.observe(&[again(7, 4)], at(t0, 200)), vec![]);
    let served = rounds.due(at(t0, 200), none).starts;
    assert_eq!(served.len(), 1);
    assert_eq!(
        (served[0].serial, served[0].kind),
        (Serial::new(7), Kind::Start)
    );

    let cancelled = rounds.observe(&[again(7, 9)], at(t0, 210));
    assert_eq!(
        cancelled,
        vec![Cancelled {
            round: served[0].round,
            aim: aim(1, T),
            serial: Serial::new(7),
            left: Left::Zone,
        }]
    );
    let next = rounds.due(at(t0, 230), none).starts;
    assert_eq!(next.len(), 1, "a start round after the cancelled one");
    assert_eq!(next[0].kind, Kind::Start);
    assert_ne!(next[0].round, served[0].round);
    assert!(
        !rounds.end(served[0].round, End::Other, at(t0, 231)),
        "the cancelled round is not the new one"
    );
}

/// Three zones of one target: two rounds start, and the third waits while both are in flight,
/// with its start back at 15 seconds. When one round ends, it starts.
#[test]
fn a_third_round_of_one_address_waits_for_a_place() {
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    rounds.observe(&[1, 2, 3].map(|n| sender(n, 1, &[T])), t0);
    let due = rounds.due(t0, none);
    assert_eq!(zones(&due.starts), ["z1", "z2"]);
    assert_eq!(due.wake, Some(at(t0, 15)));
    assert_eq!(rounds.due(at(t0, 20), none).starts, vec![]);
    rounds.end(due.starts[0].round, End::Other, at(t0, 20));
    assert_eq!(zones(&rounds.due(at(t0, 20), none).starts), ["z3"]);
}

/// A round that a reply ended holds its place for 30 seconds, and the plan wakes at
/// its end. The control is the test above, where any other end frees the place at once.
#[test]
fn a_round_that_a_reply_ended_holds_its_place_for_the_claim() {
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    rounds.observe(&[1, 2, 3].map(|n| sender(n, 1, &[T])), t0);
    let started = rounds.due(t0, none).starts;
    rounds.end(started[0].round, End::Replied, at(t0, 20));
    let due = rounds.due(at(t0, 20), none);
    assert_eq!(due.starts, vec![]);
    assert_eq!(due.wake, Some(at(t0, 50)));
    assert_eq!(rounds.due(at(t0, 49), none).starts, vec![]);
    assert_eq!(zones(&rounds.due(at(t0, 50), none).starts), ["z3"]);
}

/// Two rounds in flight to one address fill its prefix too. A round to another prefix starts
/// beside them. Control: another address of the same prefix waits.
#[test]
fn a_round_of_another_prefix_does_not_wait() {
    for (other, starts) in [("198.51.100.53:53", 3), ("192.0.2.54:53", 2)] {
        let t0 = Instant::now();
        let mut rounds = Rounds::default();
        rounds.observe(
            &[
                sender(1, 1, &[T]),
                sender(2, 1, &[T]),
                sender(3, 1, &[other]),
            ],
            t0,
        );
        assert_eq!(rounds.due(t0, none).starts.len(), starts, "{other}");
    }
}

/// A transfer in flight holds a place, of the address or of the prefix, and the plan reads the
/// places again after a second. Control: no transfer, and both rounds start.
#[test]
fn a_transfer_in_flight_holds_a_place() {
    for (address, prefix, starts) in [(0, 0, 2), (1, 1, 1), (0, 1, 1), (2, 2, 0), (0, 2, 0)] {
        let t0 = Instant::now();
        let mut rounds = Rounds::default();
        rounds.observe(&[sender(1, 1, &[T]), sender(2, 1, &[T])], t0);
        let due = rounds.due(t0, transfers(address, prefix));
        assert_eq!(due.starts.len(), starts, "{address} {prefix}");
        if starts < 2 {
            assert_eq!(due.wake, Some(at(t0, 1)), "{address} {prefix}");
        }
    }
}

/// A burst of 2 rounds of one address, then one each 15 seconds, whatever the places.
#[test]
fn the_burst_and_the_spacing_of_an_address() {
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    rounds.observe(&[1, 2, 3, 4].map(|n| sender(n, 1, &[T])), t0);
    let mut started = Vec::new();
    for second in [0, 0, 14, 15, 29, 30] {
        let now = at(t0, second);
        let due = rounds.due(now, none);
        for start in &due.starts {
            rounds.end(start.round, End::Other, now);
            started.push((second, start.aim.zone.as_str().to_owned()));
        }
    }
    let at_second = |second, name: &str| (second, name.to_owned());
    assert_eq!(
        started,
        [
            at_second(0, "z1"),
            at_second(0, "z2"),
            at_second(15, "z3"),
            at_second(30, "z4")
        ]
    );
}

/// A burst of 2 rounds of one prefix, then one each 6 seconds, for three addresses of a `/24`.
#[test]
fn the_burst_and_the_spacing_of_a_prefix() {
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    let three = ["192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"];
    rounds.observe(&[sender(1, 1, &three)], t0);
    let first = rounds.due(t0, none);
    assert_eq!(first.starts.len(), 2);
    assert_eq!(first.wake, Some(at(t0, 6)));
    for start in &first.starts {
        rounds.end(start.round, End::Other, t0);
    }
    assert_eq!(rounds.due(at(t0, 5), none).starts, vec![]);
    assert_eq!(rounds.due(at(t0, 6), none).starts.len(), 1);
}

/// A start round waits behind a change round. The start round of `z2` waits from 50 seconds. At
/// 100 seconds one place is free, and the change round of `z1`, which came later, takes it.
/// Control: with two places free, both start, the change round first.
#[test]
fn a_start_round_waits_behind_a_change_round() {
    for (held, expected) in [(1, vec!["z1"]), (0, vec!["z1", "z2"])] {
        let t0 = Instant::now();
        let mut rounds = Rounds::default();
        rounds.observe(&[sender(1, 1, &[T])], t0);
        let first = rounds.due(t0, none).starts;
        rounds.end(first[0].round, End::Other, t0);
        rounds.observe(&[sender(1, 1, &[T]), sender(2, 1, &[T])], at(t0, 50));
        assert_eq!(rounds.due(at(t0, 50), transfers(2, 2)).starts, vec![]);
        rounds.observe(&[sender(1, 2, &[T]), sender(2, 1, &[T])], at(t0, 100));
        let starts = rounds.due(at(t0, 100), transfers(held, held)).starts;
        assert_eq!(zones(&starts), expected, "{held} held");
        assert_eq!(starts[0].kind, Kind::Change);
    }
}

/// A round that waits as long as the REFRESH of its zone is dropped, and the plan wakes at that
/// moment. The serial is then given up: a free place starts no round of it, and the next serial
/// starts one.
#[test]
fn a_round_that_waits_past_refresh_is_dropped() {
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    let mut zone = sender(1, 1, &[T]);
    zone.refresh = Duration::from_secs(60);
    rounds.observe(std::slice::from_ref(&zone), t0);
    let due = rounds.due(t0, transfers(0, 2));
    assert_eq!(due.wake, Some(at(t0, 1)));
    let due = rounds.due(at(t0, 59), transfers(0, 2));
    assert_eq!((due.starts, due.dropped), (vec![], vec![]));
    assert_eq!(due.wake, Some(at(t0, 60)));
    let due = rounds.due(at(t0, 60), transfers(0, 2));
    assert_eq!(
        due.dropped,
        [Dropped {
            aim: aim(1, T),
            serial: Serial::new(1)
        }]
    );
    assert_eq!(rounds.view(&aim(1, T)), Some(View::Idle(1)));
    assert_eq!(rounds.due(at(t0, 61), none).starts, vec![]);
    zone.serial = Serial::new(2);
    rounds.observe(std::slice::from_ref(&zone), at(t0, 70));
    let starts = rounds.due(at(t0, 70), none).starts;
    assert_eq!(
        (starts[0].serial, starts[0].kind),
        (Serial::new(2), Kind::Change)
    );
}

/// A round that reaches its REFRESH while its address has no start left is dropped in the pass,
/// so the round behind it in the same prefix starts at once. `z1` waits from 1 second with a
/// REFRESH of 10, and the address of `z1` has its next start at 15 seconds. At 11 seconds `z1` is
/// dropped, and `z2` starts. Control: with a REFRESH of an hour, `z1` keeps its prefix, and `z2`
/// waits for the wake at 15 seconds. The property test found the first version waiting.
#[test]
fn a_round_dropped_at_its_refresh_frees_its_prefix_in_the_same_pass() {
    for (refresh, starts) in [(10, vec!["z2"]), (3600, vec![])] {
        let t0 = Instant::now();
        let mut rounds = Rounds::default();
        let busy = [sender(3, 1, &[T]), sender(4, 1, &[T])];
        rounds.observe(&busy, t0);
        for start in rounds.due(t0, none).starts {
            rounds.end(start.round, End::Other, t0);
        }
        let mut late = sender(1, 1, &[T]);
        late.refresh = Duration::from_secs(refresh);
        let behind = sender(2, 1, &["192.0.2.54:53"]);
        rounds.observe(&[busy[0].clone(), busy[1].clone(), late, behind], at(t0, 1));
        assert_eq!(rounds.due(at(t0, 1), none).starts, vec![]);
        let due = rounds.due(at(t0, 11), none);
        assert_eq!(zones(&due.starts), starts, "a REFRESH of {refresh}");
        if refresh == 10 {
            assert_eq!(
                due.dropped,
                [Dropped {
                    aim: aim(1, T),
                    serial: Serial::new(1)
                }]
            );
        } else {
            assert_eq!(due.wake, Some(at(t0, 15)));
        }
    }
}

/// A round may wait as long as REFRESH, and never longer (RFC 1996 section 4.3). A round of a
/// REFRESH of 60 seconds waits from 0 behind a transfer. Where the place frees at 60 seconds, the
/// round starts then, and a jitter of one second is cut to nothing, so the first send is at 60
/// seconds. Where it frees at 59.5 seconds, the jitter is cut to half of the 500 ms left. Either
/// way the deadline is 60 seconds.
#[test]
fn a_round_at_its_refresh_starts_and_the_jitter_keeps_the_deadline() {
    for (free, first) in [(60_000, 60_000), (59_500, 59_750)] {
        let t0 = Instant::now();
        let ms = |ms: u64| t0 + Duration::from_millis(ms);
        let mut rounds = Rounds::default();
        let mut zone = sender(1, 1, &[T]);
        zone.refresh = Duration::from_secs(60);
        rounds.observe(&[zone], t0);
        assert_eq!(rounds.due(t0, transfers(2, 2)).starts, vec![]);
        let due = rounds.due(ms(free), none);
        assert_eq!(due.dropped, vec![], "{free}");
        let start = &due.starts[0];
        assert_eq!(start.deadline, at(t0, 60));
        assert_eq!(start.send_at(ms(free), Duration::from_secs(1)), ms(first));
    }
}

/// A zone whose REFRESH is 0 notifies a free target once, at once. Control: a round that a transfer
/// holds back at its exact REFRESH of 60 seconds is dropped then.
#[test]
fn a_refresh_of_zero_sends_at_once_and_a_held_round_is_dropped_at_its_refresh() {
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    let mut zone = sender(1, 1, &[T]);
    zone.refresh = Duration::ZERO;
    rounds.observe(std::slice::from_ref(&zone), t0);
    let due = rounds.due(t0, none);
    assert_eq!((due.starts.len(), due.dropped.len()), (1, 0));
    assert_eq!(due.starts[0].send_at(t0, Duration::from_secs(1)), t0);
    rounds.end(due.starts[0].round, End::Other, at(t0, 1));
    assert_eq!(rounds.due(at(t0, 1), none).starts, vec![]);
    let mut held = sender(2, 1, &[T]);
    held.refresh = Duration::from_secs(60);
    rounds.observe(&[zone, held], at(t0, 2));
    assert_eq!(rounds.due(at(t0, 2), transfers(2, 2)).starts, vec![]);
    let due = rounds.due(at(t0, 62), transfers(2, 2));
    assert_eq!(due.starts, vec![]);
    assert_eq!(
        due.dropped,
        [Dropped {
            aim: aim(2, T),
            serial: Serial::new(1)
        }]
    );
}

/// A change round that cannot start holds back the start rounds of its address and its prefix
/// alone. The change round of `z1` at `192.0.2.53` has no start of its address left at 7 seconds,
/// and its prefix has one. A start round to `198.51.100.53` starts. Control: a start round to
/// `192.0.2.54`, in the prefix of the change round, waits, though its prefix has a start.
#[test]
fn a_held_back_change_round_holds_back_its_own_address_and_prefix_alone() {
    for (other, starts) in [("198.51.100.53:53", vec!["z2"]), ("192.0.2.54:53", vec![])] {
        let t0 = Instant::now();
        let mut rounds = Rounds::default();
        rounds.observe(&[sender(1, 1, &[T]), sender(3, 1, &[T])], t0);
        for start in rounds.due(t0, none).starts {
            rounds.end(start.round, End::Other, t0);
        }
        rounds.observe(
            &[
                sender(1, 2, &[T]),
                sender(3, 1, &[T]),
                sender(2, 1, &[other]),
            ],
            at(t0, 7),
        );
        assert_eq!(
            rounds.view(&aim(1, T)),
            Some(View::Waiting(2, Kind::Change))
        );
        let due = rounds.due(at(t0, 7), none);
        assert_eq!(zones(&due.starts), starts, "{other}");
        assert_eq!(
            rounds.view(&aim(1, T)),
            Some(View::Waiting(2, Kind::Change))
        );
    }
}

/// A newer serial leaves the round in flight to its end, and waits behind it. At the end a round of
/// the newer serial follows, with a new ID.
#[test]
fn a_newer_serial_waits_behind_the_round_in_flight() {
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    rounds.observe(&[sender(1, 1, &[T])], t0);
    let first = rounds.due(t0, none).starts[0].clone();
    assert_eq!(rounds.observe(&[sender(1, 2, &[T])], at(t0, 10)), vec![]);
    let flying = View::Sending {
        round: first.round,
        serial: Serial::new(1),
        behind: Some(2),
    };
    assert_eq!(rounds.view(&aim(1, T)), Some(flying));
    assert_eq!(rounds.due(at(t0, 10), none).starts, vec![]);
    assert!(rounds.end(first.round, End::Other, at(t0, 122)));
    let next = rounds.due(at(t0, 122), none).starts;
    assert_eq!(
        (next[0].serial, next[0].kind),
        (Serial::new(2), Kind::Change)
    );
    assert_ne!(next[0].round, first.round);
}

/// A newer serial replaces the serial of a round that waits, and a start round becomes a change
/// round.
#[test]
fn a_newer_serial_replaces_a_waiting_one() {
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    rounds.observe(&[sender(1, 1, &[T])], t0);
    assert_eq!(rounds.view(&aim(1, T)), Some(View::Waiting(1, Kind::Start)));
    rounds.observe(&[sender(1, 2, &[T])], at(t0, 1));
    assert_eq!(
        rounds.view(&aim(1, T)),
        Some(View::Waiting(2, Kind::Change))
    );
}

/// Ten zones change at once for a target that never answers, each round 122 seconds long. Under a
/// paused clock to 120 seconds, two rounds are in flight, never more. The third starts when the
/// first ends.
#[tokio::test(start_paused = true)]
async fn a_target_that_never_answers_holds_two_rounds_at_most() {
    let mut rounds = Rounds::default();
    let all: Vec<Sender> = (1..=10).map(|n| sender(n, 1, &[T])).collect();
    rounds.observe(&all, Instant::now());
    let mut flying: Vec<(RoundId, Instant)> = Vec::new();
    let mut started = 0;
    for _ in 0..=122 {
        let now = Instant::now();
        for (round, _) in flying.iter().filter(|(_, until)| *until <= now) {
            rounds.end(*round, End::Other, now);
        }
        flying.retain(|(_, until)| *until > now);
        for start in rounds.due(now, none).starts {
            flying.push((start.round, now + Duration::from_secs(122)));
            started += 1;
        }
        assert!(flying.len() <= 2, "{} in flight", flying.len());
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    assert_eq!(started, 4);
}

/// At most 16 rounds are in flight on the server, each to its own prefix. The rest wait, and one
/// starts at the end of another.
#[test]
fn at_most_sixteen_rounds_are_in_flight() {
    let t0 = Instant::now();
    let mut rounds = Rounds::default();
    let ten = |base: u32| -> Vec<String> {
        (base..base + 10)
            .map(|n| format!("10.0.{n}.1:53"))
            .collect()
    };
    let (first, second) = (ten(0), ten(10));
    let (first, second): (Vec<&str>, Vec<&str>) = (
        first.iter().map(String::as_str).collect(),
        second.iter().map(String::as_str).collect(),
    );
    rounds.observe(&[sender(1, 1, &first), sender(2, 1, &second)], t0);
    let started = rounds.due(t0, none).starts;
    assert_eq!(started.len(), 16);
    assert_eq!(rounds.due(t0, none).starts, vec![]);
    rounds.end(started[0].round, End::Other, t0);
    assert_eq!(rounds.due(t0, none).starts.len(), 1);
}

/// A target that a revision takes out cancels its round, and so do a zone that leaves and a zone
/// at another apex. A waiting entry goes with no word. A zone that comes back starts again with a
/// start round, and the end of a cancelled round changes nothing.
#[test]
fn an_entry_goes_with_its_zone_or_its_target() {
    let t0 = Instant::now();
    let other = "198.51.100.53:53";
    let mut rounds = Rounds::default();
    rounds.observe(&[sender(1, 1, &[T, other]), sender(2, 1, &[T])], t0);
    let started = rounds.due(t0, transfers(0, 0)).starts;
    let round_of = |to: &str| {
        started
            .iter()
            .find(|start| start.aim == aim(1, to))
            .map(|start| start.round)
            .unwrap()
    };
    let cancelled = rounds.observe(&[sender(1, 1, &[T]), sender(2, 1, &[T])], at(t0, 1));
    assert_eq!(
        cancelled,
        [Cancelled {
            round: round_of(other),
            aim: aim(1, other),
            serial: Serial::new(1),
            left: Left::Target
        }]
    );
    let mut moved = sender(1, 1, &[T]);
    moved.apex = Name::from_text("moved.test.").unwrap();
    let cancelled = rounds.observe(&[moved.clone()], at(t0, 2));
    assert_eq!(cancelled.len(), 2, "{cancelled:?}");
    assert!(cancelled.iter().all(|one| one.left == Left::Zone));
    assert!(!rounds.end(round_of(T), End::Replied, at(t0, 3)));
    assert_eq!(rounds.aims().count(), 1);
    assert_eq!(
        rounds.view(&Aim {
            apex: moved.apex.clone(),
            ..aim(1, T)
        }),
        Some(View::Waiting(1, Kind::Start))
    );
    rounds.observe(&[], at(t0, 4));
    assert_eq!(rounds.aims().count(), 0);
    rounds.observe(&[sender(1, 1, &[T])], at(t0, 5));
    assert_eq!(rounds.view(&aim(1, T)), Some(View::Waiting(1, Kind::Start)));
}
