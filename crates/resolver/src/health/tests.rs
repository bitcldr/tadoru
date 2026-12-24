use super::*;
use std::net::{Ipv4Addr, SocketAddr};

fn upstreams(count: u8) -> Vec<Upstream> {
    (0..count)
        .map(|n| Upstream::udp([SocketAddr::from((Ipv4Addr::new(192, 0, 2, n + 1), 53))]))
        .collect()
}

fn socket(n: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(192, 0, 2, n + 1), 53))
}

fn address(n: u8) -> Destination {
    Destination::Address(socket(n))
}

/// The numbers of the average at an alpha of 0.2, stated here rather than assumed.
#[test]
fn one_sample_moves_the_average_a_long_way() {
    assert_eq!(
        blend(20_000, 200_000, DEFAULT_ALPHA_PERCENT),
        56_000,
        "20 ms then a 200 ms answer"
    );
    assert_eq!(
        blend(1_000, 2_000_000, DEFAULT_ALPHA_PERCENT),
        400_800,
        "1 ms then a 2 s timeout"
    );
}

#[test]
fn the_first_sample_is_the_average() {
    assert_eq!(blend(0, 1_234, DEFAULT_ALPHA_PERCENT), 1_234);
}

/// An upstream that has never answered is chosen before any comparison,
/// because one that is never chosen never gets a sample and so could never
/// be compared.
#[test]
fn an_upstream_with_no_history_is_tried() {
    let health = UpstreamHealth::new(&upstreams(3));
    let list = upstreams(3);

    assert_eq!(health.choose(&list), 0);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
    assert_eq!(health.choose(&list), 1, "the next one nobody has tried");
    health.record(1, 0, &address(1), "udp", Duration::from_millis(1));
    assert_eq!(health.choose(&list), 2);
}

/// The fastest gets most of the queries, and the others get the rest. All
/// of them would be the bug: an upstream that receives nothing produces no
/// samples, and its average freezes.
#[test]
fn the_fastest_gets_most_and_the_others_get_some() {
    let list = upstreams(2);
    let health = UpstreamHealth::new(&list);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
    health.record(1, 0, &address(1), "udp", Duration::from_millis(200));

    let mut chosen = [0usize; 2];
    for _ in 0..1_000 {
        chosen[health.choose(&list)] += 1;
    }

    assert_eq!(chosen[0], 900, "the fastest takes ninety percent");
    assert_eq!(chosen[1], 100, "and the slower one keeps being sampled");
}

/// Choosing is a decision with a share attached, so one query spends one
/// turn of it. Asking twice per query would halve the share the policy
/// says it gives.
#[test]
fn one_choice_spends_one_turn() {
    let list = upstreams(2);
    let health = UpstreamHealth::new(&list);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
    health.record(1, 0, &address(1), "udp", Duration::from_millis(200));

    // Ninety of the first hundred turns go to the fastest, so the
    // hundredth call is the first that does not.
    for turn in 0..90 {
        assert_eq!(health.choose(&list), 0, "turn {turn}");
    }
    assert_eq!(health.choose(&list), 1, "the ninety-first turn explores");
}

/// With three upstreams the exploring share is split evenly over the two
/// that are not the fastest, rather than all of it going to one.
#[test]
fn the_exploring_share_is_split_over_the_others() {
    let list = upstreams(3);
    let health = UpstreamHealth::new(&list);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
    health.record(1, 0, &address(1), "udp", Duration::from_millis(200));
    health.record(2, 0, &address(2), "udp", Duration::from_millis(300));

    let mut chosen = [0usize; 3];
    for _ in 0..1_000 {
        chosen[health.choose(&list)] += 1;
    }

    assert_eq!(chosen[0], 900);
    assert_eq!(chosen[1], 50, "half of the exploring share");
    assert_eq!(chosen[2], 50, "and the other half");
}

/// One upstream holds several addresses, which are separate machines that
/// fail separately. Measuring them together would let a dead alternate hide
/// behind a healthy primary, or the reverse.
#[test]
fn each_address_of_an_upstream_is_measured_on_its_own() {
    let pair = vec![Upstream::udp([socket(0), socket(1)])];
    let health = UpstreamHealth::new(&pair);

    health.record(0, 0, &address(0), "udp", Duration::from_secs(2));
    assert_eq!(health.smoothed(0), Some(Duration::from_secs(2)));

    // The second address answers quickly, and the upstream is worth what
    // its best address is worth, because a retry moves to that one.
    health.record(0, 1, &address(1), "udp", Duration::from_millis(5));
    assert_eq!(health.smoothed(0), Some(Duration::from_millis(5)));
}

/// An average that truncates cannot rise by less than a whole unit, so a
/// small average stays where it is however slow the samples become.
#[test]
fn a_small_average_can_still_rise() {
    assert_eq!(
        blend(1, 4, DEFAULT_ALPHA_PERCENT),
        2,
        "a fifth of the way from 1 to 4 is 1.6"
    );
    assert_eq!(
        blend(1, 2, DEFAULT_ALPHA_PERCENT),
        1,
        "and a fifth of the way to 2 is 1.2"
    );
}

/// A configured alpha is the alpha the recording path uses.
///
/// Recorded through `UpstreamHealth`, not by calling `blend` directly: the
/// point is that `record` reads `self.alpha` rather than the default, and a
/// test of `blend` alone passes when it does not.
#[test]
fn the_configured_alpha_is_what_records_a_sample() {
    let list = upstreams(1);

    // Two averages built from the same two samples, differing only in alpha.
    let slow = UpstreamHealth::new(&list).with_alpha(1);
    let fast = UpstreamHealth::new(&list).with_alpha(100);
    for health in [&slow, &fast] {
        health.record(0, 0, &address(0), "udp", Duration::from_millis(20));
        health.record(0, 0, &address(0), "udp", Duration::from_millis(200));
    }

    // Alpha 100 forgets everything but the last sample. Alpha 1 barely moves.
    assert_eq!(fast.smoothed(0), Some(Duration::from_millis(200)));
    let slow = slow.smoothed(0).expect("a sample was recorded");
    assert!(
        slow < Duration::from_millis(23),
        "alpha 1 moved the average to {slow:?}, which is the default's work"
    );

    // And the default sits between them, so neither above is the default.
    let plain = UpstreamHealth::new(&list);
    plain.record(0, 0, &address(0), "udp", Duration::from_millis(20));
    plain.record(0, 0, &address(0), "udp", Duration::from_millis(200));
    let plain = plain.smoothed(0).expect("a sample was recorded");
    assert!(
        slow < plain && plain < Duration::from_millis(200),
        "{plain:?}"
    );
}

/// Out of range is clamped rather than obeyed. Zero would freeze an average
/// at its first sample forever, and above 100 it would overshoot.
#[test]
fn an_alpha_outside_its_range_is_clamped() {
    let list = upstreams(1);

    let zero = UpstreamHealth::new(&list).with_alpha(0);
    zero.record(0, 0, &address(0), "udp", Duration::from_millis(20));
    zero.record(0, 0, &address(0), "udp", Duration::from_millis(200));
    assert!(
        zero.smoothed(0).expect("a sample") > Duration::from_millis(20),
        "alpha zero froze the average at its first sample"
    );

    let huge = UpstreamHealth::new(&list).with_alpha(9999);
    huge.record(0, 0, &address(0), "udp", Duration::from_millis(20));
    huge.record(0, 0, &address(0), "udp", Duration::from_millis(200));
    assert_eq!(
        huge.smoothed(0),
        Some(Duration::from_millis(200)),
        "a large alpha overshot instead of clamping to 100"
    );
}

/// The exploring turns of one block are spread over the losers. Sending
/// them all to one meant that with four upstreams two of them waited a
/// hundred queries for a sample.
#[test]
fn one_block_of_exploring_reaches_every_loser() {
    let list = upstreams(4);
    let health = UpstreamHealth::new(&list);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
    for n in 1..4u8 {
        health.record(
            usize::from(n),
            0,
            &address(n),
            "udp",
            Duration::from_millis(100),
        );
    }

    let mut chosen = [0usize; 4];
    // One block of a hundred, which holds ten exploring turns.
    for _ in 0..100 {
        chosen[health.choose(&list)] += 1;
    }

    assert_eq!(chosen[0], 90);
    for (n, count) in chosen.iter().enumerate().skip(1) {
        assert!(*count > 0, "upstream {n} got nothing in a whole block");
    }
}

/// With sixteen measured upstreams, each of the fifteen that are not the fastest gets a turn,
/// and so a fresh sample, within fifteen exploring turns.
#[test]
fn every_one_of_fifteen_losers_gets_a_turn() {
    let list = upstreams(16);
    let health = UpstreamHealth::new(&list);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(1));
    for n in 1..16u8 {
        health.record(
            usize::from(n),
            0,
            &address(n),
            "udp",
            Duration::from_millis(100),
        );
    }
    let mut chosen = [0usize; 16];
    // Two blocks of a hundred hold twenty exploring turns.
    for _ in 0..200 {
        chosen[health.choose(&list)] += 1;
    }
    for (n, count) in chosen.iter().enumerate().skip(1) {
        assert!(*count > 0, "upstream {n} never got a turn");
    }
}

/// A starved upstream that turns fast gets its turn, and its fresh samples win it first place.
#[test]
fn a_starved_upstream_that_turns_fast_wins_first_place() {
    let list = upstreams(16);
    let health = UpstreamHealth::new(&list);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(50));
    for n in 1..16u8 {
        health.record(
            usize::from(n),
            0,
            &address(n),
            "udp",
            Duration::from_secs(2),
        );
    }
    // Upstream 15 now answers in a millisecond, each time it is asked. It gets one turn in
    // every 150 choices, and about seventeen samples bring its average below the 50 of the
    // fastest.
    for _ in 0..3000 {
        let chosen = health.choose(&list);
        let rtt = match chosen {
            15 => Duration::from_millis(1),
            0 => Duration::from_millis(50),
            _ => Duration::from_secs(2),
        };
        let n = u8::try_from(chosen).unwrap();
        health.record(chosen, 0, &address(n), "udp", rtt);
    }
    assert_eq!(health.fastest(), Some(15));
}

/// A timeout is a sample at the timeout value. Skipping it would leave an
/// upstream that never answers looking like one with no history, which is
/// the one thing that gets chosen first.
#[test]
fn a_timeout_counts_against_an_upstream() {
    let list = upstreams(2);
    let health = UpstreamHealth::new(&list);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(20));
    health.record(1, 0, &address(1), "udp", Duration::from_secs(2));

    assert_eq!(health.fastest(), Some(0));
    assert!(health.smoothed(1).unwrap() > Duration::from_secs(1));
}

/// The average is the point: one slow answer from a healthy resolver is
/// normal and must not hand its place to a slower one for good.
#[test]
fn one_slow_answer_does_not_settle_the_matter() {
    let list = upstreams(2);
    let health = UpstreamHealth::new(&list);
    for _ in 0..20 {
        health.record(0, 0, &address(0), "udp", Duration::from_millis(10));
    }
    health.record(1, 0, &address(1), "udp", Duration::from_millis(50));

    // One 200 millisecond answer takes the fast one to 48 milliseconds,
    // which is still ahead of 50.
    health.record(0, 0, &address(0), "udp", Duration::from_millis(200));
    assert_eq!(health.fastest(), Some(0), "one slow answer lost its place");
}

/// Recovery, in the number of samples the constants say it takes. The file
/// works this out as 21 samples for an upstream returning from 2 seconds
/// against a 20 millisecond incumbent.
#[test]
fn a_recovered_upstream_takes_its_place_back() {
    let list = upstreams(2);
    let health = UpstreamHealth::new(&list);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(20));
    health.record(1, 0, &address(1), "udp", Duration::from_secs(2));
    assert_eq!(health.fastest(), Some(0));

    let mut samples = 0;
    while health.fastest() != Some(1) {
        health.record(1, 0, &address(1), "udp", Duration::from_millis(1));
        samples += 1;
        assert!(samples < 100, "recovery took more than the policy allows");
    }
    assert_eq!(samples, 21, "the number the file works out from alpha");
}

/// `now`, `seconds` after the start of `health`.
fn at(health: &UpstreamHealth, seconds: u64) -> Instant {
    health.base + Duration::from_secs(seconds)
}

/// Two claims that read one word, in a fixed interleaving: the first swap wins, the second
/// finds the word moved, and from the word it finds there is nothing left to claim. So two
/// resolutions never probe one upstream at once. Break: write the claim with a store rather
/// than a compare-and-swap, and the second claim wins too.
#[test]
fn two_claims_from_one_word_give_one_probe() {
    let list = upstreams(1);
    let health = UpstreamHealth::new(&list);
    for _ in 0..3 {
        health.heard(0, &address(0), "udp", Heard::Silence(None), at(&health, 0));
    }
    let now = at(&health, 60);
    let lease = Duration::from_secs(2);
    let seen = health.rests[0].load(Ordering::Relaxed);

    let first = health.claim_step(0, seen, now, lease);
    assert!(matches!(first, Ok(Some(_))), "{first:?}");
    let second = health.claim_step(0, seen, now, lease);
    let Err(current) = second else {
        panic!("the second claim won from an old word: {second:?}");
    };
    assert_eq!(health.claim_step(0, current, now, lease), Ok(None));
    assert_eq!(health.claim(0, now, lease), None, "the probe is out");
}

/// The rest belongs to the upstream it was heard of, and a probe of another upstream is no
/// probe of this one. Break: skip the check of the probe's upstream, and the other one rests.
#[test]
fn a_rest_is_the_upstream_s_own() {
    let list = upstreams(2);
    let health = UpstreamHealth::new(&list);
    for upstream in [0, 1] {
        for _ in 0..3 {
            health.heard(
                upstream,
                &address(0),
                "udp",
                Heard::Silence(None),
                at(&health, 0),
            );
        }
    }
    assert!(health.suspect(0) && health.suspect(1));
    assert!(
        !health.resting(0, at(&health, 0)),
        "a suspect does not rest"
    );

    let lease = Duration::from_secs(2);
    let probe = health.claim(0, at(&health, 0), lease).expect("a suspect");
    assert_eq!(
        health.claim(1, at(&health, 0), lease).map(|p| p.upstream),
        Some(1)
    );
    let (_, other) = health.heard(
        1,
        &address(1),
        "udp",
        Heard::Silence(Some(probe)),
        at(&health, 1),
    );
    assert_eq!(other.level(), 0, "not this upstream's probe");
    let (_, own) = health.heard(
        0,
        &address(0),
        "udp",
        Heard::Silence(Some(probe)),
        at(&health, 1),
    );
    assert_eq!(own.level(), 1, "its own failed probe");
    assert!(health.resting(0, at(&health, 60)) && !health.resting(0, at(&health, 61)));
    health.heard(0, &address(0), "udp", Heard::Reply, at(&health, 62));
    assert!(
        !health.suspect(0) && !health.resting(0, at(&health, 62)),
        "a reply ends it"
    );
    assert!(
        !health.resting(5, at(&health, 0)),
        "out of range is healthy"
    );
}

/// Three silences for `upstream` at `seconds`, which make it suspect.
fn suspected(health: &UpstreamHealth, upstream: usize, seconds: u64) {
    for _ in 0..3 {
        health.heard(
            upstream,
            &address(0),
            "udp",
            Heard::Silence(None),
            at(health, seconds),
        );
    }
}

/// A suspect `upstream` whose probe got no answer at `seconds`, so it rests 60 seconds.
fn rested(health: &UpstreamHealth, upstream: usize, seconds: u64) {
    suspected(health, upstream, seconds);
    let probe = health.claim(upstream, at(health, seconds), Duration::from_secs(2));
    assert!(probe.is_some(), "a suspect is due its probe");
    health.heard(
        upstream,
        &address(0),
        "udp",
        Heard::Silence(probe),
        at(health, seconds),
    );
}

const LEASE: Option<Duration> = Some(Duration::from_secs(2));

/// A writer of log lines that keeps what it is given.
#[derive(Clone, Default)]
struct Kept(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Kept {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// An upstream that never answers warns as its rest starts and at each rest that grows, the
/// one that reaches the longest rest included. Each later probe that gets no answer logs at
/// debug, and a reply logs that it answered again. Breaks: a warning at each probe of the
/// longest rest; no warning where the longest rest begins.
#[test]
fn an_upstream_at_its_longest_rest_warns_once() {
    crate::scripted::registered_beside();
    let health = UpstreamHealth::new(&upstreams(1));
    let kept = Kept::default();
    let writer = {
        let kept = kept.clone();
        move || kept.clone()
    };
    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        rested(&health, 0, 0);
        for _ in 0..6 {
            let now = u64::from(health.rest(0).until());
            let probe = health.claim(0, at(&health, now), Duration::from_secs(2));
            assert!(probe.is_some(), "the probe is due at the end of the rest");
            health.heard(
                0,
                &address(0),
                "udp",
                Heard::Silence(probe),
                at(&health, now),
            );
        }
        let now = u64::from(health.rest(0).until());
        health.heard(0, &address(0), "udp", Heard::Reply, at(&health, now));
    });
    let text = String::from_utf8(kept.0.lock().unwrap().clone()).unwrap();
    let lines = |level: &str, words: &str| {
        text.lines()
            .filter(|line| line.contains(level) && line.contains(words))
            .count()
    };
    assert_eq!(lines("WARN", "nor the server's own question"), 1, "{text}");
    assert_eq!(lines("WARN", "so it rests again"), 2, "{text}");
    assert_eq!(lines("WARN", "so it rests the longest rest"), 1, "{text}");
    assert_eq!(
        lines("DEBUG", "at its longest rest got no answer"),
        3,
        "{text}"
    );
    assert_eq!(lines("WARN", ""), 4, "{text}");
    assert_eq!(lines("INFO", "answered again"), 1, "{text}");
}

/// The upstreams at rest go after the others, and the first of the others is the fastest of
/// them. Break: give `choose_among` every upstream, and the resting one leads.
#[test]
fn the_upstreams_at_rest_go_after_the_others() {
    let list = upstreams(3);
    let health = UpstreamHealth::new(&list);
    for (n, millis) in [(0u8, 1), (1, 5), (2, 9)] {
        health.record(
            usize::from(n),
            0,
            &address(n),
            "udp",
            Duration::from_millis(millis),
        );
    }
    let order = |health: &UpstreamHealth| health.order(&list, at(health, 1), LEASE).unwrap();
    assert_eq!(order(&health).upstreams, [0, 1, 2], "the control");
    rested(&health, 0, 1);
    let rest = order(&health);
    assert_eq!(rest.upstreams, [1, 2, 0]);
    assert_eq!(rest.probe, None, "the rest is not over");
}

/// An upstream at rest takes no explore turn: that turn is the one that cost a client a
/// timeout. Break: explore over every upstream, and the resting one gets 50.
#[test]
fn the_explore_share_skips_an_upstream_at_rest() {
    let list = upstreams(3);
    let health = UpstreamHealth::new(&list);
    for (n, millis) in [(0u8, 1), (1, 200), (2, 300)] {
        health.record(
            usize::from(n),
            0,
            &address(n),
            "udp",
            Duration::from_millis(millis),
        );
    }
    rested(&health, 2, 0);
    let mut first = [0usize; 3];
    for _ in 0..1_000 {
        first[health
            .order(&list, at(&health, 1), LEASE)
            .unwrap()
            .upstreams[0]] += 1;
    }
    assert_eq!(first, [900, 100, 0]);
}

/// A route of one upstream at rest sends nothing until the rest is over, and then one probe
/// alone. A call that may not claim one sends nothing. Break: give the rotation where every
/// upstream rests, and the first call asks.
#[test]
fn one_upstream_at_rest_sends_nothing_until_its_probe() {
    let list = upstreams(1);
    let health = UpstreamHealth::new(&list);
    rested(&health, 0, 0);
    assert_eq!(health.order(&list, at(&health, 10), LEASE), None, "at rest");
    assert_eq!(health.order(&list, at(&health, 61), None), None, "no claim");
    let probe = health
        .order(&list, at(&health, 61), LEASE)
        .expect("the probe");
    assert_eq!(probe.upstreams, Vec::<usize>::new(), "the probe alone");
    assert_eq!(probe.probe.map(|probe| probe.upstream), Some(0));
    assert_eq!(
        health.order(&list, at(&health, 61), LEASE),
        None,
        "it is out"
    );
}

/// A route whose every upstream rests sends one probe at a time, not one per upstream.
/// Break: take the lease of the route with a store, and the second call probes the other.
#[test]
fn a_route_at_rest_sends_one_probe_at_a_time() {
    let list = upstreams(2);
    let health = UpstreamHealth::new(&list);
    rested(&health, 0, 0);
    rested(&health, 1, 0);
    assert!(
        health.order(&list, at(&health, 61), LEASE).is_some(),
        "one probe"
    );
    assert_eq!(
        health.order(&list, at(&health, 61), LEASE),
        None,
        "and no second"
    );
    assert!(
        health.order(&list, at(&health, 65), LEASE).is_some(),
        "the lease ran out"
    );
}

/// A probe given back frees its upstream and the lease of its route, so the next order of a
/// route at rest claims the probe again. A second give-back of the same probe, after another
/// resolution claimed it again, frees nothing, the lease of the route included. Break: skip the
/// lease of the route in `release`, and the next order finds the probe out. Break: give the
/// lease of the route back whether or not the claim went back, and the stale give-back frees
/// the lease of the new probe.
#[test]
fn a_probe_given_back_frees_its_upstream_and_its_route() {
    let list = upstreams(2);
    let health = UpstreamHealth::new(&list);
    rested(&health, 0, 0);
    rested(&health, 1, 0);
    let now = at(&health, 61);
    let first = health
        .order(&list, now, LEASE)
        .and_then(|order| order.probe)
        .expect("the probe");
    assert_eq!(health.order(&list, now, LEASE), None, "it is out");
    health.release(first);
    let second = health
        .order(&list, now, LEASE)
        .and_then(|order| order.probe)
        .expect("given back, it goes again");
    assert_eq!(
        second.upstream, first.upstream,
        "the one that waited longest"
    );
    health.release(first);
    assert!(
        health.resting(second.upstream, now),
        "the stale give-back left the new claim"
    );
    assert_eq!(
        health.order(&list, now, LEASE),
        None,
        "and the route's lease"
    );
}

/// A suspect upstream stays in the order and gets its probe claimed once. So does one whose
/// rest is over, which goes after the others. Break: claim no probe of a suspect, and the
/// first order carries none.
#[test]
fn a_suspect_or_a_rest_that_is_over_gets_one_probe() {
    let list = upstreams(2);
    let health = UpstreamHealth::new(&list);
    suspected(&health, 0, 0);
    let first = health.order(&list, at(&health, 0), LEASE).unwrap();
    assert_eq!(first.probe.map(|probe| probe.upstream), Some(0));
    assert_eq!(first.upstreams, [0, 1], "a suspect does not rest");
    assert_eq!(
        health.order(&list, at(&health, 0), LEASE).unwrap().probe,
        None,
        "out"
    );

    let health = UpstreamHealth::new(&list);
    rested(&health, 0, 0);
    let due = health.order(&list, at(&health, 61), LEASE).unwrap();
    assert_eq!(
        (due.upstreams, due.probe.map(|probe| probe.upstream)),
        (vec![1, 0], Some(0))
    );
}

/// A reply that clears the only rest between the read of the rests and the claim leaves the
/// claim with nothing to take. The order reads the rests again, and the upstream answers the
/// question. Break: give up where the claim finds nothing, and the question fails `resting`.
#[test]
fn a_reply_between_the_read_and_the_claim_fails_no_question() {
    let list = upstreams(1);
    let health = UpstreamHealth::new(&list);
    rested(&health, 0, 0);
    let now = at(&health, 61);
    let seen = vec![health.rest(0)];
    health.heard(0, &address(0), "udp", Heard::Reply, now);
    let order = health
        .order_seen(&list, now, LEASE, seen)
        .expect("an order");
    assert_eq!((order.upstreams, order.probe), (vec![0], None));
}

/// A suspicion, the rest its probe starts and every failed probe after it are counted once
/// each, under the route, the address and the protocol, the probes at the longest rest
/// included. The silences of a live rest are not. Break: count a probe only where the level
/// grows, and the probe at the cap is not counted: 4 rests, not 5.
#[test]
fn a_rest_is_counted_under_its_route() {
    let list = upstreams(1);
    let health = UpstreamHealth::new(&list).with_route("home.lan.");
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let lease = Duration::from_secs(2);
    metrics::with_local_recorder(&recorder, || {
        for _ in 0..8 {
            health.heard(0, &address(0), "udp", Heard::Silence(None), at(&health, 0));
        }
        let mut now = 0;
        for _ in 0..5 {
            let probe = health.claim(0, at(&health, now), lease);
            assert!(probe.is_some(), "due at {now}");
            health.heard(
                0,
                &address(0),
                "udp",
                Heard::Silence(probe),
                at(&health, now),
            );
            now += 300;
        }
    });
    let rendered = handle.render();
    // Sorted, because the recorder renders its series in no fixed order.
    let mut series: Vec<&str> = rendered
        .lines()
        .filter(|line| line.starts_with("dns_upstream_"))
        .collect();
    series.sort_unstable();
    let labels = "{route=\"home.lan.\",upstream=\"192.0.2.1:53\",protocol=\"udp\"}";
    assert_eq!(
        series,
        [
            format!("dns_upstream_rests_total{labels} 5"),
            format!("dns_upstream_suspects_total{labels} 1"),
        ]
    );
}

#[test]
fn one_upstream_is_always_the_choice() {
    let list = upstreams(1);
    let health = UpstreamHealth::new(&list);
    assert_eq!(health.choose(&list), 0);
    health.record(0, 0, &address(0), "udp", Duration::from_secs(5));
    assert_eq!(health.choose(&list), 0, "there is nowhere else to go");
}

/// Each choice carries the branch that made it. Two upstreams with samples, the second the
/// fastest: over 100 turns from a counter at 0, the first 90 are `Fastest` on it and the last
/// 10 are `Explore` on the other. One upstream open is `Only`, and an open upstream with no
/// sample is `Unknown`, ahead of any comparison. Break: read the counter again after the choice
/// to name the reason, and turn 89 reads 90 and says `Explore` of the fastest.
#[test]
fn each_choice_carries_the_branch_that_made_it() {
    let list = upstreams(3);
    let health = UpstreamHealth::new(&list);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(30));
    health.record(1, 0, &address(1), "udp", Duration::from_millis(10));
    let both = [true, true, false];
    let choices: Vec<Choice> = (0..100).map(|_| health.choose_among(&both)).collect();
    let fastest = Choice {
        index: 1,
        reason: Reason::Fastest,
    };
    let explore = Choice {
        index: 0,
        reason: Reason::Explore,
    };
    assert_eq!(choices[..90], [fastest; 90]);
    assert_eq!(choices[90..], [explore; 10]);
    assert_eq!(
        health.choose_among(&[false, true, false]),
        Choice {
            index: 1,
            reason: Reason::Only
        }
    );
    assert_eq!(
        health.choose_among(&[true, true, true]),
        Choice {
            index: 2,
            reason: Reason::Unknown
        }
    );
}

/// Choices made at once on several threads each name their own branch: a `Fastest` choice is
/// the fastest upstream, an `Explore` one is not, and the counter gives the shares exactly,
/// 900 and 100 of 1000. Break: name the reason from a second read of the counter, and a
/// choice of the fastest is named `Explore` where another thread moved the counter between.
#[test]
fn choices_at_once_each_name_their_own_branch() {
    let list = upstreams(3);
    let health = UpstreamHealth::new(&list);
    for (n, millis) in [(0u8, 10), (1, 20), (2, 30)] {
        health.record(
            usize::from(n),
            0,
            &address(n),
            "udp",
            Duration::from_millis(millis),
        );
    }
    let open = [true; 3];
    let choices: Vec<Choice> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    (0..250)
                        .map(|_| health.choose_among(&open))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
            .collect()
    });
    let mut shares = [0usize; 2];
    for choice in choices {
        match choice.reason {
            Reason::Fastest => {
                assert_eq!(choice.index, 0, "{choice:?}");
                shares[0] += 1;
            }
            Reason::Explore => {
                assert_ne!(choice.index, 0, "{choice:?}");
                shares[1] += 1;
            }
            other => panic!("no such branch here: {other:?}"),
        }
    }
    assert_eq!(shares, [900, 100]);
}

/// An order says it samples where its first upstream was chosen to take a sample, and each
/// order says it of its own choice: the one that claims a probe, and the one read again after
/// the probe, as `Schedule::start` reads it. Upstream 0 rests and is due its probe, 1 is the
/// fastest of the other two. At the turn of the counter 89, the order claims the probe of 0
/// and leads with 1, no sample. The order read after it is turn 90, a turn of exploration,
/// and leads with 2, a sample. A route with an upstream with no sample samples too, and the
/// same route with every sample does not at turn 0. Break: set `sampling` to false in
/// `order_seen`.
#[test]
fn an_order_samples_where_its_own_choice_did() {
    let list = upstreams(3);
    let health = UpstreamHealth::new(&list);
    for (n, millis) in [(1u8, 10), (2, 30)] {
        health.record(
            usize::from(n),
            0,
            &address(n),
            "udp",
            Duration::from_millis(millis),
        );
    }
    rested(&health, 0, 0);
    health.choices.store(89, Ordering::Relaxed);
    let claimed = health.order(&list, at(&health, 61), LEASE).unwrap();
    assert_eq!(claimed.probe.map(|probe| probe.upstream), Some(0));
    assert_eq!((claimed.upstreams[0], claimed.sampling), (1, false));
    let after = health.order(&list, at(&health, 61), None).unwrap();
    assert_eq!(after.probe, None);
    assert_eq!((after.upstreams[0], after.sampling), (2, true));

    let list = upstreams(2);
    let health = UpstreamHealth::new(&list);
    health.record(0, 0, &address(0), "udp", Duration::from_millis(10));
    let unknown = health.order(&list, at(&health, 1), None).unwrap();
    assert_eq!((unknown.upstreams[0], unknown.sampling), (1, true));
    health.record(1, 0, &address(1), "udp", Duration::from_millis(30));
    let known = health.order(&list, at(&health, 1), None).unwrap();
    assert_eq!((known.upstreams[0], known.sampling), (0, false));
}

/// A lone open upstream with no sample is `Unknown`, not `Only`, so its order samples and a
/// race sends it alone. No counter moves. Break: return `Only` for one open upstream before the
/// check of a sample, as the first version did.
#[test]
fn a_lone_open_upstream_with_no_sample_is_a_sample() {
    let list = upstreams(3);
    let health = UpstreamHealth::new(&list);
    assert_eq!(
        health.choose_among(&[true, false, false]),
        Choice {
            index: 0,
            reason: Reason::Unknown
        }
    );
    rested(&health, 1, 0);
    rested(&health, 2, 0);
    let order = health.order(&list, at(&health, 1), None).unwrap();
    assert_eq!((order.upstreams, order.sampling), (vec![0, 1, 2], true));
    assert_eq!(health.choices.load(Ordering::Relaxed), 0);
}

/// The order and its `sampling` for every pattern of rests over three upstreams, at the turns
/// 0, 89, 90, 99 and 100 of the counter, and how far each order moves the two counters, all
/// against literals. The averages are 10, 20 and 30 ms, so the first open upstream by speed is
/// the fastest. A turn of exploration takes the first open upstream that is not the fastest,
/// because `explores` starts at 0. Where one upstream is open, nothing is compared and no
/// counter moves. Where all three rest, no order may be asked. The last rows give upstream 2 no
/// sample: it leads the order, alone open or not, and no counter moves. Break: move the
/// `fetch_add` of `choices` above the check of a sample, and the counters of the rows of one
/// open upstream and of no sample move.
#[test]
fn every_pattern_of_rests_gives_its_order_and_moves_its_counters() {
    // The order, whether it samples, and the moves of `choices` and `explores`.
    type Expected = Option<(Vec<usize>, bool, (u64, u64))>;
    let fastest = |order: Vec<usize>| Some((order, false, (1, 0)));
    let explore = |order: Vec<usize>| Some((order, true, (1, 1)));
    let only = |order: Vec<usize>| Some((order, false, (0, 0)));
    let unknown = |order: Vec<usize>| Some((order, true, (0, 0)));
    // Each row: the upstreams at rest, whether 2 has a sample, and the order at a turn of the
    // fastest (0, 89, 100) and at a turn of exploration (90, 99).
    let rows: Vec<(Vec<usize>, bool, Expected, Expected)> = vec![
        (vec![], true, fastest(vec![0, 1, 2]), explore(vec![1, 2, 0])),
        (
            vec![0],
            true,
            fastest(vec![1, 2, 0]),
            explore(vec![2, 1, 0]),
        ),
        (
            vec![1],
            true,
            fastest(vec![0, 2, 1]),
            explore(vec![2, 0, 1]),
        ),
        (
            vec![2],
            true,
            fastest(vec![0, 1, 2]),
            explore(vec![1, 0, 2]),
        ),
        (vec![0, 1], true, only(vec![2, 0, 1]), only(vec![2, 0, 1])),
        (vec![0, 2], true, only(vec![1, 2, 0]), only(vec![1, 2, 0])),
        (vec![1, 2], true, only(vec![0, 1, 2]), only(vec![0, 1, 2])),
        (vec![0, 1, 2], true, None, None),
        (
            vec![],
            false,
            unknown(vec![2, 0, 1]),
            unknown(vec![2, 0, 1]),
        ),
        (
            vec![0, 1],
            false,
            unknown(vec![2, 0, 1]),
            unknown(vec![2, 0, 1]),
        ),
        (
            vec![1],
            false,
            unknown(vec![2, 0, 1]),
            unknown(vec![2, 0, 1]),
        ),
    ];
    let list = upstreams(3);
    for (resting, sampled, at_fastest, at_explore) in rows {
        for turn in [0u64, 89, 90, 99, 100] {
            let health = UpstreamHealth::new(&list);
            health.record(0, 0, &address(0), "udp", Duration::from_millis(10));
            health.record(1, 0, &address(1), "udp", Duration::from_millis(20));
            if sampled {
                health.record(2, 0, &address(2), "udp", Duration::from_millis(30));
            }
            for upstream in &resting {
                rested(&health, *upstream, 0);
            }
            health.choices.store(turn, Ordering::Relaxed);
            let order = health.order(&list, at(&health, 1), None);
            let moved = (
                health.choices.load(Ordering::Relaxed) - turn,
                health.explores.load(Ordering::Relaxed),
            );
            let got = order.map(|order| (order.upstreams, order.sampling, moved));
            let expected = match turn % 100 {
                90.. => &at_explore,
                _ => &at_fastest,
            };
            assert_eq!(
                &got, expected,
                "rests {resting:?}, a sample of 2 {sampled}, turn {turn}"
            );
        }
    }
}

/// Each peer is a series of its own in each metric: two names at one port, one name at
/// another port, and an IPv6 address, which keeps the label of today, the `Display` of its
/// socket address. Breaks: label with the host alone, and the two ports of `a.invalid` are
/// one series; label with the port alone, and `a.invalid` and `b.invalid` are one.
#[test]
fn each_named_peer_is_a_series_of_its_own() {
    let list = upstreams(4);
    let health = UpstreamHealth::new(&list).with_route("home.lan.");
    let v6 = Destination::Address("[2001:db8::1]:853".parse().unwrap());
    let peers = [
        crate::upstream::named("a.invalid", 853),
        crate::upstream::named("b.invalid", 853),
        crate::upstream::named("a.invalid", 443),
        v6,
    ];
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        for (n, peer) in peers.iter().enumerate() {
            for _ in 0..=n {
                health.record(n, 0, peer, "tls", Duration::from_millis(10));
            }
            for _ in 0..3 {
                health.heard(n, peer, "tls", Heard::Silence(None), at(&health, 0));
            }
        }
    });
    let rendered = handle.render();
    let mut series: Vec<&str> = rendered
        .lines()
        .filter(|line| {
            line.starts_with("dns_upstream_chosen_total")
                || line.starts_with("dns_upstream_suspects_total")
                || line.starts_with("dns_upstream_duration_seconds_count")
        })
        .collect();
    series.sort_unstable();
    let mut expected = Vec::new();
    for (count, upstream) in [
        (1, "a.invalid:853"),
        (2, "b.invalid:853"),
        (3, "a.invalid:443"),
        (4, "[2001:db8::1]:853"),
    ] {
        expected.push(format!(
            "dns_upstream_chosen_total{{upstream=\"{upstream}\",protocol=\"tls\"}} {count}"
        ));
        expected.push(format!(
            "dns_upstream_duration_seconds_count{{upstream=\"{upstream}\",protocol=\"tls\"}} {count}"
        ));
        expected.push(format!(
            "dns_upstream_suspects_total{{route=\"home.lan.\",upstream=\"{upstream}\",protocol=\"tls\"}} 1"
        ));
    }
    expected.sort_unstable();
    assert_eq!(series, expected);
}

/// One attempt of each end counts once in the last hour of its upstream and once in
/// `dns_upstream_chosen_total`, and no other upstream moves. Only the answered one is a time, and
/// it is the time that the caller gave. A reply that ends a silence, as of a probe, counts nothing.
/// Breaks: count in the metric alone; count in the hour alone; count a dropped attempt as failed;
/// count a failure as answered at the time it is worth; count for the first upstream whichever one
/// it was.
#[test]
fn each_attempt_counts_once_in_the_hour_and_in_the_metric() {
    let list = upstreams(3);
    let health = UpstreamHealth::new(&list);
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let chosen = || {
        let line = "dns_upstream_chosen_total{upstream=\"192.0.2.2:53\",protocol=\"udp\"} ";
        handle
            .render()
            .lines()
            .find_map(|held| held.strip_prefix(line)?.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let hour = |upstream| health.last_hour(upstream, Instant::now()).unwrap();
    let ends = |upstream| {
        let hour = hour(upstream);
        (hour.answered, hour.failed, hour.dropped)
    };
    let peer = address(1);
    let timeout = Duration::from_secs(2);
    metrics::with_local_recorder(&recorder, || {
        assert_eq!((chosen(), hour(1).asked()), (0, 0));
        health.record(1, 0, &peer, "udp", Duration::from_millis(15));
        assert_eq!((chosen(), hour(1).asked()), (1, 1));
        assert_eq!(ends(1), (1, 0, 0));
        health.record_unanswered(1, 0, &peer, "udp", timeout);
        assert_eq!((chosen(), hour(1).asked()), (2, 2));
        assert_eq!(ends(1), (1, 1, 0));
        health.record_failed(1, &peer, "udp");
        assert_eq!((chosen(), hour(1).asked()), (3, 3));
        assert_eq!(ends(1), (1, 2, 0));
        health.record_dropped(1, &peer, "udp");
        assert_eq!((chosen(), hour(1).asked()), (4, 4));
        assert_eq!(ends(1), (1, 2, 1));
        health.heard(1, &peer, "udp", Heard::Reply, Instant::now());
        health.heard(1, &peer, "udp", Heard::Silence(None), Instant::now());
        assert_eq!((chosen(), hour(1).asked()), (4, 4));
    });
    assert_eq!(hour(1).times.total(), 1);
    let band = hour(1).times.percentile(95).unwrap();
    assert_eq!((band.from_us, band.to_us), (13_300, Some(17_800)));
    assert_eq!((ends(0), ends(2)), ((0, 0, 0), (0, 0, 0)));
    assert!(health.last_hour(3, Instant::now()).is_none());
}

/// The hour of an upstream moves on: 65 minutes after an attempt, a read holds it no more, and the
/// next attempt counts from 1.
#[tokio::test(start_paused = true)]
async fn an_attempt_leaves_the_hour() {
    let health = UpstreamHealth::new(&upstreams(1));
    let start = Instant::now();
    let answered = || {
        let hour = health.last_hour(0, Instant::now()).unwrap();
        (hour.answered, hour.since - start)
    };
    let minutes = |count: u64| Duration::from_secs(count * 60);
    for _ in 0..2 {
        health.record(0, 0, &address(0), "udp", Duration::from_millis(15));
    }
    tokio::time::advance(minutes(60)).await;
    assert_eq!(answered(), (2, Duration::ZERO));
    tokio::time::advance(minutes(5)).await;
    assert_eq!(answered(), (0, minutes(5)));
    health.record(0, 0, &address(0), "udp", Duration::from_millis(15));
    assert_eq!(answered(), (1, minutes(5)));
}

/// A new health takes over the hour of each upstream that is equal, wherever it stands now. It
/// takes no average and no rest. An hour goes to one upstream, so of two equal ones the second
/// starts anew, and an attempt that still counts in the old health counts in the new one.
/// Breaks: match by the place; match by the address alone; give one hour to both equal upstreams;
/// copy the counts in place of sharing them.
#[test]
fn a_new_health_takes_over_the_hour_of_an_equal_upstream() {
    let before = upstreams(3);
    let old = UpstreamHealth::new(&before);
    for (n, count) in [(0, 1), (1, 2), (2, 3)] {
        for _ in 0..count {
            old.record(
                usize::from(n),
                0,
                &address(n),
                "udp",
                Duration::from_millis(15),
            );
        }
    }
    for _ in 0..3 {
        old.heard(2, &address(2), "udp", Heard::Silence(None), at(&old, 0));
    }
    assert!(old.suspect(2));
    let list = [
        before[2].clone(),
        before[2].clone(),
        Upstream::tcp([socket(1)]),
        before[0].clone(),
    ];
    let new = UpstreamHealth::new(&list).with_last_hours(&list, (&old, &before));
    let answered = || {
        let now = Instant::now();
        [0, 1, 2, 3].map(|n| new.last_hour(n, now).unwrap().answered)
    };
    assert_eq!(answered(), [3, 0, 0, 1]);
    assert_eq!(new.smoothed(0), None);
    assert!(!new.suspect(0));

    old.record(2, 0, &address(2), "udp", Duration::from_millis(15));
    assert_eq!(answered(), [4, 0, 0, 1]);
}
