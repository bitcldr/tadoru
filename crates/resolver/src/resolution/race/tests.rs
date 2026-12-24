#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use dns_proto::{Name, Rcode, RecordType};

use super::*;
use crate::path::{MAX_STEPS, Outcome, Step};
use crate::upstream::UpstreamProtocol;

/// A step to the server at `192.0.2.<last>`, so a test tells steps apart by their address.
fn step(last: u8, outcome: Outcome, purpose: Purpose) -> Step {
    Step {
        server: tadoru_core::Destination::Address(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)),
            53,
        )),
        protocol: UpstreamProtocol::Udp,
        zone: None,
        name: Name::from_text("example.com.").unwrap(),
        qtype: RecordType::A,
        outcome,
        queries: 1,
        elapsed: Duration::from_millis(5),
        purpose,
    }
}

/// The path of one member: its one step, where it has one.
fn member(n: u8, role: Role, outcome: Option<Outcome>) -> Member {
    let mut path = Path::new();
    if let Some(outcome) = outcome {
        path.record(|| step(n, outcome, Purpose::Answer));
    }
    Member {
        entrant: Entrant(u16::from(n)),
        role,
        path,
    }
}

/// A judgement path of `count` chain questions, all to the server at `192.0.2.<last>`.
fn judgement(last: u8, count: usize) -> Path {
    let mut path = Path::new();
    for _ in 0..count {
        path.record(|| step(last, Outcome::Answer, Purpose::Chain));
    }
    path
}

/// The last byte of the address, the outcome and the purpose of each step.
fn kept(path: &Path) -> Vec<(u8, Outcome, Purpose)> {
    path.steps()
        .iter()
        .map(|step| match step.socket().ip() {
            IpAddr::V4(address) => (address.octets()[3], step.outcome, step.purpose),
            IpAddr::V6(_) => unreachable!("the tests use IPv4"),
        })
        .collect()
}

/// The selected member comes last with its own outcome, and `answered` reads it. The other
/// candidate is lost, a member that failed keeps its code, a dropped one stays lost, and the
/// judgement of the other candidate comes after its own step. The selected member started
/// first, so the order of `members` is not the order of the path. Breaks: join the members in
/// their order with no move of the selected one, and the literal of the path fails first, and
/// `answered` then reads the SERVFAIL of member 2, because member 1 went in first and was
/// marked lost; skip `lose_replies`, and the literal of the path fails, as member 3 keeps its
/// answer, while `answered` still reads member 1, the last step. The test of the control with
/// nothing selected is the one where that break changes `answered`.
#[test]
fn the_selected_step_is_last_and_is_the_answer() {
    let members = vec![
        member(1, Role::Candidate, Some(Outcome::NoData)),
        member(2, Role::Failed, Some(Outcome::Code(Rcode::SERVFAIL))),
        member(3, Role::Candidate, Some(Outcome::Answer)),
        member(4, Role::Dropped, Some(Outcome::Lost)),
    ];
    let judged = vec![
        (Entrant(3), judgement(30, 1)),
        (Entrant(1), judgement(10, 2)),
    ];
    let mut path = Path::new();
    join(members, Some(Entrant(1)), judged, &mut path);
    assert_eq!(
        kept(&path),
        [
            (2, Outcome::Code(Rcode::SERVFAIL), Purpose::Answer),
            (3, Outcome::Lost, Purpose::Answer),
            (30, Outcome::Answer, Purpose::Chain),
            (4, Outcome::Lost, Purpose::Answer),
            (1, Outcome::NoData, Purpose::Answer),
            (10, Outcome::Answer, Purpose::Chain),
            (10, Outcome::Answer, Purpose::Chain),
        ]
    );
    assert_eq!(path.answered().map(|step| step.socket().ip()), Some(ip(1)));
    assert_eq!(path.left_out(), 0);
}

/// The address of the server at `192.0.2.<last>`.
fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
}

/// A failure reply that the schedule kept is the selected one where no candidate passed, so the
/// path ends with its code and `answered` reads it, though a candidate replied after it.
/// Controls: the same members with nothing selected, and `answered` reads the REFUSED of the
/// member that failed, the last reply step, so `None` is only for members with no reply step. A
/// candidate and a timeout with nothing selected, and `answered` finds nothing at all, because
/// the candidate is lost and the timeout is no reply. Break: skip `lose_replies`, and
/// `answered` reads the candidate in both controls.
#[test]
fn a_failure_reply_is_the_answer_where_it_is_selected() {
    let members = || {
        vec![
            member(1, Role::Failed, Some(Outcome::Code(Rcode::REFUSED))),
            member(2, Role::Candidate, Some(Outcome::Answer)),
            member(3, Role::Failed, Some(Outcome::Timeout)),
        ]
    };
    let mut path = Path::new();
    join(members(), Some(Entrant(1)), Vec::new(), &mut path);
    assert_eq!(
        path.answered()
            .map(|step| (step.socket().ip(), step.outcome)),
        Some((ip(1), Outcome::Code(Rcode::REFUSED)))
    );
    let mut path = Path::new();
    join(members(), None, Vec::new(), &mut path);
    assert_eq!(
        path.answered()
            .map(|step| (step.socket().ip(), step.outcome)),
        Some((ip(1), Outcome::Code(Rcode::REFUSED))),
        "the failed member's reply step is the last reply"
    );

    let members = vec![
        member(2, Role::Candidate, Some(Outcome::Answer)),
        member(3, Role::Failed, Some(Outcome::Timeout)),
    ];
    let mut path = Path::new();
    join(members, None, Vec::new(), &mut path);
    assert_eq!(
        kept(&path),
        [
            (2, Outcome::Lost, Purpose::Answer),
            (3, Outcome::Timeout, Purpose::Answer)
        ]
    );
    assert_eq!(path.answered(), None);
}

/// The judgement of a rejected candidate that fills the room leaves the place of the selected
/// step: the path holds 64 steps, the last is the selected one, and the rest is counted in
/// `left_out`. Here the rejected candidate's step and 62 of its 70 chain questions are kept,
/// and 8 are left out. Break: absorb the others with no spare place, and the selected step is
/// left out, so `answered` finds nothing.
#[test]
fn a_full_judgement_leaves_the_place_of_the_selected_step() {
    let members = vec![
        member(1, Role::Candidate, Some(Outcome::Answer)),
        member(2, Role::Candidate, Some(Outcome::Answer)),
    ];
    let judged = vec![(Entrant(1), judgement(10, 70))];
    let mut path = Path::new();
    join(members, Some(Entrant(2)), judged, &mut path);
    assert_eq!(path.steps().len(), MAX_STEPS);
    assert_eq!(path.left_out(), 8);
    assert_eq!(
        path.answered()
            .map(|step| (step.socket().ip(), step.outcome)),
        Some((ip(2), Outcome::Answer))
    );
    assert_eq!(
        path.steps()[0].outcome,
        Outcome::Lost,
        "the rejected candidate"
    );
}

/// A judgement path of no member is still kept or counted, as the invariant of a path asks,
/// and an `Answer` step in a judgement is a chain question, never the answer.
#[test]
fn a_judgement_is_never_the_answer() {
    let mut stray = Path::new();
    stray.record(|| step(9, Outcome::Answer, Purpose::Answer));
    let members = vec![member(1, Role::Failed, Some(Outcome::Timeout))];
    let mut path = Path::new();
    join(members, None, vec![(Entrant(7), stray)], &mut path);
    assert_eq!(
        kept(&path),
        [
            (1, Outcome::Timeout, Purpose::Answer),
            (9, Outcome::Answer, Purpose::Chain)
        ]
    );
    assert_eq!(path.answered(), None);
}

/// The tests of the race itself, with servers on loopback that answer after a delay.
pub(in crate::resolution) mod racing {
    use dns_proto::{Class, Question};
    use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle, PrometheusRecorder};

    use super::*;
    use crate::UpstreamClient;
    use crate::resolution::RetryPolicy;
    use crate::scripted::{Act, Over, Scripted};
    use crate::telemetry::{UPSTREAM_CHOSEN, UPSTREAM_QUERIES, UPSTREAM_RETRIES};

    pub(in crate::resolution) fn question() -> Question<'static> {
        Question {
            name: Name::from_text("example.com.").unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        }
    }

    /// A server that does `act` to each datagram after `delay` ms, and answers over TCP.
    async fn server(act: Act, delay: u64) -> Scripted {
        let script = move |over: Over, _: usize, _: bool| match over {
            Over::Udp => act,
            Over::Tcp => Act::Answer([192, 0, 2, 99]),
        };
        Scripted::serve_after(Box::new(script), Duration::from_millis(delay)).await
    }

    pub(in crate::resolution) fn answer(last: u8) -> Act {
        Act::Answer([192, 0, 2, last])
    }

    /// A server that does `act` to each datagram once the test opens its gate, and answers
    /// over TCP at once.
    pub(in crate::resolution) async fn gated(act: Act) -> Scripted {
        let script = move |over: Over, _: usize, _: bool| match over {
            Over::Udp => act,
            Over::Tcp => Act::Answer([192, 0, 2, 99]),
        };
        Scripted::gated(Box::new(script)).await
    }

    /// `running`, which must end within 10 s. Past that the test fails, rather than hangs.
    pub(in crate::resolution) async fn within<F: Future>(running: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(10), running)
            .await
            .expect("the race moves within 10 s")
    }

    fn resolving(client: UpstreamClient, retries: usize, backoff: u64) -> Resolution {
        Resolution::new(
            client.with_timeout(Duration::from_millis(300)),
            RetryPolicy {
                deadline: Duration::from_secs(3),
                max_retries: retries,
                backoff: Duration::from_millis(backoff),
            },
        )
    }

    /// A health where each upstream has a sample, the first the fastest, so a turn of the
    /// counter at 0 is a turn of the fastest and the order is the order of the list.
    pub(in crate::resolution) fn sampled(upstreams: &[Upstream]) -> UpstreamHealth {
        let health = UpstreamHealth::new(upstreams);
        for (n, upstream) in upstreams.iter().enumerate() {
            let millis = 10 * (u64::try_from(n).unwrap() + 1);
            let socket = upstream.addresses()[0].socket();
            let peer = tadoru_core::Destination::Address(socket);
            health.record(n, 0, &peer, "udp", Duration::from_millis(millis));
        }
        health
    }

    /// The answered, failed and dropped attempts of `upstream` in the last hour.
    pub(in crate::resolution) fn hour(health: &UpstreamHealth, upstream: usize) -> (u64, u64, u64) {
        let hour = health
            .last_hour(upstream, tokio::time::Instant::now())
            .unwrap();
        (hour.answered, hour.failed, hour.dropped)
    }

    pub(in crate::resolution) fn recorder() -> (PrometheusRecorder, PrometheusHandle) {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        (recorder, handle)
    }

    /// The sum of every series of `name` that the recorder of the test holds.
    pub(in crate::resolution) fn count(handle: &PrometheusHandle, name: &str) -> u64 {
        handle
            .render()
            .lines()
            .filter(|line| line.starts_with(name) && !line.starts_with('#'))
            .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
            .sum()
    }

    /// The last octet of the address that a candidate answers.
    pub(in crate::resolution) fn answered_by(candidate: &Candidate) -> u8 {
        match &candidate.reply.answers[0].rdata {
            dns_proto::RData::A(address) => address.octets()[3],
            other => panic!("not an address: {other:?}"),
        }
    }

    /// Every candidate until none can come.
    async fn every_candidate(race: &mut Race<'_>) -> Vec<u8> {
        let mut all = Vec::new();
        while let Some(candidate) = race.next().await {
            all.push(answered_by(&candidate));
        }
        all
    }

    /// Candidates come in the order of arrival, and `settle` drops the member still out: its
    /// server hears one datagram and nothing after, and it counts once in
    /// `dns_upstream_queries_total` and `dns_upstream_chosen_total`, with no sample. A second
    /// `settle` counts nothing, `next` answers nothing after it, and the second member of the
    /// first pair is no retry. The path ends with the winner, and the loser is lost. Breaks:
    /// count nothing in `lose` (the queries are 1); give the second member `Turn::Retry` (a
    /// retry is counted). Both servers hold their replies until they heard one query each.
    /// Only the winner's gate opens before the settle, so the clock cannot make the loser
    /// answer first. Its reply leaves after the settle and before the counts are checked.
    /// The loser is each place of the list in turn. Break: count it for upstream 0.
    #[tokio::test]
    async fn candidates_come_in_their_order_and_settle_drops_the_rest() {
        for lost in [0, 1] {
            let slow = gated(answer(1)).await;
            let fast = gated(answer(2)).await;
            let mut upstreams = [Upstream::udp([slow.address]), Upstream::udp([fast.address])];
            if lost == 1 {
                upstreams.reverse();
            }
            let health = sampled(&upstreams);
            // After the samples of `sampled`, which count as choices too.
            let (recorder, handle) = recorder();
            let _recorder = metrics::set_default_local_recorder(&recorder);
            let before = health.smoothed(lost);
            // A thread that stalls past the client timeout times the loser out while the winner's
            // reply waits, and the race then sends the loser a retry. The fixture's waits end
            // within 10 s each, so the timeout is far past them.
            let resolution = Resolution::new(
                UpstreamClient::new().with_timeout(Duration::from_secs(60)),
                RetryPolicy {
                    deadline: Duration::from_secs(120),
                    max_retries: 2,
                    backoff: Duration::from_millis(10),
                },
            );
            let request = Request::new(question());
            let mut path = Path::new();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            let heard = async {
                slow.until(|seen| seen.udp == 1).await;
                fast.until(|seen| seen.udp == 1).await;
                fast.open();
            };
            let (first, ()) = within(async { tokio::join!(race.next(), heard) }).await;
            let first = first.expect("the fast one answers");
            assert_eq!(answered_by(&first), 2);
            assert!(race.raced());
            race.settle();
            race.settle();
            slow.open();
            slow.until(|seen| seen.replied == 1).await;
            assert!(race.next().await.is_none(), "nothing after settle");
            assert_eq!((slow.counts(), fast.counts()), ((1, 0), (1, 0)));
            assert_eq!(
                health.smoothed(lost),
                before,
                "a dropped loser takes no sample"
            );
            assert_eq!(count(&handle, UPSTREAM_QUERIES), 2);
            assert_eq!(count(&handle, UPSTREAM_CHOSEN), 2);
            // Each has its one sample of `sampled` too. The loser is dropped, and did not fail.
            assert_eq!(hour(&health, lost), (1, 0, 1));
            assert_eq!(hour(&health, 1 - lost), (2, 0, 0));
            assert_eq!(count(&handle, UPSTREAM_RETRIES), 0);
            race.join(Some(first.entrant), Vec::new(), &mut path);
            let steps: Vec<(SocketAddr, Outcome)> = path
                .steps()
                .iter()
                .map(|step| (step.socket(), step.outcome))
                .collect();
            assert_eq!(
                steps,
                [
                    (slow.address, Outcome::Lost),
                    (fast.address, Outcome::Answer)
                ]
            );
            assert_eq!(
                path.answered().map(|step| step.socket()),
                Some(fast.address)
            );
        }
    }

    /// After `settle`, no query of the loser leaves: no stream after a truncated datagram, and
    /// no retry without the OPT record after FORMERR. Its server hears one datagram. A silent
    /// loser that is settled takes no sample and no silence, so its average stays. Controls:
    /// with no `settle`, the truncated loser asks over TCP, the loser with FORMERR asks again
    /// without the OPT record, and the silent one is sampled at the timeout.
    ///
    /// The clock orders nothing. Both servers hold their replies at a gate. The
    /// winner's opens once both servers heard their query, and the loser's only after the
    /// settle or the choice not to settle. So the winner answers first under any load, as long
    /// as each reply comes within the timeout of the client, 1 s. The count needs no sleep.
    /// Where the race was settled, its reply has left before `next` is asked again, and a
    /// member kept past the settle would take it there. Where it was not, the race has run to
    /// its end, so every query of the loser has been heard. A settled race then waits a grace
    /// of 200 ms and counts again. The grace cannot fail a correct run, and it lets a settle
    /// that drains the losers in a task of their own show.
    ///
    /// Break: keep the futures out in `settle`, and the stream, the second datagram and the
    /// sample of the silence come.
    #[tokio::test]
    async fn a_settled_loser_sends_nothing_more() {
        let cases = [
            (Act::Truncate, (1, 1)),
            (Act::Code(Rcode::FORMERR), (2, 0)),
            (Act::Silent, (1, 0)),
        ];
        for (act, unsettled) in cases {
            for settle in [true, false] {
                let winner = gated(answer(1)).await;
                let loser = gated(act).await;
                let upstreams = [
                    Upstream::udp([winner.address]),
                    Upstream::udp([loser.address]),
                ];
                let health = sampled(&upstreams);
                let before = health.smoothed(1);
                // A timeout far past a reply on loopback under load, which the silent loser
                // runs out where it is not settled.
                let resolution = Resolution::new(
                    UpstreamClient::new().with_timeout(Duration::from_secs(1)),
                    RetryPolicy {
                        deadline: Duration::from_secs(5),
                        max_retries: 1,
                        backoff: Duration::from_millis(10),
                    },
                );
                let request = Request::new(question());
                let mut path = Path::off();
                let mut race = resolution
                    .race(
                        &request,
                        &upstreams,
                        &health,
                        None,
                        &Offer::default(),
                        &mut path,
                    )
                    .await
                    .unwrap();
                let heard = async {
                    winner.until(|seen| seen.udp == 1).await;
                    loser.until(|seen| seen.udp == 1).await;
                    winner.open();
                };
                let (first, ()) = tokio::join!(within(race.next()), heard);
                let first = first.expect("the winner answers");
                assert_eq!(answered_by(&first), 1);
                match settle {
                    true => {
                        race.settle();
                        loser.open();
                        if !matches!(act, Act::Silent) {
                            loser.until(|seen| seen.replied == 1).await;
                        }
                        assert!(
                            within(race.next()).await.is_none(),
                            "{act:?}: nothing after settle"
                        );
                        assert_eq!(loser.counts(), (1, 0), "{act:?}, at the settle");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    false => {
                        loser.open();
                        while within(race.next()).await.is_some() {}
                    }
                }
                let expected = if settle { (1, 0) } else { unsettled };
                assert_eq!(loser.counts(), expected, "{act:?}, settled {settle}");
                if matches!(act, Act::Silent) {
                    assert_eq!(
                        health.smoothed(1) == before,
                        settle,
                        "the silent loser is sampled only where the race runs to its end"
                    );
                }
            }
        }
    }

    /// Three upstreams where only the third answers: the first pair fails with SERVFAIL, and
    /// the second pair, of one attempt left, gets the answer. That member is a retry, and each
    /// exchange counts once. Break: start no pair after the first, and no candidate comes.
    #[tokio::test]
    async fn the_second_pair_gets_the_answer_that_the_first_did_not() {
        let (recorder, handle) = recorder();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let first = server(Act::Code(Rcode::SERVFAIL), 0).await;
        let second = server(Act::Code(Rcode::SERVFAIL), 0).await;
        let third = server(answer(3), 0).await;
        let upstreams =
            [first.address, second.address, third.address].map(|at| Upstream::udp([at]));
        let health = sampled(&upstreams);
        let resolution = resolving(UpstreamClient::new(), 2, 10);
        let request = Request::new(question());
        let mut path = Path::off();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        assert_eq!(every_candidate(&mut race).await, [3]);
        assert_eq!(
            (first.counts(), second.counts(), third.counts()),
            ((1, 0), (1, 0), (1, 0))
        );
        assert_eq!(count(&handle, UPSTREAM_QUERIES), 3);
        assert_eq!(count(&handle, UPSTREAM_RETRIES), 1);
    }

    /// A turn of exploration sends its upstream alone, and it gets its sample. Control: a
    /// turn of the fastest sends both. An upstream with no sample goes alone too, and gets
    /// one. Break: ignore `sampling`, and the turn of exploration asks both.
    #[tokio::test]
    async fn a_sampled_turn_goes_alone_and_gets_its_sample() {
        for (turn, heard) in [(90, ((0, 0), (1, 0))), (0, ((1, 0), (1, 0)))] {
            let one = server(answer(1), 30).await;
            let two = server(answer(2), 30).await;
            let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
            let health = sampled(&upstreams);
            health.set_turn(turn);
            let before = health.smoothed(1);
            let resolution = resolving(UpstreamClient::new(), 1, 10);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            let first = race.next().await.expect("an answer");
            race.settle();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!((one.counts(), two.counts()), heard, "turn {turn}");
            assert_eq!(race.raced(), turn == 0, "turn {turn}");
            if turn == 90 {
                assert_eq!(answered_by(&first), 2);
                assert_ne!(
                    health.smoothed(1),
                    before,
                    "the explored upstream has a sample"
                );
            }
        }

        let one = server(answer(1), 20).await;
        let two = server(answer(2), 20).await;
        let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
        let health = UpstreamHealth::new(&upstreams);
        let resolution = resolving(UpstreamClient::new(), 1, 10);
        let request = Request::new(question());
        let mut path = Path::off();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        assert_eq!(every_candidate(&mut race).await, [1]);
        assert_eq!((one.counts(), two.counts()), ((1, 0), (0, 0)));
        assert!(
            health.smoothed(0).is_some(),
            "the upstream with no sample has one"
        );
    }

    /// A sampled turn that fails in the schedule is followed by a pair that races. A sampled
    /// turn that gives a candidate is followed by nothing, whatever its judgement says. The
    /// turn of exploration at 90 takes upstream 1, so the order is 1, 2, 0. Break: start a pair
    /// after a candidate, and the second case asks 2 and 0.
    #[tokio::test]
    async fn after_a_sampled_turn_a_pair_races_only_where_it_failed() {
        for (lone, raced) in [(Act::Code(Rcode::SERVFAIL), true), (answer(1), false)] {
            let zero = server(answer(0), 30).await;
            let one = server(lone, 0).await;
            let two = server(answer(2), 30).await;
            let upstreams = [zero.address, one.address, two.address].map(|at| Upstream::udp([at]));
            let health = sampled(&upstreams);
            health.set_turn(90);
            let resolution = resolving(UpstreamClient::new(), 2, 10);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            let candidates = every_candidate(&mut race).await;
            assert_eq!(race.raced(), raced, "{lone:?}");
            let others = (zero.counts(), two.counts());
            match raced {
                true => {
                    assert_eq!(candidates.len(), 2);
                    assert_eq!(others, ((1, 0), (1, 0)));
                }
                false => {
                    assert_eq!(candidates, [1]);
                    assert_eq!(others, ((0, 0), (0, 0)));
                }
            }
        }
    }

    /// A budget of one socket runs the race as one exchange: the second member finds no
    /// socket and ends alone, and the first answers. One upstream of two addresses asks one
    /// address at a time, because a pair never asks one upstream twice. Break: drop the check
    /// of a clash in `admits`, and the second address is asked (the assertion in `send` fires
    /// first).
    #[tokio::test]
    async fn a_race_runs_with_fewer_where_it_must() {
        let one = server(answer(1), 30).await;
        let two = server(answer(2), 30).await;
        let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
        let health = sampled(&upstreams);
        let resolution = resolving(UpstreamClient::new().with_max_sockets(1), 1, 10);
        let request = Request::new(question());
        let mut path = Path::off();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        assert_eq!(every_candidate(&mut race).await, [1]);
        assert_eq!((one.counts(), two.counts()), ((1, 0), (0, 0)));
        assert!(!race.raced(), "a member that found no socket makes no race");

        let one = server(answer(1), 30).await;
        let two = server(answer(2), 30).await;
        let upstreams = [Upstream::udp([one.address, two.address])];
        // A sample, so its turn is `Only` and not a sample that goes alone anyway.
        let health = sampled(&upstreams);
        let resolution = resolving(UpstreamClient::new(), 1, 10);
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        assert_eq!(every_candidate(&mut race).await, [1]);
        assert!(!race.raced());
        assert_eq!((one.counts(), two.counts()), ((1, 0), (0, 0)));
    }

    /// Where no candidate comes, `unanswered` gives the failure reply that the schedule keeps,
    /// the last of them, with its member, and the path joined with it ends with its code.
    #[tokio::test]
    async fn unanswered_gives_the_failure_reply_and_its_member() {
        let fails = server(Act::Code(Rcode::SERVFAIL), 0).await;
        let refuses = server(Act::Code(Rcode::REFUSED), 40).await;
        let upstreams = [
            Upstream::udp([fails.address]),
            Upstream::udp([refuses.address]),
        ];
        let health = sampled(&upstreams);
        let resolution = resolving(UpstreamClient::new(), 1, 10);
        let request = Request::new(question());
        let mut path = Path::new();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        assert_eq!(every_candidate(&mut race).await, Vec::<u8>::new());
        let (selected, reply) = race.unanswered();
        assert_eq!(reply.unwrap().rcode(), Rcode::REFUSED);
        assert!(selected.is_some());
        race.join(selected, Vec::new(), &mut path);
        assert_eq!(
            path.answered().map(|step| (step.socket(), step.outcome)),
            Some((refuses.address, Outcome::Code(Rcode::REFUSED)))
        );
    }

    /// `next` dropped at each point and made again loses nothing:
    ///
    /// - during the backoff before the second pair: the third upstream is asked once, after one
    ///   backoff of 500 ms, not two, which would take 1 s;
    /// - while every member is out and waits: each server hears one datagram;
    /// - with a candidate in the queue: the next call gives it at once.
    ///
    /// Breaks: use the attempt in `ready` in place of `place` (the pair after a drop asks
    /// another upstream); fix the backoff again at each call (the wait doubles).
    #[tokio::test]
    async fn a_dropped_next_loses_nothing() {
        let (recorder, handle) = recorder();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let first = server(Act::Code(Rcode::SERVFAIL), 0).await;
        let second = server(Act::Code(Rcode::SERVFAIL), 0).await;
        let third = server(answer(3), 0).await;
        let upstreams =
            [first.address, second.address, third.address].map(|at| Upstream::udp([at]));
        let health = sampled(&upstreams);
        let resolution = resolving(UpstreamClient::new(), 2, 500);
        let request = Request::new(question());
        let mut path = Path::off();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        let started = Instant::now();
        let mut drops = 0;
        let candidate = loop {
            match tokio::time::timeout(Duration::from_millis(20), race.next()).await {
                Ok(candidate) => break candidate.expect("the third answers"),
                Err(_) => drops += 1,
            }
        };
        let took = started.elapsed();
        assert_eq!(answered_by(&candidate), 3);
        assert!(drops >= 5, "{drops} drops");
        assert!(
            took >= Duration::from_millis(500) && took < Duration::from_millis(900),
            "{took:?}"
        );
        assert_eq!(
            (first.counts(), second.counts(), third.counts()),
            ((1, 0), (1, 0), (1, 0))
        );
        assert_eq!(count(&handle, UPSTREAM_RETRIES), 1);

        // Two delays apart, so the winner is the first whatever the load.
        let one = server(answer(1), 60).await;
        let two = server(answer(2), 120).await;
        let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
        let health = sampled(&upstreams);
        let resolution = resolving(UpstreamClient::new(), 1, 10);
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        let candidate = loop {
            if let Ok(candidate) =
                tokio::time::timeout(Duration::from_millis(10), race.next()).await
            {
                break candidate.expect("an answer");
            }
        };
        assert_eq!(answered_by(&candidate), 1);
        assert_eq!((one.counts(), two.counts()), ((1, 0), (1, 0)));

        let one = server(answer(1), 10).await;
        let two = server(answer(2), 10).await;
        let upstreams = [Upstream::udp([one.address]), Upstream::udp([two.address])];
        let health = sampled(&upstreams);
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        // One poll sends both, and both replies wait in their sockets for the next poll.
        assert!(
            tokio::time::timeout(Duration::ZERO, race.next())
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        let first = race.next().await.expect("one answer");
        let queued = tokio::time::timeout(Duration::ZERO, race.next())
            .await
            .expect("the other is in the queue already")
            .expect("an answer");
        let mut both = [answered_by(&first), answered_by(&queued)];
        both.sort_unstable();
        assert_eq!(both, [1, 2]);
    }

    /// A race dropped from outside, with no `settle`, counts what ended and nothing more, as a
    /// cancelled resolution does.
    #[tokio::test]
    async fn a_race_dropped_from_outside_counts_what_ended() {
        let fast = gated(answer(1)).await;
        let silent = server(Act::Silent, 0).await;
        let upstreams = [
            Upstream::udp([fast.address]),
            Upstream::udp([silent.address]),
        ];
        let health = sampled(&upstreams);
        // After the samples of `sampled`, which count as choices too.
        let (recorder, handle) = recorder();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        // A timeout far past the waits of the fixture, so no stall ends the exchange that is out.
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_secs(60)),
            RetryPolicy {
                deadline: Duration::from_secs(120),
                max_retries: 1,
                backoff: Duration::from_millis(10),
            },
        );
        let request = Request::new(question());
        let mut path = Path::off();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        // The fast one answers only once both have a query, so one is out at the drop.
        let heard = async {
            silent.until(|seen| seen.udp == 1).await;
            fast.until(|seen| seen.udp == 1).await;
            fast.open();
        };
        let (first, ()) = within(async { tokio::join!(race.next(), heard) }).await;
        assert!(first.is_some());
        assert_eq!((fast.counts(), silent.counts()), ((1, 0), (1, 0)));
        drop(race);
        assert_eq!(count(&handle, UPSTREAM_QUERIES), 1);
        assert_eq!(count(&handle, UPSTREAM_CHOSEN), 1);
        // Each has its one sample of `sampled` too.
        assert_eq!(hour(&health, 0), (2, 0, 0));
        assert_eq!(hour(&health, 1), (1, 0, 0));
    }

    /// What one upstream of a case of the property does with each datagram.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Does {
        Answers,
        Fails,
        Silent,
        /// A datagram with TC, then the answer over TCP.
        Truncates,
    }

    /// How the three servers of a case are listed as upstreams.
    #[derive(Debug, Clone, Copy)]
    enum Listed {
        /// One upstream for each.
        Apart,
        /// The first two as one upstream of two addresses, and the third.
        TwoAddresses,
        /// The first twice, as two upstreams of one address, and the third.
        OneAddressTwice,
    }

    /// One case of the property: what each of three servers does, after how many ms, how
    /// they are listed, the retries, and whether the race is settled at its first candidate
    /// or run to its end.
    /// The servers of one thread of the property, one for each of what a server does, its
    /// place and its delay, made once and shared by the cases of the thread. Few sockets are
    /// bound, so the property leaves the ports of the other tests alone.
    struct Pool(Vec<((Does, usize, u64), Scripted)>);

    impl Pool {
        async fn new() -> Self {
            let mut servers = Vec::new();
            for does in [Does::Answers, Does::Fails, Does::Silent, Does::Truncates] {
                for n in 0..3 {
                    for delay in [0, 20, 40] {
                        let act = match does {
                            Does::Answers => answer(u8::try_from(n).unwrap()),
                            Does::Fails => Act::Code(Rcode::SERVFAIL),
                            Does::Silent => Act::Silent,
                            Does::Truncates => Act::Truncate,
                        };
                        servers.push(((does, n, delay), server(act, delay).await));
                    }
                }
            }
            Self(servers)
        }

        fn get(&self, does: Does, n: usize, delay: u64) -> &Scripted {
            &self
                .0
                .iter()
                .find(|(key, _)| *key == (does, n, delay))
                .unwrap()
                .1
        }
    }

    async fn one_case(
        pool: &Pool,
        does: [Does; 3],
        delays: [u64; 3],
        listed: Listed,
        retries: usize,
        settle: bool,
    ) {
        let servers: Vec<&Scripted> = (0..3).map(|n| pool.get(does[n], n, delays[n])).collect();
        let before: Vec<(usize, usize)> = servers.iter().map(|server| server.counts()).collect();
        let at: Vec<SocketAddr> = servers.iter().map(|server| server.address).collect();
        let upstreams: Vec<Upstream> = match listed {
            Listed::Apart => at.iter().map(|at| Upstream::udp([*at])).collect(),
            Listed::TwoAddresses => vec![Upstream::udp([at[0], at[1]]), Upstream::udp([at[2]])],
            Listed::OneAddressTwice => vec![
                Upstream::udp([at[0]]),
                Upstream::udp([at[0]]),
                Upstream::udp([at[2]]),
            ],
        };
        let health = sampled(&upstreams);
        let (recorder, handle) = recorder();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(60)),
            RetryPolicy {
                deadline: Duration::from_secs(2),
                max_retries: retries,
                backoff: Duration::from_millis(5),
            },
        );
        let request = Request::new(question());
        // A path that records, so each member's step names where it went.
        let mut path = Path::new();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        match settle {
            true => {
                let _ = race.next().await;
                race.settle();
            }
            false => while race.next().await.is_some() {},
        }
        let case =
            format!("{does:?} after {delays:?}, {listed:?}, {retries} retries, settled {settle}");
        assert!(race.out.is_empty(), "{case}: a member is still out");
        let begun = race.ended.len();
        assert_eq!(
            count(&handle, UPSTREAM_QUERIES),
            u64::try_from(begun).unwrap(),
            "{case}: each exchange counts once"
        );
        for (busy, beside) in &race.log {
            assert!(
                beside
                    .iter()
                    .all(|out| out.upstream != busy.upstream && out.target != busy.target),
                "{case}: {busy:?} went out beside {beside:?}"
            );
        }
        // What the members' steps say left for each server, over each transport.
        let sent_to: Vec<(usize, usize)> = servers
            .iter()
            .map(|server| {
                let mut sent = (0, 0);
                for member in &race.ended {
                    for step in member.path.steps() {
                        if step.socket() != server.address {
                            continue;
                        }
                        let queries = usize::try_from(step.queries).unwrap();
                        match step.protocol {
                            crate::UpstreamProtocol::Tcp => {
                                sent.0 += queries - 1;
                                sent.1 += 1;
                            }
                            _ => sent.0 += queries,
                        }
                    }
                }
                sent
            })
            .collect();
        // A query that left before the end is on its way to its server, and on a loaded
        // machine that can take longer than any fixed wait. So wait, with a deadline, until
        // each server has heard what the steps say left. Then a short quiet window: a query
        // sent after the end would arrive in it and make a server hear more than the steps
        // say. The window can only miss such a query, never fail a run for want of time.
        for ((server, before), sent) in servers.iter().zip(&before).zip(&sent_to) {
            // A shortfall is not a panic here: the assert below names the case, the server
            // and the counts.
            let _ = server
                .reached(|seen| seen.udp - before.0 >= sent.0 && seen.tcp - before.1 >= sent.1)
                .await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        for ((server, before), sent) in servers.iter().zip(&before).zip(sent_to) {
            let (udp, tcp) = server.counts();
            let heard = (udp - before.0, tcp - before.1);
            assert_eq!(heard, sent, "{case}: what {} heard", server.address);
            let left = race
                .schedule
                .allowance_of(&tadoru_core::Destination::Address(server.address));
            let charged = (
                usize::from(3 - left.left(crate::UpstreamProtocol::Udp)),
                usize::from(3 - left.left(crate::UpstreamProtocol::Tcp)),
            );
            assert_eq!(charged, sent, "{case}: what {} was charged", server.address);
        }
    }

    /// The property of the accounting and of admission. For every set of what three servers do
    /// (answer, fail, keep silent, or truncate and answer over TCP), in two orders of arrival,
    /// settled at the first candidate or run to the end, each exchange begun counts once in
    /// `dns_upstream_queries_total`, each server hears what the members' steps say they sent
    /// it, its allowance is charged that much, nothing leaves after the end, and no member went
    /// out beside one of its upstream or its address (the log of `send`). The same holds where
    /// two servers are one upstream of two addresses, where one address is listed twice, and
    /// where the attempts pass the upstreams. 418 cases on sixteen threads, each with a
    /// recorder of its own and its servers made once, so the property binds few sockets beside
    /// the other tests. Breaks: count a dropped member twice in `lose`; drop the check of a
    /// clash in `admits` (the log, and the assertion in `send`); charge a dropped member
    /// nothing in `lose`.
    #[test]
    fn every_case_counts_each_exchange_once() {
        let four = [Does::Answers, Does::Fails, Does::Silent, Does::Truncates];
        let three = [Does::Answers, Does::Fails, Does::Silent];
        let mut cases = Vec::new();
        for a in four {
            for b in four {
                for c in four {
                    for delays in [[0, 20, 40], [40, 20, 0]] {
                        for settle in [true, false] {
                            cases.push(([a, b, c], delays, Listed::Apart, 2, settle));
                        }
                    }
                }
            }
        }
        for (listed, retries) in [
            (Listed::TwoAddresses, 2),
            (Listed::OneAddressTwice, 2),
            (Listed::Apart, 4),
        ] {
            for a in three {
                for b in three {
                    for c in three {
                        for settle in [true, false] {
                            cases.push(([a, b, c], [0, 20, 40], listed, retries, settle));
                        }
                    }
                }
            }
        }
        assert_eq!(cases.len(), 418);
        let per_thread = cases.len().div_ceil(16);
        std::thread::scope(|scope| {
            for chunk in cases.chunks(per_thread) {
                scope.spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    runtime.block_on(async {
                        let pool = Pool::new().await;
                        for (does, delays, listed, retries, settle) in chunk {
                            one_case(&pool, *does, *delays, *listed, *retries, *settle).await;
                        }
                    });
                });
            }
        });
    }

    /// A server that answers after `first` ms with a datagram of another ID, which the
    /// client skips, and after `then` ms with its answer, `answer(last)`.
    async fn noisy(last: u8, first: u64, then: u64) -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = socket.local_addr().unwrap();
        let socket = std::sync::Arc::new(socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap().into_owned();
                let socket = std::sync::Arc::clone(&socket);
                tokio::spawn(async move {
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    reply.answers.push(dns_proto::Record::new(
                        query.questions[0].name.clone(),
                        Class::IN,
                        dns_proto::Ttl::new(300).unwrap(),
                        dns_proto::RData::A([192, 0, 2, last].into()),
                    ));
                    let mut bytes = Vec::new();
                    reply.write(&mut bytes).unwrap();
                    let mut other = bytes.clone();
                    other[0] ^= 0xff;
                    tokio::time::sleep(Duration::from_millis(first)).await;
                    let _ = socket.send_to(&other, from).await;
                    tokio::time::sleep(Duration::from_millis(then - first)).await;
                    let _ = socket.send_to(&bytes, from).await;
                });
            }
        });
        address
    }

    /// A candidate's `arrived` is when its exchange completed, not when its member was first
    /// woken. The first member hears a datagram of another ID at 10 ms and its answer at 60 ms,
    /// the second its answer at 30 ms: polled all the time, as the pipeline polls it, the
    /// second comes out first, with the earlier `arrived`. Replies that came while the race was
    /// not polled at all complete in one poll and come out in the order of the members, as the
    /// doc of `Candidate::arrived` says. Break: stamp the first wake of a member, and the first
    /// member, woken at 10 ms, comes out first.
    #[tokio::test]
    async fn a_candidate_arrives_when_its_exchange_completes() {
        let first = noisy(1, 10, 60).await;
        let second = server(answer(2), 30).await;
        let upstreams = [Upstream::udp([first]), Upstream::udp([second.address])];
        let health = sampled(&upstreams);
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_secs(2)),
            RetryPolicy {
                deadline: Duration::from_secs(3),
                max_retries: 1,
                backoff: Duration::from_millis(10),
            },
        );
        let request = Request::new(question());
        let mut path = Path::off();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        let one = race.next().await.expect("an answer");
        let two = race.next().await.expect("an answer");
        assert_eq!((answered_by(&one), answered_by(&two)), (2, 1));
        assert!(one.arrived < two.arrived);

        let late = server(answer(1), 60).await;
        let early = server(answer(2), 20).await;
        let upstreams = [
            Upstream::udp([late.address]),
            Upstream::udp([early.address]),
        ];
        let health = sampled(&upstreams);
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::ZERO, race.next())
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
        let one = race.next().await.expect("both answered");
        let two = race.next().await.expect("both answered");
        assert_eq!(
            (answered_by(&one), answered_by(&two)),
            (1, 2),
            "the order of the members"
        );
    }

    /// Members that complete together are ended one at a time, and each stays out until it is
    /// ended. A fails and B answers, both before the race is polled again: B comes out, and no
    /// new pair asks C, with no backoff. A and B both fail together twice: each server hears
    /// two queries and is charged two, in order. While B waits to be ended, no pair and no
    /// attempt is reserved: the race used two attempts in one pair, which the count of pairs
    /// and of attempts reads at the end, whatever the timer of a backoff does. Break: let the
    /// pair end while a member that completed waits (`fill` reads only the members that have
    /// not completed), and a second pair is reserved.
    ///
    /// A refill after a move to an open connection waits for no backoff, but it cannot find a
    /// member of its pair that completed and waits: a member meets no socket in its first poll,
    /// in the same pass as the first poll of the other member of its pair, which cannot have
    /// heard its reply yet. Where both meet no socket, the other stays out until it is ended,
    /// so the move search passes over it.
    #[tokio::test]
    async fn members_that_complete_together_end_one_at_a_time() {
        let a = server(Act::Code(Rcode::SERVFAIL), 0).await;
        let b = server(answer(2), 0).await;
        let c = server(answer(3), 0).await;
        let upstreams = [a.address, b.address, c.address].map(|at| Upstream::udp([at]));
        let health = sampled(&upstreams);
        // The timeout of an attempt is far past any stall of a loaded machine: a member that
        // timed out would end as a failure, and the pair would end without B.
        let patient = |retries| {
            Resolution::new(
                UpstreamClient::new().with_timeout(Duration::from_secs(60)),
                RetryPolicy {
                    deadline: Duration::from_secs(120),
                    max_retries: retries,
                    backoff: Duration::ZERO,
                },
            )
        };
        let resolution = patient(2);
        let request = Request::new(question());
        let mut path = Path::off();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::ZERO, race.next())
                .await
                .is_err()
        );
        // Both replies must have left their servers before the race is polled again, so A and B
        // complete together whatever the clock does. The race is not polled while the test waits.
        for server in [&a, &b] {
            server.until(|seen| seen.replied >= 1).await;
        }
        assert_eq!(every_candidate(&mut race).await, [2]);
        assert_eq!(c.counts(), (0, 0), "no new pair while B waited to be ended");
        assert_eq!(
            (race.pairs, race.used),
            (1, 2),
            "no pair and no attempt was reserved while B waited"
        );

        let a = server(Act::Code(Rcode::SERVFAIL), 0).await;
        let b = server(Act::Code(Rcode::SERVFAIL), 0).await;
        let upstreams = [Upstream::udp([a.address]), Upstream::udp([b.address])];
        let health = sampled(&upstreams);
        let resolution = patient(3);
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::ZERO, race.next())
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(every_candidate(&mut race).await, Vec::<u8>::new());
        for server in [&a, &b] {
            assert_eq!(server.counts(), (2, 0));
            let left = race
                .schedule
                .allowance_of(&tadoru_core::Destination::Address(server.address));
            assert_eq!(
                left.left(crate::UpstreamProtocol::Udp),
                1,
                "two of three charged"
            );
        }
    }

    /// The rest of an upstream keeps it from the place beside another: one upstream awake and
    /// one at rest send one query, to the awake one. Break: drop the check of a rest in
    /// `admits`, and the resting one is asked too.
    #[tokio::test]
    async fn an_upstream_at_rest_goes_beside_nobody() {
        let awake = server(answer(1), 30).await;
        let resting = server(answer(2), 30).await;
        let upstreams = [
            Upstream::udp([awake.address]),
            Upstream::udp([resting.address]),
        ];
        let health = sampled(&upstreams);
        let now = Instant::now();
        for _ in 0..3 {
            health.heard(
                1,
                &tadoru_core::Destination::Address(resting.address),
                "udp",
                crate::health::Heard::Silence(None),
                now,
            );
        }
        let probe = health.claim(1, now, Duration::from_secs(2));
        health.heard(
            1,
            &tadoru_core::Destination::Address(resting.address),
            "udp",
            crate::health::Heard::Silence(probe),
            now,
        );
        assert!(
            health.resting(1, Instant::now()),
            "the test needs 1 at rest"
        );
        let resolution = resolving(UpstreamClient::new(), 1, 10);
        let request = Request::new(question());
        let mut path = Path::off();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        assert_eq!(every_candidate(&mut race).await, [1]);
        assert_eq!((awake.counts(), resting.counts()), ((1, 0), (0, 0)));
        assert!(!race.raced());
    }

    /// A place skipped because its chain cannot be walked is filled again in its pair: in the
    /// first pair with no wait and no retry, and in a later pair once the pair waited its
    /// backoff, counted as one retry. A `next` dropped every millisecond around the refill
    /// changes none of it: the same servers hear one query each, the attempts used are the
    /// same, and so is the count. Every server answers, at once or after 20 ms, so the client
    /// waits up to 2 s: a stall of a loaded machine is no timeout, where 300 ms once was one in
    /// a run of the suite. Breaks: give the refill of a later pair the turn `RetryBeside`
    /// before it waited (no backoff and the retry counts differ); count the skip as no attempt
    /// (a fifth place goes out).
    #[tokio::test]
    async fn a_skipped_place_is_filled_again_in_its_pair() {
        let patient = |retries, backoff| {
            Resolution::new(
                UpstreamClient::new().with_timeout(Duration::from_secs(2)),
                RetryPolicy {
                    deadline: Duration::from_secs(5),
                    max_retries: retries,
                    backoff: Duration::from_millis(backoff),
                },
            )
        };
        for dropping in [false, true] {
            let (recorder, handle) = recorder();
            let _recorder = metrics::set_default_local_recorder(&recorder);
            let a = server(answer(1), 20).await;
            let b = server(answer(2), 20).await;
            let c = server(answer(3), 20).await;
            let upstreams = [a.address, b.address, c.address].map(|at| Upstream::udp([at]));
            let health = sampled(&upstreams);
            let resolution = patient(2, 10);
            let request = Request::new(question());
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            race.schedule
                .mark_unwalkable(tadoru_core::Destination::Address(b.address));
            let mut all = Vec::new();
            loop {
                let next = match dropping {
                    true => match tokio::time::timeout(Duration::from_millis(1), race.next()).await
                    {
                        Ok(next) => next,
                        Err(_) => continue,
                    },
                    false => race.next().await,
                };
                match next {
                    Some(candidate) => all.push(answered_by(&candidate)),
                    None => break,
                }
            }
            all.sort_unstable();
            assert_eq!(all, [1, 3], "dropping {dropping}");
            assert_eq!(
                (a.counts(), b.counts(), c.counts()),
                ((1, 0), (0, 0), (1, 0))
            );
            assert_eq!(race.used, 3, "the skip used its attempt");
            assert_eq!(
                count(&handle, UPSTREAM_RETRIES),
                0,
                "a refill of the first pair"
            );
        }

        let (recorder, handle) = recorder();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let a = server(Act::Code(Rcode::SERVFAIL), 0).await;
        let b = server(Act::Code(Rcode::SERVFAIL), 0).await;
        let c = server(answer(3), 0).await;
        let d = server(answer(4), 0).await;
        let upstreams = [a.address, b.address, c.address, d.address].map(|at| Upstream::udp([at]));
        let health = sampled(&upstreams);
        let resolution = patient(3, 50);
        let request = Request::new(question());
        let mut path = Path::off();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        race.schedule
            .mark_unwalkable(tadoru_core::Destination::Address(c.address));
        let started = Instant::now();
        assert_eq!(every_candidate(&mut race).await, [4]);
        assert!(
            started.elapsed() >= Duration::from_millis(50),
            "the later pair waited"
        );
        assert_eq!(c.counts(), (0, 0));
        assert_eq!(race.used, 4);
        assert_eq!(
            count(&handle, UPSTREAM_RETRIES),
            1,
            "the refill of a later pair"
        );
    }

    /// Two upstreams that list one address are one server, and never go in one pair: one query
    /// at a time. Break: drop the check of the address in `admits`.
    #[tokio::test]
    async fn one_address_listed_twice_is_one_server() {
        let one = server(answer(1), 30).await;
        let upstreams = [Upstream::udp([one.address]), Upstream::udp([one.address])];
        let health = sampled(&upstreams);
        let resolution = resolving(UpstreamClient::new(), 1, 10);
        let request = Request::new(question());
        let mut path = Path::off();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        assert_eq!(every_candidate(&mut race).await, [1]);
        assert_eq!(one.counts(), (1, 0));
        assert!(!race.raced());
    }

    /// `count` DoT servers that answer, a client that trusts them all with a budget of
    /// `sockets`, and the servers kept with their upstreams.
    async fn dot_peers(
        count: usize,
        sockets: usize,
    ) -> (Vec<crate::dot::tests::Peer>, Vec<Upstream>, UpstreamClient) {
        let mut peers = Vec::new();
        let mut upstreams = Vec::new();
        for _ in 0..count {
            let (peer, upstream) = crate::dot::tests::answering().await;
            peers.push(peer);
            upstreams.push(upstream);
        }
        let mut roots = peers[0].roots.clone();
        for peer in &peers[1..] {
            roots.roots.extend(peer.roots.roots.iter().cloned());
        }
        let client = UpstreamClient::new()
            .with_max_sockets(sockets)
            .with_timeout(Duration::from_millis(500))
            .with_encrypted(crate::Encrypted::new(
                &crate::TlsClients::new(roots).unwrap(),
            ));
        (peers, upstreams, client)
    }

    /// A member that finds no socket moves to an upstream with an open connection, and its
    /// place in the pair is filled with that move: A has no connection, B and C hold the two
    /// sockets of the budget, so the pair is B and C, as `Beside`, with no retry and no new
    /// connection. Break: fill no place after a move, and C is not asked.
    #[tokio::test]
    async fn a_move_fills_its_place_in_the_pair() {
        let (peers, upstreams, client) = dot_peers(3, 2).await;
        let request = Request::new(question());
        for upstream in &upstreams[1..] {
            client
                .resolve(&request, upstream)
                .await
                .expect("it answers");
        }
        let (recorder, handle) = recorder();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let health = sampled(&upstreams);
        let resolution = resolving(client, 1, 10);
        let mut path = Path::new();
        let mut race = resolution
            .race(
                &request,
                &upstreams,
                &health,
                None,
                &Offer::default(),
                &mut path,
            )
            .await
            .unwrap();
        let mut candidates = 0;
        while race.next().await.is_some() {
            candidates += 1;
        }
        assert_eq!(candidates, 2, "B and C answer");
        assert!(race.raced());
        assert_eq!(count(&handle, UPSTREAM_RETRIES), 0);
        let accepted: Vec<usize> = peers
            .iter()
            .map(|peer| peer.accepted.load(std::sync::atomic::Ordering::SeqCst))
            .collect();
        assert_eq!(accepted, [0, 1, 1], "no connection opened in the race");
    }

    /// An upstream with no sample that keeps meeting a shortage of this machine goes alone,
    /// gets no sample, and stays first, while the next upstream answers each question by the
    /// move. A has no connection and no socket is free, and B holds the one socket. Break: give
    /// the upstream with no sample a place beside, and B is asked beside A as well as by the
    /// move.
    #[tokio::test]
    async fn an_unknown_upstream_short_of_sockets_stays_alone() {
        let (_peers, upstreams, client) = dot_peers(2, 1).await;
        let request = Request::new(question());
        client
            .resolve(&request, &upstreams[1])
            .await
            .expect("it answers");
        let health = UpstreamHealth::new(&upstreams);
        let resolution = resolving(client, 1, 10);
        for question in 0..2 {
            let mut path = Path::off();
            let mut race = resolution
                .race(
                    &request,
                    &upstreams,
                    &health,
                    None,
                    &Offer::default(),
                    &mut path,
                )
                .await
                .unwrap();
            assert_eq!(
                every_candidate(&mut race).await.len(),
                1,
                "question {question}"
            );
            assert!(!race.raced(), "question {question}");
            assert_eq!(race.log.len(), 2, "A alone, then the move to B");
            assert!(race.log.iter().all(|(_, beside)| beside.is_empty()));
            assert_eq!(health.smoothed(0), None, "a shortage is no sample");
        }
    }

    /// The race is `Send`, because the pipeline runs it in a task of its own.
    #[test]
    fn a_race_is_send() {
        fn send<T: Send>() {}
        send::<Race<'static>>();
    }
}
