//! The picker on a real race over loopback, with a judge that the test holds at a gate.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

use dns_proto::{Name, RecordType};
use tokio::sync::watch;

use super::super::race::tests::racing::{
    answer, answered_by, count, gated, question, recorder, sampled, within,
};
use super::super::{Resolution, RetryPolicy};
use super::*;
use crate::path::{Outcome, Purpose, Step};
use crate::telemetry::{UPSTREAM_CHOSEN, UPSTREAM_QUERIES};
use crate::upstream::UpstreamProtocol;
use crate::{Offer, Request, Upstream, UpstreamClient};

/// What the picker asked of the judge, with the last octet of the candidate's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Judge { last: u8, after_another: bool },
    Rule(u8),
}

/// A judge whose judgements end once the test opens its gate, and which passes the candidates in
/// `passes`.
struct Gated {
    passes: Vec<u8>,
    calls: Mutex<Vec<Call>>,
    begun: watch::Sender<usize>,
    gate: watch::Sender<bool>,
}

impl Gated {
    fn passing(passes: &[u8]) -> Self {
        Self {
            passes: passes.to_vec(),
            calls: Mutex::default(),
            begun: watch::Sender::new(0),
            gate: watch::Sender::new(false),
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    /// Wait until the picker started a judgement.
    async fn begun(&self) {
        let mut begun = self.begun.subscribe();
        within(begun.wait_for(|begun| *begun > 0)).await.unwrap();
    }
}

/// A candidate as the judge saw it, by its member and the last octet of its address.
type Seen = (Entrant, u8);

impl RaceJudge for Gated {
    type Judged = Seen;
    type Passed = Seen;
    type Failed = Seen;

    fn judge(&self, candidate: Candidate, after_another: bool) -> Judgement<'_, Seen> {
        let last = answered_by(&candidate);
        let call = Call::Judge {
            last,
            after_another,
        };
        self.calls.lock().unwrap().push(call);
        let mut gate = self.gate.subscribe();
        Box::pin(async move {
            self.begun.send_modify(|begun| *begun += 1);
            gate.wait_for(|open| *open).await.unwrap();
            let mut path = Path::new();
            path.record(|| Step {
                server: tadoru_core::Destination::Address(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)),
                    53,
                )),
                protocol: UpstreamProtocol::Udp,
                zone: None,
                name: Name::from_text("example.com.").unwrap(),
                qtype: RecordType::DNSKEY,
                outcome: Outcome::Answer,
                queries: 1,
                elapsed: Duration::from_millis(5),
                purpose: Purpose::Chain,
            });
            ((candidate.entrant, last), path)
        })
    }

    fn rule(&self, judged: Seen) -> RaceRuling<Seen, Seen> {
        self.calls.lock().unwrap().push(Call::Rule(judged.1));
        match self.passes.contains(&judged.1) {
            true => RaceRuling::Passed(judged),
            false => RaceRuling::Failed(judged),
        }
    }
}

/// One attempt for each upstream, with waits far past those of the fixture, so no machine under
/// load times a held server out.
fn patient() -> Resolution {
    Resolution::new(
        UpstreamClient::new().with_timeout(Duration::from_secs(60)),
        RetryPolicy {
            deadline: Duration::from_secs(120),
            max_retries: 0,
            backoff: Duration::from_millis(10),
        },
    )
}

/// Two candidates in each order of arrival, with each ruling of the two, where the second arrives
/// while the first is judged and where it is held back until the first was ruled on.
///
/// The first that passes goes out. A second one that arrived during the judgement is judged after
/// a first that fails, and is dropped with no judgement after a first that passes. Only the second
/// is after another. The judge rules on each judgement once, before the next one starts. The paths
/// and the failures come in the order judged, each under its own member.
///
/// The counts are read as the picker returns, before anything else can settle the race. A winner
/// leaves both exchanges counted, and a loser that was still held took no latency sample. Breaks:
/// take the settle out (one choice behind a winner whose loser is held); judge no candidate of the
/// queue after a failure; say that no candidate is after another, or that each is; put each path
/// at the front of the list; keep the first of the last arrival.
#[tokio::test]
async fn two_candidates_are_judged_in_turn_until_one_passes() {
    for (one, two) in [(1u8, 2u8), (2, 1)] {
        for passes in [&[][..], &[one], &[two], &[1, 2]] {
            for meanwhile in [true, false] {
                let case = format!("{one} before {two}, {passes:?} pass, meanwhile {meanwhile}");
                let servers = [gated(answer(1)).await, gated(answer(2)).await];
                let upstreams = servers
                    .each_ref()
                    .map(|server| Upstream::udp([server.address]));
                let (at_one, at_two) = (usize::from(one) - 1, usize::from(two) - 1);
                let health = sampled(&upstreams);
                let before = health.smoothed(at_two);
                // After the samples of `sampled`, which count as choices too.
                let (recorder, handle) = recorder();
                let _recorder = metrics::set_default_local_recorder(&recorder);
                let resolution = patient();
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
                let judge = Gated::passing(passes);
                let first_passes = passes.contains(&one);
                let steps = async {
                    for server in &servers {
                        server.until(|seen| seen.udp == 1).await;
                    }
                    servers[at_one].open();
                    judge.begun().await;
                    if meanwhile {
                        servers[at_two].open();
                        // The race takes the reply and its sample while the judgement is held.
                        while health.smoothed(at_two) == before {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        assert_eq!(judge.calls().len(), 1, "{case}: one judgement at a time");
                    }
                    judge.gate.send_replace(true);
                    if !meanwhile && !first_passes {
                        while judge.calls().len() < 2 {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        servers[at_two].open();
                    }
                };
                let (pick, ()) =
                    within(async { tokio::join!(pick_in_race(&mut race, &judge), steps) }).await;
                assert_eq!(count(&handle, UPSTREAM_CHOSEN), 2, "{case}");
                assert_eq!(count(&handle, UPSTREAM_QUERIES), 2, "{case}");
                let held = !meanwhile && first_passes;
                assert_eq!(health.smoothed(at_two) == before, held, "{case}: a sample");

                let judging = |last, after_another| Call::Judge {
                    last,
                    after_another,
                };
                let mut calls = vec![judging(one, false), Call::Rule(one)];
                let mut order = vec![one];
                if !first_passes {
                    calls.extend([judging(two, true), Call::Rule(two)]);
                    order.push(two);
                }
                assert_eq!(judge.calls(), calls, "{case}");
                let judged: Vec<u8> = pick
                    .judged
                    .iter()
                    .map(|(_, path)| match path.steps()[0].socket().ip() {
                        IpAddr::V4(address) => address.octets()[3],
                        IpAddr::V6(_) => unreachable!("the judge uses IPv4"),
                    })
                    .collect();
                assert_eq!(judged, order, "{case}: the paths");
                let members: Vec<Entrant> = pick.judged.iter().map(|(member, _)| *member).collect();
                assert_eq!(pick.first, members.first().copied(), "{case}");
                match pick.end {
                    RaceEnd::Won(member, seen) => {
                        let winner = if first_passes { one } else { two };
                        assert!(passes.contains(&winner), "{case}: a winner");
                        assert_eq!(seen, (member, winner), "{case}");
                        assert_eq!(Some(&member), members.last(), "{case}");
                    }
                    RaceEnd::NonePassed(failed) => {
                        assert!(passes.is_empty(), "{case}: no winner");
                        let expected = [(members[0], one), (members[1], two)];
                        let failed: Vec<Seen> = failed
                            .into_iter()
                            .map(|(member, seen)| {
                                assert_eq!(member, seen.0, "{case}");
                                seen
                            })
                            .collect();
                        assert_eq!(failed, expected, "{case}");
                    }
                }
            }
        }
    }
}

/// A picker that is dropped while it judges, with the other exchange out, rules on nothing and
/// settles nothing: the exchange that ended counts, and the one that was out does not. Break:
/// settle the race as its first candidate arrives (two choices).
#[tokio::test]
async fn a_picker_that_is_dropped_settles_nothing() {
    let servers = [gated(answer(1)).await, gated(answer(2)).await];
    let upstreams = servers
        .each_ref()
        .map(|server| Upstream::udp([server.address]));
    let health = sampled(&upstreams);
    // After the samples of `sampled`, which count as choices too.
    let (recorder, handle) = recorder();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let resolution = patient();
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
    let judge = Gated::passing(&[1, 2]);
    let held = async {
        for server in &servers {
            server.until(|seen| seen.udp == 1).await;
        }
        servers[0].open();
        judge.begun().await;
    };
    tokio::select! {
        _ = pick_in_race(&mut race, &judge) => panic!("the judgement is held"),
        () = held => {}
    }
    assert!(race.raced(), "both exchanges went out");
    drop(race);
    assert_eq!(
        judge.calls(),
        [Call::Judge {
            last: 1,
            after_another: false
        }]
    );
    assert_eq!(count(&handle, UPSTREAM_CHOSEN), 1);
    assert_eq!(count(&handle, UPSTREAM_QUERIES), 1);
}
