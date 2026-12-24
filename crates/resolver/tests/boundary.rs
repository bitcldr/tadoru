//! What a crate above `resolver` names of it by its root. `pipeline` lends the budget of a question
//! to each chase of its aliases, so `Spend` and `offer_of` stay public at the root of the crate.
//! It also asks which failed candidate of a race answers, so `RaceFailure` and `fallback` do too.
//! It judges the candidates of a race itself, so `pick_in_race` and `RaceJudge` do with the types
//! that they name.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use dns_proto::{Class, Name, Question, RecordType};
use resolver::{
    Candidate, Judgement, Offer, Path, RaceEnd, RaceFailure, RaceJudge, RacePick, RaceRuling,
    Request, Resolution, RetryPolicy, Share, Spend, Upstream, UpstreamClient, UpstreamHealth,
    fallback, offer_of, pick_in_race,
};

/// A crate outside takes the share, gives it back and reads the deadline. Break: make `Spend`,
/// `offer_of`, a method that this test calls or the field private, and this file does not build.
#[test]
fn a_crate_above_lends_the_budget_of_a_question() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let spend = Spend::until(deadline);
    assert_eq!(spend.deadline, deadline);

    let share: Share = spend.take();
    assert!(spend.reduced(), "the share is out");
    spend.give_share(share);
    assert!(!spend.reduced(), "the share came back whole");

    spend.follow();
    assert!(spend.later());
    spend.give_back(None);
    assert_eq!(spend.take().asked, Spend::spent().asked);

    assert!(offer_of(Some(&spend), true).lost(4096));
    assert!(
        offer_of(Some(&spend), true).smaller(),
        "the offer is the one of the budget"
    );
}

/// A crate outside ranks failures whose cause is a type of its own, which has no trait at all. The
/// rank reads no cause: two of them tie, and the earlier answers. Break: make `RaceFailure` or
/// `fallback` private, or ask a trait of the cause, and this file does not build. Take the later of
/// a tie, or rank a failure code, and the test fails.
#[test]
fn a_crate_above_ranks_failures_with_a_cause_of_its_own() {
    struct Cause;

    let failed = [
        RaceFailure::Code,
        RaceFailure::Refused,
        RaceFailure::Unjudged(Cause),
        RaceFailure::Unjudged(Cause),
    ];
    assert_eq!(fallback(&failed), Some(2));
    assert_eq!(fallback(&[RaceFailure::<Cause>::Code]), None);
}

/// A crate outside judges the candidates of a race with a judge of its own, whose types have no
/// trait at all. Both upstreams are silent here, so no candidate comes and the judge is never
/// asked. Break: make `pick_in_race`, `RaceJudge` or a type that they name private, or ask a trait
/// of the judge's types, and this file does not build.
#[tokio::test]
async fn a_crate_above_judges_a_race_with_a_judge_of_its_own() {
    struct Passed;
    struct Failed;
    struct Judge;

    impl RaceJudge for Judge {
        type Judged = bool;
        type Passed = Passed;
        type Failed = Failed;

        fn judge(&self, candidate: Candidate, after_another: bool) -> Judgement<'_, bool> {
            let passes = !after_another && !candidate.reply.answers.is_empty();
            Box::pin(async move { (passes, Path::off()) })
        }

        fn rule(&self, judged: bool) -> RaceRuling<Passed, Failed> {
            match judged {
                true => RaceRuling::Passed(Passed),
                false => RaceRuling::Failed(Failed),
            }
        }
    }

    let silent = [0, 1].map(|_| std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap());
    let upstreams = silent
        .each_ref()
        .map(|socket| Upstream::udp([socket.local_addr().unwrap()]));
    let resolution = Resolution::new(
        UpstreamClient::new().with_timeout(Duration::from_millis(50)),
        RetryPolicy {
            max_retries: 0,
            ..RetryPolicy::default()
        },
    );
    let health = UpstreamHealth::new(&upstreams);
    let request = Request::new(Question {
        name: Name::from_text("example.").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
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
    let RacePick { end, first, judged } = pick_in_race(&mut race, &Judge).await;
    assert!(matches!(end, RaceEnd::NonePassed(failed) if failed.is_empty()));
    assert!(first.is_none() && judged.is_empty());
}
