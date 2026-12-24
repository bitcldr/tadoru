//! The pick of a race of upstreams: which candidate goes out, as the judge of the caller says.
//!
//! The race gives candidates and the judge says what each one comes to. This module holds the
//! order between the two and no rule of its own: it does not rank a failure, holds no budget and
//! counts nothing.

use resolver::{Candidate, Entrant, Path, Race};
use std::collections::VecDeque;
use std::pin::Pin;

/// A judgement under way, which gives what the reply is and the path of its own questions.
pub(crate) type Judgement<'s, T> = Pin<Box<dyn Future<Output = (T, Path)> + Send + 's>>;

/// The judge of the candidates of one race.
pub(crate) trait RaceJudge {
    /// What a judgement gives.
    type Judged: Send;
    /// A candidate that goes out.
    type Passed: Send;
    /// A candidate that does not, with what the caller needs to choose among such ones.
    type Failed: Send;

    /// Start the judgement of `candidate`. The future owns the path of its questions and gives it
    /// back. `after_another` says that a candidate of this race was judged before. What the judge
    /// reads of its budget here, before the future runs, is what the one before left.
    fn judge(&self, candidate: Candidate, after_another: bool) -> Judgement<'_, Self::Judged>;

    /// What a judgement that ended comes to. It is called once for each, at its end.
    fn rule(&self, judged: Self::Judged) -> RaceRuling<Self::Passed, Self::Failed>;
}

/// What the judge says of one candidate.
pub(crate) enum RaceRuling<P, F> {
    Passed(P),
    Failed(F),
}

/// How the pick ended.
pub(crate) enum RaceEnd<P, F> {
    /// The first candidate that passed. The race is settled.
    Won(Entrant, P),
    /// No candidate passed, and the race has none to give any more: each failure, in the order
    /// judged.
    NonePassed(Vec<(Entrant, F)>),
}

/// What [`pick_in_race`] gives back beside the race.
pub(crate) struct RacePick<P, F> {
    pub(crate) end: RaceEnd<P, F>,
    /// The first candidate to arrive, whatever it came to.
    pub(crate) first: Option<Entrant>,
    /// The path of each judgement that ended, in the order judged.
    pub(crate) judged: Vec<(Entrant, Path)>,
}

/// Judge the candidates of `race` until one passes or no more can come.
///
/// The candidates are judged one at a time, in the order of arrival, so two never share the budget
/// of the judge at one moment. While one is judged, [`Race::next`] is polled beside it, so the
/// other exchange goes on and its time is measured, and a candidate that arrives meanwhile waits in
/// a queue. The first that passes wins, and [`Race::settle`] drops the rest.
///
/// Dropped before its end, it drops the judgement and the queue and settles nothing.
pub(crate) async fn pick_in_race<J: RaceJudge + Sync>(
    race: &mut Race<'_>,
    judge: &J,
) -> RacePick<J::Passed, J::Failed> {
    let mut queue: VecDeque<Candidate> = VecDeque::new();
    let mut current: Option<(Entrant, Judgement<'_, J::Judged>)> = None;
    let mut done = false;
    let mut after_another = false;
    let mut first: Option<Entrant> = None;
    let mut paths: Vec<(Entrant, Path)> = Vec::new();
    let mut failed: Vec<(Entrant, J::Failed)> = Vec::new();
    loop {
        if current.is_none()
            && let Some(candidate) = queue.pop_front()
        {
            let entrant = candidate.entrant;
            current = Some((entrant, judge.judge(candidate, after_another)));
            after_another = true;
        }
        if done && current.is_none() && queue.is_empty() {
            return RacePick {
                end: RaceEnd::NonePassed(failed),
                first,
                judged: paths,
            };
        }
        let active = current.is_some();
        let judging_now = async {
            match current.as_mut() {
                Some((_, judgement)) => judgement.as_mut().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            (judged, own_path) = judging_now, if active => {
                let Some((entrant, _)) = current.take() else {
                    continue;
                };
                paths.push((entrant, own_path));
                match judge.rule(judged) {
                    RaceRuling::Passed(passed) => {
                        race.settle();
                        return RacePick {
                            end: RaceEnd::Won(entrant, passed),
                            first,
                            judged: paths,
                        };
                    }
                    RaceRuling::Failed(failure) => failed.push((entrant, failure)),
                }
            }
            next = race.next(), if !done => match next {
                Some(candidate) => {
                    first.get_or_insert(candidate.entrant);
                    queue.push_back(candidate);
                }
                None => done = true,
            },
        }
    }
}
