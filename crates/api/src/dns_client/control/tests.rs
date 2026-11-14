//! The admission of the DNS client: the one permit, the window, and the channel to the task. The
//! clock of each test that waits is paused, so time moves only by `advance` or where every task
//! waits on a timer, and every other wait has a bound of seconds.

use std::sync::mpsc as std_mpsc;

use serde_json::json;
use tadoru_core::destination::Unsendable;

use super::*;
use crate::dns_client::{
    DnsClientAttempt, DnsClientAttemptOutcome, DnsClientOutcome, DnsClientQuery, DnsClientServer,
    DnsClientTransport, Unanswered,
};

fn request() -> DnsClientRequest {
    serde_json::from_value::<DnsClientQuery>(json!({"server": "192.0.2.53", "name": "a.example"}))
        .unwrap()
        .check()
        .unwrap()
}

fn actor() -> DnsClientActor {
    DnsClientActor::account("operator")
}

fn server() -> DnsClientServer {
    DnsClientServer {
        address: Some("192.0.2.53".parse().unwrap()),
        port: 53,
        certificate_name: None,
        path: None,
        host_name: None,
        resolved: Vec::new(),
    }
}

fn unanswered() -> Unconverted {
    Unconverted::unanswered(server(), Vec::new(), Unanswered::Timeout, None)
}

/// A reply of ID 0x1234 to `a. A IN`, with the record `a. 300 IN A 192.0.2.1`.
fn answered() -> Unconverted {
    let octets = [
        &[0x12, 0x34, 0x81, 0x80][..],
        &[0, 1, 0, 1, 0, 0, 0, 0],
        &[1, b'a', 0, 0, 1, 0, 1],
        &[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1],
    ]
    .concat();
    let attempt = DnsClientAttempt {
        transport: DnsClientTransport::Udp,
        outcome: DnsClientAttemptOutcome::Answered,
        problem: None,
        handshake_us: None,
        elapsed_us: 900,
        size: Some(43),
        status: None,
        content_type: None,
        dropped_datagrams: None,
        age: None,
    };
    Unconverted::answered(server(), vec![attempt], octets)
}

fn refusal() -> RefusedAddress {
    RefusedAddress {
        address: "169.254.169.254".parse().unwrap(),
        refusal: Refusal::Address(Unsendable::LinkLocal),
    }
}

/// The next ask, by a bound of seconds.
async fn next(asks: &mut mpsc::Receiver<DnsClientAsk>) -> DnsClientAsk {
    tokio::time::timeout(Duration::from_secs(10), asks.recv())
        .await
        .expect("an ask comes")
        .expect("the channel is open")
}

/// A query of `control` on a task of its own, as a handler.
fn spawn_ask(control: &DnsClientControl) -> tokio::task::JoinHandle<Result<Answered, NotAsked>> {
    let control = control.clone();
    tokio::spawn(async move { control.ask(request(), actor()).await })
}

/// A task that accepts each ask and answers at once, and drops its share of the permit, as a task
/// of the binary does when the sockets of a query are closed.
fn accepting(mut asks: mpsc::Receiver<DnsClientAsk>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(ask) = asks.recv().await {
            let accepted = ask.accept().unwrap();
            accepted.reply.send(unanswered());
        }
    })
}

fn busy(answer: &Result<Answered, NotAsked>) -> bool {
    matches!(answer, Err(NotAsked::Busy))
}

/// A second query while one runs is busy, at each step of the first, and charges nothing. The
/// permit comes back only when the handler and the task have both let go of it.
#[tokio::test(start_paused = true)]
async fn a_second_query_while_one_runs_is_busy_and_charges_nothing() {
    let (control, mut asks) = DnsClientControl::channel();
    let first = spawn_ask(&control);
    let held = next(&mut asks).await;
    // The task holds the ask and has not decided.
    assert!(busy(&control.ask(request(), actor()).await));
    assert_eq!((control.free(), control.charged(Instant::now())), (0, 0));
    let accepted = held.accept().unwrap();
    assert!(busy(&control.ask(request(), actor()).await));
    assert_eq!((control.free(), control.charged(Instant::now())), (0, 1));
    accepted.reply.send(unanswered());
    let Ok(Answered::Asked { permit, .. }) = first.await.unwrap() else {
        panic!("the first query is answered")
    };
    // The handler's share and the task's share both hold the permit.
    drop(permit);
    assert!(busy(&control.ask(request(), actor()).await));
    drop(accepted.permit);
    assert_eq!(control.free(), 1);
    // The next query runs, and the busy ones charged nothing.
    let third = spawn_ask(&control);
    next(&mut asks)
        .await
        .accept()
        .unwrap()
        .reply
        .send(unanswered());
    assert!(matches!(third.await.unwrap(), Ok(Answered::Asked { .. })));
    assert_eq!(control.charged(Instant::now()), 2);
}

/// 60 quick queries are taken, the burst included, and the 61st is refused with its wait. The
/// permit is free at once after the refusal.
#[tokio::test(start_paused = true)]
async fn sixty_quick_queries_are_taken_and_the_61st_waits() {
    let (control, asks) = DnsClientControl::channel();
    let task = accepting(asks);
    for query in 0..60 {
        let answered = control.ask(request(), actor()).await;
        assert!(matches!(answered, Ok(Answered::Asked { .. })), "{query}");
    }
    let refused = control.ask(request(), actor()).await;
    assert!(
        matches!(refused, Err(NotAsked::Rate { wait }) if wait == Duration::from_secs(60)),
        "{refused:?}"
    );
    assert_eq!(refused.unwrap_err().retry_after(), Some(60));
    assert_eq!(control.free(), 1);
    tokio::time::advance(Duration::from_secs(59)).await;
    let refused = control.ask(request(), actor()).await;
    assert!(
        matches!(refused, Err(NotAsked::Rate { wait }) if wait == Duration::from_secs(1)),
        "{refused:?}"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(
        control.ask(request(), actor()).await,
        Ok(Answered::Asked { .. })
    ));
    assert_eq!(control.charged(Instant::now()), 1);
    task.abort();
}

/// A charge holds its place for 60 seconds exactly: refused 1 ms before, taken at the second.
#[test]
fn a_charge_frees_its_place_60_seconds_after_it() {
    let start = Instant::now();
    let mut window = Window::default();
    for _ in 0..60 {
        window.charge(start);
    }
    let just_before = start + Duration::from_millis(59_999);
    assert_eq!(window.room(just_before), Err(Duration::from_millis(1)));
    assert_eq!(window.charged.len(), 60);
    assert_eq!(window.room(start + Duration::from_secs(60)), Ok(()));
    assert_eq!(window.charged.len(), 0);
}

/// The window slides: no minute of the clock empties it. 60 charges, two a second from 30.0 s to
/// 59.5 s, leave no room at 61 s, the next minute of a clock, until the first frees at 90 s.
#[test]
fn the_window_slides_past_a_minute_boundary() {
    let start = Instant::now();
    let at = |millis: u64| start + Duration::from_millis(millis);
    let mut window = Window::default();
    for half in 0..60 {
        window.charge(at(30_000 + half * 500));
    }
    assert_eq!(window.room(at(61_000)), Err(Duration::from_secs(29)));
    assert_eq!(window.room(at(89_999)), Err(Duration::from_millis(1)));
    assert_eq!(window.room(at(90_000)), Ok(()));
    assert_eq!(window.charged.len(), 59);
    assert_eq!(window.room(at(90_500)), Ok(()));
    assert_eq!(window.charged.len(), 58);
}

/// A generator of the walk, xorshift, so each seed gives one run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// A walk of the window against an oracle that keeps every charge and counts those of the last 60
/// seconds: each try that the window takes, the oracle has room for, and each refusal has 60 and
/// the wait until the oldest of them is 60 seconds old.
#[test]
fn a_walk_of_the_window_agrees_with_an_oracle() {
    for seed in [1, 7, 0x9e37_79b9_7f4a_7c15] {
        let mut draws = Draws(seed);
        let start = Instant::now();
        let mut now = start;
        let mut window = Window::default();
        let mut every: Vec<Instant> = Vec::new();
        let (mut taken, mut refused) = (0, 0);
        for _ in 0..10_000 {
            now += Duration::from_millis(draws.next() % 1_500);
            let last: Vec<Instant> = every
                .iter()
                .copied()
                .filter(|&at| now.duration_since(at) < Duration::from_secs(60))
                .collect();
            match window.room(now) {
                Ok(()) => {
                    assert!(last.len() < 60, "{seed}: taken with {} charges", last.len());
                    window.charge(now);
                    every.push(now);
                    taken += 1;
                }
                Err(wait) => {
                    assert_eq!(last.len(), 60, "{seed}");
                    assert_eq!(wait, last[0] + Duration::from_secs(60) - now, "{seed}");
                    refused += 1;
                }
            }
        }
        // The walk reaches both sides.
        assert!(taken > 0 && refused > 0, "{seed}: {taken} {refused}");
    }
}

/// A target that the rule refuses charges nothing: 60 refused, then 60 taken, then the 61st
/// waits. The permit is free before the handler hears of the refusal.
#[tokio::test(start_paused = true)]
async fn a_refused_target_charges_nothing() {
    let (control, mut asks) = DnsClientControl::channel();
    for _ in 0..60 {
        let handler = spawn_ask(&control);
        next(&mut asks).await.refuse(vec![refusal()]);
        let Ok(Answered::Refused(addresses)) = handler.await.unwrap() else {
            panic!("refused")
        };
        assert_eq!(
            addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "169.254.169.254 is link-local, which needs an interface to mean anything, and \
                 holds the metadata service of most clouds"
            ]
        );
        assert_eq!(control.free(), 1);
    }
    assert_eq!(control.charged(Instant::now()), 0);
    let task = accepting(asks);
    for _ in 0..60 {
        assert!(matches!(
            control.ask(request(), actor()).await,
            Ok(Answered::Asked { .. })
        ));
    }
    assert!(matches!(
        control.ask(request(), actor()).await,
        Err(NotAsked::Rate { .. })
    ));
    task.abort();
}

/// Two callers at once, on two listeners, each with its clone of the one control: one runs and
/// the other is busy, in each of 200 rounds. It catches a control whose clones do not share one
/// permit, which admits both in every round. The admission has no check before its take: it is
/// one `try_acquire`, so no interleaving of the two can admit both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_callers_at_once_from_two_listeners_one_runs() {
    let (control, _asks) = DnsClientControl::channel();
    for round in 0..200 {
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let callers = [control.clone(), control.clone()].map(|listener| {
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                listener.admit()
            })
        });
        let [one, two] = callers;
        let (one, two) = tokio::time::timeout(Duration::from_secs(10), async {
            (one.await.unwrap(), two.await.unwrap())
        })
        .await
        .expect("both callers end");
        let admitted = [&one, &two].iter().filter(|result| result.is_ok()).count();
        let refused = [&one, &two]
            .iter()
            .filter(|result| matches!(result, Err(NotAsked::Busy)))
            .count();
        assert_eq!((admitted, refused), (1, 1), "round {round}");
        drop((one, two));
        assert_eq!(control.free(), 1, "round {round}");
    }
}

/// A handler that goes away before the decision frees the permit at once, and the task finds the
/// ask expired and charges nothing. One that goes away after the acceptance leaves its query to
/// the task, which charged it, and the permit stays with the task's share until it drops.
#[tokio::test(start_paused = true)]
async fn a_handler_that_goes_away_frees_an_undecided_ask_and_leaves_an_accepted_one() {
    let (control, mut asks) = DnsClientControl::channel();
    let handler = spawn_ask(&control);
    let ask = next(&mut asks).await;
    handler.abort();
    assert!(handler.await.unwrap_err().is_cancelled());
    assert_eq!(
        control.free(),
        1,
        "freed while the task still holds the ask"
    );
    assert!(ask.accept().is_err());
    assert_eq!(control.charged(Instant::now()), 0);
    // After the acceptance.
    let handler = spawn_ask(&control);
    let accepted = next(&mut asks).await.accept().unwrap();
    handler.abort();
    assert!(handler.await.unwrap_err().is_cancelled());
    assert_eq!(control.charged(Instant::now()), 1);
    accepted.reply.send(unanswered());
    assert_eq!(control.free(), 0);
    drop(accepted.permit);
    assert_eq!(control.free(), 1);
}

/// A task that holds its channel but never reads it leaves the permit free after each wait: every
/// later ask is `NotAccepted` after a second, never busy for good (review CC-A-003).
#[tokio::test(start_paused = true)]
async fn a_stalled_task_leaves_each_ask_not_accepted_and_the_permit_free() {
    let (control, _held) = DnsClientControl::channel();
    for round in 0..3 {
        let start = Instant::now();
        let asked = control.ask(request(), actor()).await;
        assert!(
            matches!(asked, Err(NotAsked::NotAccepted)),
            "{round}: {asked:?}"
        );
        assert_eq!(Instant::now() - start, Duration::from_secs(1), "{round}");
        assert_eq!(
            (control.free(), control.charged(Instant::now())),
            (1, 0),
            "{round}"
        );
    }
}

/// An ask that the task comes to after its second has passed is expired and charges nothing, even
/// where the handler has not yet run its own timer: the handler is polled once, the paused clock
/// moves past the second with no poll of it, and then the task accepts (review CC-C-001). The
/// control: the same order within the second is charged.
#[tokio::test(start_paused = true)]
async fn an_overdue_ask_is_not_charged_before_the_handler_runs_its_timer() {
    for (late, expected) in [(true, 0), (false, 1)] {
        let (control, mut asks) = DnsClientControl::channel();
        let mut handler = Box::pin(control.ask(request(), actor()));
        assert!(futures_poll_once(&mut handler).await.is_none(), "{late}");
        let ask = asks.try_recv().expect("the handler sent its ask");
        let past = match late {
            true => DnsClientControl::ACCEPT_WAIT + Duration::from_millis(1),
            false => DnsClientControl::ACCEPT_WAIT - Duration::from_millis(1),
        };
        tokio::time::advance(past).await;
        let accepted = ask.accept();
        assert_eq!(accepted.is_err(), late, "{late}");
        assert_eq!(control.charged(Instant::now()), expected, "{late}");
        match accepted {
            Err(_) => {
                assert_eq!(control.free(), 1, "the permit went back");
                assert!(matches!(handler.await, Err(NotAsked::NotAccepted)));
            }
            Ok(accepted) => {
                accepted.reply.send(unanswered());
                assert!(matches!(handler.await, Ok(Answered::Asked { .. })));
            }
        }
    }
}

/// The end of the wait and the decision of the task take one claim, so they cannot both win: a
/// claim that the task took gives its decision, and one that it did not gives `NotAccepted` and
/// frees the permit (review CC-A-002).
#[tokio::test(start_paused = true)]
async fn the_end_of_the_wait_and_the_acceptance_cannot_both_win() {
    let (control, _asks) = DnsClientControl::channel();
    // The task took the claim and decided, as `accept` does under the lock.
    let claim = Arc::new(Claim::new(
        control.admit().unwrap(),
        Instant::now() + DnsClientControl::ACCEPT_WAIT,
    ));
    let release = Release(Arc::clone(&claim));
    let (decided, mut decision) = oneshot::channel();
    let taken = claim.lock().take().unwrap();
    let deadline = Instant::now() + DnsClientControl::QUERY_TIME;
    decided.send(Decided::Accepted { deadline }).unwrap();
    assert!(matches!(
        release.expire(&mut decision),
        Ok(Decided::Accepted { deadline: at }) if at == deadline
    ));
    assert_eq!(control.free(), 0, "the task holds the permit");
    drop((taken, release));
    assert_eq!(control.free(), 1);
    // Nobody took the claim: the end of the wait takes it and frees the permit.
    let claim = Arc::new(Claim::new(
        control.admit().unwrap(),
        Instant::now() + DnsClientControl::ACCEPT_WAIT,
    ));
    let release = Release(Arc::clone(&claim));
    let (_decided, mut decision) = oneshot::channel::<Decided>();
    assert!(matches!(
        release.expire(&mut decision),
        Err(NotAsked::NotAccepted)
    ));
    assert_eq!(control.free(), 1);
    assert!(claim.lock().is_none(), "no task can take it now");
}

/// The task decides within a second, or the handler stops waiting and frees the permit, and an ask
/// that the task comes to after that is expired and charges nothing.
#[tokio::test(start_paused = true)]
async fn an_ask_that_waits_past_its_time_is_not_accepted_or_charged() {
    let (control, mut asks) = DnsClientControl::channel();
    let start = Instant::now();
    let handler = spawn_ask(&control);
    let ask = next(&mut asks).await;
    // The handler waits on its timer alone, so the paused clock moves to it.
    assert!(matches!(handler.await.unwrap(), Err(NotAsked::NotAccepted)));
    assert_eq!(Instant::now() - start, Duration::from_secs(1));
    assert_eq!(control.free(), 1, "the handler freed it");
    let expired = ask.accept().unwrap_err();
    assert_eq!(expired.actor.as_str(), "operator");
    assert_eq!((control.free(), control.charged(Instant::now())), (1, 0));
    // The control: an ask that the task comes to in time is charged.
    let handler = spawn_ask(&control);
    let ask = next(&mut asks).await;
    tokio::time::advance(Duration::from_millis(999)).await;
    let accepted = ask.accept().unwrap();
    assert_eq!(control.charged(Instant::now()), 1);
    assert_eq!(
        accepted.deadline - start,
        Duration::from_millis(1_000 + 999 + 15_000)
    );
    accepted.reply.send(unanswered());
    let Ok(Answered::Asked { deadline, .. }) = handler.await.unwrap() else {
        panic!("answered")
    };
    assert_eq!(deadline, accepted.deadline);
}

/// The deadline is 15 seconds after the acceptance, and the handler waits for the reply until one
/// second after it. The permit stays with the task, which still runs.
#[tokio::test(start_paused = true)]
async fn the_handler_waits_until_a_second_past_the_deadline() {
    let (control, mut asks) = DnsClientControl::channel();
    let handler = spawn_ask(&control);
    let ask = next(&mut asks).await;
    tokio::time::advance(Duration::from_millis(400)).await;
    let accepted = ask.accept().unwrap();
    let accepted_at = Instant::now();
    assert_eq!(accepted.deadline - accepted_at, Duration::from_secs(15));
    assert!(matches!(handler.await.unwrap(), Err(NotAsked::Late)));
    assert_eq!(Instant::now() - accepted_at, Duration::from_secs(16));
    assert_eq!((control.free(), control.charged(Instant::now())), (0, 1));
    drop(accepted);
    assert_eq!(control.free(), 1);
}

/// With no task that receives the asks, a query is `Gone`, the permit free and nothing charged.
#[tokio::test(start_paused = true)]
async fn a_query_with_no_task_is_gone() {
    let (control, asks) = DnsClientControl::channel();
    drop(asks);
    assert!(matches!(
        control.ask(request(), actor()).await,
        Err(NotAsked::Gone)
    ));
    assert_eq!((control.free(), control.charged(Instant::now())), (1, 0));
}

/// A task that panics fails its query, before the charge and after it. The charge stays as it was
/// at the panic, and the next query is admitted once the task has unwound.
#[tokio::test(start_paused = true)]
async fn a_task_that_panics_fails_its_query_and_frees_the_permit() {
    for charge in [false, true] {
        let (control, mut asks) = DnsClientControl::channel();
        let handler = spawn_ask(&control);
        let ask = next(&mut asks).await;
        let task = tokio::spawn(async move {
            let _held = match charge {
                true => Ok(ask.accept().unwrap()),
                false => Err(ask),
            };
            panic!("the task of the query panics");
        });
        assert!(task.await.unwrap_err().is_panic());
        assert!(
            matches!(handler.await.unwrap(), Err(NotAsked::Failed)),
            "{charge}"
        );
        assert_eq!(
            control.charged(Instant::now()),
            usize::from(charge),
            "{charge}"
        );
        assert_eq!(control.free(), 1, "{charge}");
        let next_query = spawn_ask(&control);
        next(&mut asks).await.refuse(Vec::new());
        assert!(matches!(
            next_query.await.unwrap(),
            Ok(Answered::Refused(_))
        ));
    }
}

/// An accepted query, answered, with its two shares of the permit: the handler's share in a real
/// conversion of task 12, and the cleanup task's share.
async fn asked(
    control: &DnsClientControl,
    asks: &mut mpsc::Receiver<DnsClientAsk>,
) -> (Unconverted, Arc<Charged>, Instant, Arc<Charged>) {
    let handler = spawn_ask(control);
    let accepted = next(asks).await.accept().unwrap();
    let cleanup = Arc::clone(&accepted.permit);
    drop(accepted.permit);
    accepted.reply.send(answered());
    let Ok(Answered::Asked {
        reply,
        permit,
        deadline,
    }) = handler.await.unwrap()
    else {
        panic!("answered")
    };
    (reply, permit, deadline, cleanup)
}

/// The admission stays busy until the conversion and the cleanup both let go of the permit, in
/// either order (review CC-P-004).
#[tokio::test(start_paused = true)]
async fn the_permit_holds_until_the_conversion_and_the_cleanup_both_end() {
    for cleanup_first in [true, false] {
        let (control, mut asks) = DnsClientControl::channel();
        let (reply, permit, deadline, cleanup) = asked(&control, &mut asks).await;
        let cleanup = match cleanup_first {
            true => {
                drop(cleanup);
                assert_eq!(control.free(), 0, "the conversion holds it");
                None
            }
            false => Some(cleanup),
        };
        let converted = reply.convert(deadline, permit).await.unwrap();
        assert_eq!(converted.outcome, DnsClientOutcome::Answered);
        match cleanup {
            None => assert_eq!(control.free(), 1),
            Some(cleanup) => {
                assert_eq!(control.free(), 0, "the cleanup holds it");
                assert!(busy(&control.ask(request(), actor()).await));
                drop(cleanup);
                assert_eq!(control.free(), 1);
            }
        }
    }
}

/// A runtime with one blocking thread, which the test holds, so a conversion waits in the queue.
fn one_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

/// A conversion that waits for a held blocking thread keeps the permit until its future goes away
/// or its deadline passes. Either frees the permit at once, while the thread is still held. The
/// control: a future that is kept holds the permit until its conversion ends. Task 12 holds that a
/// conversion that finds no permit never runs (`reply/tests.rs`).
#[test]
fn a_cancelled_or_expired_conversion_frees_the_permit_at_once() {
    for (way, expected) in [("kept", 0), ("cancelled", 1), ("expired", 1)] {
        one_thread().block_on(async {
            let (control, mut asks) = DnsClientControl::channel();
            let (reply, permit, deadline, cleanup) = asked(&control, &mut asks).await;
            drop(cleanup);
            let (free, held) = std_mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = held.recv_timeout(Duration::from_secs(30));
            });
            let mut conversion = Box::pin(reply.convert(deadline, permit));
            // One poll queues the conversion behind the blocker, which holds the only thread.
            let polled = futures_poll_once(&mut conversion).await;
            assert!(polled.is_none(), "{way}: the thread is held");
            assert_eq!(control.free(), 0, "{way}: the queued conversion holds it");
            match way {
                "cancelled" => drop(conversion),
                "expired" => {
                    tokio::time::advance(DnsClientControl::QUERY_TIME).await;
                    let converted = conversion.await.unwrap();
                    assert_eq!(converted.outcome, DnsClientOutcome::Timeout, "{way}");
                }
                _ => {
                    assert_eq!(control.free(), 0, "{way}");
                    free.send(()).unwrap();
                    let converted = tokio::time::timeout(Duration::from_secs(10), conversion)
                        .await
                        .expect("the conversion ends")
                        .unwrap();
                    assert_eq!(converted.outcome, DnsClientOutcome::Answered);
                    assert_eq!(control.free(), 1);
                    blocker.await.unwrap();
                    return;
                }
            }
            assert_eq!(
                control.free(),
                expected,
                "{way}: freed while the thread is held"
            );
            free.send(()).unwrap();
            blocker.await.unwrap();
        });
    }
}

/// Poll `future` once, and give back its output where it was ready.
async fn futures_poll_once<F: std::future::Future + Unpin>(future: &mut F) -> Option<F::Output> {
    std::future::poll_fn(|context| {
        std::task::Poll::Ready(match std::pin::Pin::new(&mut *future).poll(context) {
            std::task::Poll::Ready(output) => Some(output),
            std::task::Poll::Pending => None,
        })
    })
    .await
}

/// The seconds of `Retry-After`: 1 for busy, and the wait rounded up, 1 at least, for the rate.
#[test]
fn retry_after_rounds_the_wait_up() {
    let rate = |millis| {
        NotAsked::Rate {
            wait: Duration::from_millis(millis),
        }
        .retry_after()
    };
    assert_eq!(NotAsked::Busy.retry_after(), Some(1));
    assert_eq!(rate(1), Some(1));
    assert_eq!(rate(500), Some(1));
    assert_eq!(rate(1_000), Some(1));
    assert_eq!(rate(59_001), Some(60));
    assert_eq!(rate(60_000), Some(60));
    for other in [
        NotAsked::Gone,
        NotAsked::Failed,
        NotAsked::NotAccepted,
        NotAsked::Late,
    ] {
        assert_eq!(other.retry_after(), None);
    }
}

/// An actor holds 64 octets at most, cut at the boundary of a character.
#[test]
fn an_actor_holds_64_octets_at_most() {
    let sixty_four = "a".repeat(64);
    assert_eq!(DnsClientActor::account(&sixty_four).as_str(), sixty_four);
    assert_eq!(
        DnsClientActor::account(&"a".repeat(65)).as_str(),
        sixty_four
    );
    // `é` is two octets, at 64 and 65: the cut leaves it out whole.
    let across = format!("{}é", "a".repeat(63));
    assert_eq!(DnsClientActor::account(&across).as_str(), "a".repeat(63));
    assert_eq!(DnsClientActor::token("t-1234").as_str(), "token:t-1234");
    assert_eq!(
        DnsClientActor::token(&"b".repeat(80)).as_str(),
        format!("token:{}", "b".repeat(58))
    );
}
