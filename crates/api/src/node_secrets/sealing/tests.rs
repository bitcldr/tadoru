//! What an ask for the key gives where no key comes. The key itself comes from the real secret task, whose tests
//! ask through this too.

use std::time::Duration;

use tokio::sync::mpsc;

use super::super::tests::traced;
use super::*;

/// The bound of a wait that a test does not let pass.
const DEADLINE: Duration = Duration::from_secs(10);

/// An end of the caller that comes after each wait of the control.
fn later() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(3_600)
}

async fn taken(asks: &mut mpsc::Receiver<SecretAsk>) -> SealingAsk {
    let ask = tokio::time::timeout(DEADLINE, asks.recv()).await;
    match ask.expect("an ask").expect("an open channel") {
        SecretAsk::Sealing(ask) => ask,
        other => panic!("{other:?}"),
    }
}

/// The lines that the API wrote for an ask with no key.
fn lines(text: &str) -> Vec<&str> {
    text.lines().filter(|line| line.contains(TARGET)).collect()
}

/// A refusal of the task comes back as it is, and a channel that nothing reads is a stop. The API has one line for
/// each stop and none for a refusal, because the secret task has that one.
/// Breaks, each alone: a closed channel is an answer that did not come, no line at all, a line for a refusal too.
#[test]
fn a_refusal_and_a_stop_give_no_key() {
    let text = traced(false, || async {
        let (control, mut asks) = SecretControl::channel();
        for refused in [NoSealingKey::Refused, NoSealingKey::Stopping] {
            let (answer, ()) = tokio::join!(control.sealing_key(later()), async {
                let SealingAsk { reply, permit } = taken(&mut asks).await;
                drop(permit);
                reply.send(Err(refused)).unwrap();
            });
            assert_eq!(answer.unwrap_err(), refused);
        }
        drop(asks);
        let closed = control.sealing_key(later()).await;
        assert_eq!(closed.unwrap_err(), NoSealingKey::Stopping);
    });
    let lines = lines(&text);
    assert_eq!(lines.len(), 2, "{lines:?}");
    for line in lines {
        assert!(line.contains("WARN"), "{line}");
        assert!(
            line.contains("no second factor can be sealed now: the server stops"),
            "{line}"
        );
    }
}

/// An ask that nobody answers ends after the wait. Its place stays with the task, so the next asks end with no ask of
/// their own on the channel. Once the task drops it, an ask goes through again. A reply that goes with no answer does
/// not wait for the end. Each of these has one line, whose words are true for a late answer and for a lost one.
/// Breaks, each alone: the permit stays with the caller, an ask has no end, no line at all.
#[test]
fn asks_do_not_pile_up_behind_one_that_hangs() {
    let text = traced(false, || async {
        tokio::time::pause();
        let (control, mut asks) = SecretControl::channel();
        let control = control.with_wait(Duration::from_secs(2));
        let first = control.sealing_key(later()).await;
        assert_eq!(first.unwrap_err(), NoSealingKey::NoAnswer);
        let hangs = taken(&mut asks).await;
        let (second, third) =
            tokio::join!(control.sealing_key(later()), control.sealing_key(later()));
        for answer in [second, third] {
            assert_eq!(answer.unwrap_err(), NoSealingKey::NoAnswer);
        }
        assert!(asks.try_recv().is_err(), "an ask went beside the first");

        drop(hangs);
        let began = tokio::time::Instant::now();
        let (answer, ()) = tokio::join!(control.sealing_key(later()), async {
            drop(taken(&mut asks).await);
        });
        assert_eq!(answer.unwrap_err(), NoSealingKey::NoAnswer);
        assert_eq!(began.elapsed(), Duration::ZERO);
    });
    let lines = lines(&text);
    assert_eq!(lines.len(), 4, "{lines:?}");
    for line in lines {
        assert!(line.contains("WARN"), "{line}");
        assert!(
            line.contains("no answer came for the key that seals a second factor"),
            "{line}"
        );
        assert!(!line.contains("time"), "{line}");
    }
}

/// The wait for the place, the one for room in the channel and the one for the answer have one end together.
/// Breaks, each alone: the wait starts again after the place, or after the channel took the ask.
#[tokio::test(start_paused = true)]
async fn one_wait_covers_the_place_the_channel_and_the_answer() {
    let (control, mut asks) = SecretControl::channel();
    let control = control.with_wait(Duration::from_secs(4));
    let place = Arc::clone(&control.sealing).try_acquire_owned().unwrap();
    // The channel has no room until the test reads one of these.
    while control
        .asks
        .try_send(SecretAsk::List(oneshot::channel().0))
        .is_ok()
    {}
    let began = tokio::time::Instant::now();
    let part = Duration::from_millis(1_500);
    let (answer, sealing) = tokio::join!(control.sealing_key(later()), async {
        tokio::time::sleep(part).await;
        drop(place);
        tokio::time::sleep(part).await;
        assert!(matches!(asks.recv().await, Some(SecretAsk::List(_))));
        loop {
            match asks.recv().await.expect("the ask for the key") {
                SecretAsk::List(_) => {}
                // Kept, so its reply does not drop.
                SecretAsk::Sealing(ask) => break ask,
                other => panic!("{other:?}"),
            }
        }
    });
    assert_eq!(answer.unwrap_err(), NoSealingKey::NoAnswer);
    assert_eq!(began.elapsed(), Duration::from_secs(4));
    drop(sealing);
}

/// The place of these asks is not the one of a change of a secret, so a change that runs refuses no enrollment.
/// Break: one semaphore for both.
#[tokio::test(start_paused = true)]
async fn a_change_of_a_secret_holds_no_place_of_an_ask() {
    let (control, mut asks) = SecretControl::channel();
    let _change = Arc::clone(control.changing()).try_acquire_owned().unwrap();
    let (answer, ()) = tokio::join!(control.sealing_key(later()), async {
        let ask = taken(&mut asks).await;
        ask.reply.send(Err(NoSealingKey::Refused)).unwrap();
    });
    assert_eq!(answer.unwrap_err(), NoSealingKey::Refused);
}

/// The end of the caller comes before the one of the control, also where it passed before the ask. A key that comes
/// after it reaches nobody. Break: the ask has the whole wait of the control.
#[tokio::test(start_paused = true)]
async fn an_ask_ends_where_the_caller_says() {
    let (control, mut asks) = SecretControl::channel();
    let began = tokio::time::Instant::now();
    let part = Duration::from_secs(3);
    let (answer, ask) = tokio::join!(control.sealing_key(began + part), taken(&mut asks));
    assert_eq!(answer.unwrap_err(), NoSealingKey::NoAnswer);
    assert_eq!(began.elapsed(), part);
    let SealingAsk { reply, permit } = ask;
    drop(permit);
    assert!(reply.send(Err(NoSealingKey::Refused)).is_err());

    let answer = control.sealing_key(began).await;
    assert_eq!(answer.unwrap_err(), NoSealingKey::NoAnswer);
    assert_eq!(began.elapsed(), part);
}
