//! What an ask for the key gives where no key comes. The key itself comes from the real secret task, whose tests
//! ask through this too.

use std::time::Duration;

use tokio::sync::mpsc;

use super::*;

/// The bound of a wait that a test does not let pass.
const DEADLINE: Duration = Duration::from_secs(10);

async fn taken(asks: &mut mpsc::Receiver<SecretAsk>) -> SealingAsk {
    let ask = tokio::time::timeout(DEADLINE, asks.recv()).await;
    match ask.expect("an ask").expect("an open channel") {
        SecretAsk::Sealing(ask) => ask,
        other => panic!("{other:?}"),
    }
}

/// A refusal of the task comes back as it is, and a channel that nothing reads is a stop.
/// Break: a closed channel is an answer that did not come.
#[tokio::test]
async fn a_refusal_and_a_stop_give_no_key() {
    let (control, mut asks) = SecretControl::channel();
    for refused in [NoSealingKey::Refused, NoSealingKey::Stopping] {
        let (answer, ()) = tokio::join!(control.sealing_key(), async {
            let SealingAsk { reply, permit } = taken(&mut asks).await;
            drop(permit);
            reply.send(Err(refused)).unwrap();
        });
        assert_eq!(answer.unwrap_err(), refused);
    }
    drop(asks);
    let closed = control.sealing_key().await;
    assert_eq!(closed.unwrap_err(), NoSealingKey::Stopping);
}

/// An ask that nobody answers ends after the wait. Its place stays with the task, so the next asks end with no ask of
/// their own on the channel. Once the task drops it, an ask goes through again. A reply that goes with no answer does
/// not wait for the end.
/// Break: the permit stays with the caller, or an ask has no end.
#[tokio::test(start_paused = true)]
async fn asks_do_not_pile_up_behind_one_that_hangs() {
    let (control, mut asks) = SecretControl::channel();
    let control = control.with_wait(Duration::from_secs(2));
    let first = control.sealing_key().await;
    assert_eq!(first.unwrap_err(), NoSealingKey::NoAnswer);
    let hangs = taken(&mut asks).await;
    let (second, third) = tokio::join!(control.sealing_key(), control.sealing_key());
    for answer in [second, third] {
        assert_eq!(answer.unwrap_err(), NoSealingKey::NoAnswer);
    }
    assert!(asks.try_recv().is_err(), "an ask went beside the first");

    drop(hangs);
    let began = tokio::time::Instant::now();
    let (answer, ()) = tokio::join!(control.sealing_key(), async {
        drop(taken(&mut asks).await);
    });
    assert_eq!(answer.unwrap_err(), NoSealingKey::NoAnswer);
    assert_eq!(began.elapsed(), Duration::ZERO);
}

/// The place of these asks is not the one of a change of a secret, so a change that runs refuses no enrollment.
/// Break: one semaphore for both.
#[tokio::test(start_paused = true)]
async fn a_change_of_a_secret_holds_no_place_of_an_ask() {
    let (control, mut asks) = SecretControl::channel();
    let _change = Arc::clone(control.changing()).try_acquire_owned().unwrap();
    let (answer, ()) = tokio::join!(control.sealing_key(), async {
        let ask = taken(&mut asks).await;
        ask.reply.send(Err(NoSealingKey::Refused)).unwrap();
    });
    assert_eq!(answer.unwrap_err(), NoSealingKey::Refused);
}
