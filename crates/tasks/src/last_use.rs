//! The write of the last use of the tokens and the sessions, once an hour. The server writes once more at its stop.

use std::sync::Weak;
use std::time::Duration;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::last_use";

/// The time between two writes.
pub const EVERY: Duration = Duration::from_secs(60 * 60);

/// Write the last uses of `auth` after each `every`, until the store goes. A write with nothing to
/// say costs no transaction. The write runs on a blocking thread, because it takes the lock of the
/// store that a request takes too. A weak handle, so the task does not keep the store alive.
pub async fn watch(auth: Weak<state::AuthStore>, every: Duration) {
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Some(held) = auth.upgrade() else {
            return;
        };
        match tokio::task::spawn_blocking(move || held.write_last_uses()).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => failed(&error.to_string()),
            Err(error) => failed(&crate::ended(&error).to_string()),
        }
    }
}

/// The line of a write that did not end.
pub fn failed(problem: &str) {
    tracing::warn!(
        target: TARGET,
        error = problem,
        "the last use of the tokens and the sessions could not be written"
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;
    use tadoru_core::UnixSeconds;

    use super::*;

    #[tokio::test]
    async fn the_task_writes_after_its_time_and_ends_with_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(state::testing::auth_store(dir.path()).unwrap());
        let used = state::AccountCredential::Token(String::from("t-1"));
        store.note_use(used.clone(), UnixSeconds::new(1));
        let task = tokio::spawn(watch(Arc::downgrade(&store), Duration::from_millis(20)));

        let began = Instant::now();
        while store.unwritten_use(&used).is_some() {
            assert!(began.elapsed() < Duration::from_secs(60), "no write");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(store);
        task.await.unwrap();
    }
}
