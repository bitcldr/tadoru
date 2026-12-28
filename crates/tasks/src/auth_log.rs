//! The retry of the cut of the write-ahead log of the state file.
//!
//! Each call of the store that deletes a verifier or a session cuts the log after its commit, and
//! a reader of the file makes that cut answer at once rather than wait. This task tries again: at
//! the start of the server, which takes what a stopped process left, and then every minute,
//! wherever the cut is owed or the log holds frames, whoever wrote them.

use std::sync::Weak;
use std::time::Duration;

/// How often the server tries the cut again.
pub const EVERY: Duration = Duration::from_secs(60);

/// The line of a command whose own cut of the log of `store` did not end, with the reason of that
/// cut, or `None` where it ended. The log can hold the change of the command, or
/// only earlier writes, so the line says what did not happen, and no more.
pub fn pending_line(store: &state::AuthStore) -> Option<String> {
    let reason = store.log_cut_pending()?;
    Some(format!(
        "the write-ahead log of {} was not cut after this change ({reason}), so it can keep \
         older copies of the rows that changed. A running server retries every minute, and so \
         does its next start",
        store.path().display()
    ))
}

/// Cut the log of `auth` at once, then every `every`, until the store goes. The cut runs on a
/// blocking thread, because it takes the lock of the store that a request takes too. A weak
/// handle, so the task does not keep the store alive.
pub async fn watch(auth: Weak<state::AuthStore>, every: Duration) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // The first tick ends at once, so the start cuts before the first minute.
        tick.tick().await;
        let Some(held) = auth.upgrade() else {
            return;
        };
        let _ = tokio::task::spawn_blocking(move || held.cut_log()).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use tadoru_core::UnixSeconds;

    use super::*;

    /// A store whose log holds frames: an account written and not cut.
    fn written() -> (tempfile::TempDir, Arc<state::AuthStore>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(state::testing::auth_store(dir.path()).unwrap());
        store
            .create_account(
                "bob",
                tadoru_core::Role::Operator,
                None,
                None,
                state::Vouch::Host,
                &tadoru_core::Acting::cli("test", "test"),
                UnixSeconds::new(100),
            )
            .unwrap()
            .unwrap();
        (dir, store)
    }

    fn log_bytes(dir: &std::path::Path) -> u64 {
        std::fs::metadata(dir.join("state.sqlite-wal")).map_or(0, |found| found.len())
    }

    /// The line of a command names the file and the reason of the cut that did not end, and says
    /// that the server retries; there is none once a cut ended. Breaks: a line without the reason;
    /// a line where the cut ended.
    #[test]
    fn a_pending_cut_gives_its_reason() {
        let (dir, store) = written();
        let reader = rusqlite::Connection::open(dir.path().join("state.sqlite")).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT count(*) FROM accounts", [], |row| row.get(0))
            .unwrap();
        assert!(matches!(store.cut_log(), state::LogCut::Pending(_)));
        let line = pending_line(&store).expect("a line");
        assert!(
            line.contains("state.sqlite was not cut after this change (another connection reads")
                && line.contains("retries every minute"),
            "{line}"
        );
        drop(reader);
        assert_eq!(store.cut_log(), state::LogCut::Cut);
        assert_eq!(pending_line(&store), None);
    }

    /// The task cuts at its start, long before its first minute. Break: wait a whole period
    /// before the first cut.
    #[tokio::test]
    async fn the_task_cuts_at_its_start() {
        let (dir, store) = written();
        assert!(log_bytes(dir.path()) > 0);
        let task = tokio::spawn(watch(Arc::downgrade(&store), Duration::from_secs(3600)));
        let began = std::time::Instant::now();
        while log_bytes(dir.path()) > 0 && began.elapsed() < Duration::from_secs(10) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(log_bytes(dir.path()), 0);
        task.abort();
    }

    /// The task ends when the store goes, after it ran. Break: hold the store strongly once it
    /// runs.
    #[tokio::test]
    async fn the_task_ends_when_the_store_goes() {
        let (dir, store) = written();
        let task = tokio::spawn(watch(Arc::downgrade(&store), Duration::from_millis(10)));
        let began = std::time::Instant::now();
        while log_bytes(dir.path()) > 0 && began.elapsed() < Duration::from_secs(10) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(log_bytes(dir.path()), 0, "the task never ran");
        drop(store);
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the task outlived its store")
            .unwrap();
    }
}
