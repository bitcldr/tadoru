//! The clean-up of the audit after the days of `[audit]`, every ten minutes.

use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use config::ConfigManager;
use config::command::CleanFailure;
use state::{AuditClock, AuthStore};
use tadoru_core::UnixSeconds;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::audit_clean";

/// The time between two rounds. A round that finds nothing costs a few looks at an index and one write
/// of the clock.
const EVERY: Duration = Duration::from_secs(10 * 60);

/// The most batches of one round for each store. The first round after an upgrade can find years.
const BATCHES: usize = 100;

/// The rest between two batches, in which a change of the configuration takes the lock.
const REST: Duration = Duration::from_millis(50);

/// The task that runs a round every ten minutes, until the server drops the manager. It holds weak
/// handles, so it keeps neither store alive.
pub fn task(
    manager: &Arc<ConfigManager>,
    auth: &Arc<AuthStore>,
) -> impl Future<Output = ()> + Send + use<> {
    watch(Arc::downgrade(manager), Arc::downgrade(auth))
}

async fn watch(manager: Weak<ConfigManager>, auth: Weak<AuthStore>) {
    let steady = Arc::new(Mutex::new(AuditClock::default()));
    let mut warned: Option<Instant> = None;
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let (Some(manager), Some(auth)) = (manager.upgrade(), auth.upgrade()) else {
            return;
        };
        let steady = Arc::clone(&steady);
        let ran = tokio::task::spawn_blocking(move || {
            let mut steady = steady.lock().unwrap_or_else(PoisonError::into_inner);
            round(&manager, &auth, &mut steady)
        })
        .await;
        let problem = match ran {
            Ok(Ok(())) => {
                warned = None;
                continue;
            }
            Ok(Err(error)) => error.to_string(),
            Err(error) => crate::ended(&error).to_string(),
        };
        if warned.is_none_or(|at| at.elapsed() >= crate::record_prune::WARNING_EVERY) {
            warned = Some(Instant::now());
            tracing::warn!(
                target: TARGET,
                error = %problem,
                "the clean-up of the audit failed, and the server tries again in ten minutes: {problem}"
            );
        }
    }
}

/// The batches of one round, until nothing waits.
fn round(
    manager: &ConfigManager,
    auth: &AuthStore,
    steady: &mut AuditClock,
) -> Result<(), CleanFailure> {
    let clock = || UnixSeconds::new(crate::unix_time());
    for _ in 0..BATCHES {
        let Some(done) = manager.acts().clean(steady, &clock, &Instant::now)? else {
            return Ok(());
        };
        if !done.more {
            break;
        }
        std::thread::sleep(REST);
    }
    for _ in 0..BATCHES {
        if !manager
            .acts()
            .clean_sessions(auth, steady, &clock, &Instant::now)?
        {
            break;
        }
        std::thread::sleep(REST);
    }
    Ok(())
}
