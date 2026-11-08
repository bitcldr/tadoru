//! The hourly read of the certificate files, which serves what they hold where it changed
//! (`08-encrypted-transports/01-dot.md`).

use std::sync::Arc;
use std::time::Duration;

use super::{Configurations, Listeners};
use crate::certificates;

/// What one hourly read of the files found, with the revision and the generation it read under.
pub(super) struct Reading {
    revision: u64,
    generation: u64,
    read: Result<certificates::Loaded, String>,
}

impl Listeners {
    /// Read the certificate files of the running revision again, and serve them where their
    /// content changed. Returns whether the certificate changed.
    ///
    /// certbot renews a certificate without telling anybody, so a task calls this every hour
    /// (`08-encrypted-transports/01-dot.md`). The files are read outside the publishing lock,
    /// because the lock is for a pointer swap rather than for a disk. The store happens inside
    /// it, and only if the revision the paths came from is still the running one. A revision
    /// that landed in between read its own files at its preflight, and a store from the old
    /// paths would undo it.
    ///
    /// A file that fails the checks returns the refusal and stores nothing, so the old
    /// certificate keeps serving. The same content builds nothing, so the hourly read costs no
    /// client a full handshake.
    ///
    /// One race is left. A revision whose preflight read the files a moment before this read
    /// them stores what it read at its commit, after this store. If certbot wrote between the
    /// two reads, the older content serves until the next hour.
    pub(super) fn reload_certificate(&self, live: &config::Live) -> Result<bool, String> {
        match self.read_certificate(live) {
            Some(read) => self.store_certificate(live, read),
            None => Ok(false),
        }
    }

    /// The first half of [`Listeners::reload_certificate`]: the files the running revision names,
    /// loaded and judged. The generation is read before the files, so a change of source while
    /// they are read makes the result stale. `None` where the revision names no files.
    pub(super) fn read_certificate(&self, live: &config::Live) -> Option<Reading> {
        let generation = self.source_generation();
        let snapshot = live.snapshot();
        let files = snapshot.node.tls_files()?;
        let read = certificates::load(files).map_err(|refused| refused.to_string());
        Some(Reading {
            revision: snapshot.revision,
            generation,
            read,
        })
    }

    /// The second half of [`Listeners::reload_certificate`]: store what the files of `revision`
    /// hold, if that revision still runs and the content changed. A read that failed is stored
    /// as the problem of the certificate that keeps serving.
    pub(super) fn store_certificate(
        &self,
        live: &config::Live,
        read: Reading,
    ) -> Result<bool, String> {
        let Reading {
            revision,
            generation,
            read,
        } = read;
        live.while_current(|current| {
            if current.revision != revision {
                return Ok(false);
            }
            let mut slots = self.slots();
            // A revision changed the source after the read, so what the read holds belongs to a
            // source that no longer serves. It could fill a slot that waits for ACME.
            if slots.generation != generation {
                return Ok(false);
            }
            let served = &mut slots.served;
            // No certificate is served before the first commit, and that commit reads the files
            // itself. A certificate from ACME is not read from the files of the revision.
            let Some(target) = served.as_mut().filter(|served| served.acme.is_none()) else {
                return Ok(false);
            };
            let Some(content) = target.current.as_ref().map(|current| current.content) else {
                return Ok(false);
            };
            let outcome = match read {
                Err(problem) => Err(problem),
                Ok(loaded) if loaded.content == content => Ok(false),
                Ok(loaded) => {
                    let leaf = loaded.leaf();
                    Configurations::of(loaded.key).map(|configurations| {
                        target.store(configurations);
                        if let Some(current) = target.current.as_mut() {
                            current.content = loaded.content;
                            current.validity = loaded.validity;
                            current.leaf = leaf;
                        }
                        true
                    })
                }
            };
            if let Some(current) = target.current.as_mut() {
                current.problem = outcome.as_ref().err().cloned();
            }
            self.report_on(Some(target));
            outcome
        })
    }
}

/// Read the TLS certificate files again every hour, and serve them where they changed.
///
/// The first read is an hour after the start, because the commit that started the listeners read
/// the files a moment ago. The read runs on the blocking pool, because it opens files.
///
/// A file that fails the checks leaves the old certificate serving, and the warning names the
/// file and the reason. The next hour reads it again.
pub(crate) fn reload_certificates(
    runtime: &tokio::runtime::Handle,
    listeners: Arc<Listeners>,
    live: Arc<config::Live>,
) {
    const EVERY: Duration = Duration::from_secs(60 * 60);
    runtime.spawn(async move {
        let mut every = tokio::time::interval_at(tokio::time::Instant::now() + EVERY, EVERY);
        // A machine that slept through several hours reads the files once when it wakes, rather
        // than once for each hour it missed. Found by review.
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            every.tick().await;
            let listeners = Arc::clone(&listeners);
            let live = Arc::clone(&live);
            match tokio::task::spawn_blocking(move || listeners.reload_certificate(&live)).await {
                Ok(Ok(true)) => {
                    tracing::info!("the TLS certificate changed, and the next handshake serves it")
                }
                Ok(Ok(false)) => {}
                Ok(Err(refused)) => tracing::warn!(
                    %refused,
                    "the TLS certificate did not reload, and the old one keeps serving"
                ),
                Err(error) => tracing::error!(%error, "the TLS certificate reload stopped"),
            }
        }
    });
}
