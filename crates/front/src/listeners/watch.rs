//! The watch of the certificate files.
//!
//! Every 30 seconds a task reads the metadata of each file that the running revision names, after
//! symbolic links, and reads the files themselves only where it moved from `observed` or a read is
//! `pending`. Every hour it reads the files whatever their metadata says, for a file system that
//! does not move the time of a change. What serves is `published`, [`super::Current::content`].

use std::sync::Arc;
use std::time::Duration;

use tadoru_core::NodeSecret;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{Configurations, Current, Listeners};
use crate::certificates;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::listeners::watch";

/// How often the watch reads the metadata of the files.
const PERIOD: Duration = Duration::from_secs(30);

/// How often the watch reads the content of the files whatever their metadata says.
const CONTENT_EVERY: Duration = Duration::from_secs(60 * 60);

/// What one period of the watch reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Look {
    /// The metadata of the paths, and the files where it moved from `observed` or a read is
    /// pending.
    Metadata,
    /// The files, whatever their metadata says.
    Content,
}

/// What one period of the watch did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Watched {
    /// No file was read: the metadata is what the last read saw and no read is pending, or no
    /// certificate from files serves.
    Quiet,
    /// The files hold what serves, so nothing was built.
    Same,
    /// What the files hold serves from the next handshake.
    Served,
    /// The files were refused, and the old certificate keeps serving. `first` says that this is
    /// the first refusal of what this read saw, which the log writes as a warning.
    Refused { refusal: String, first: bool },
    /// Nothing was stored: what was read belongs to a revision or a source that no longer runs,
    /// whose successor read its own files at its preflight, or to a password of a PKCS #12 file
    /// that a write of the secret replaced. Or no certificate from files serves, as before the
    /// first commit or under ACME.
    Stale,
    /// Nothing was stored: a newer read of the same source wrote the certificate or the health
    /// since this read began.
    Superseded,
    /// The first certificate of a PKCS #12 file, which a slot waits for, was refused, so no
    /// certificate serves yet. `first` says that this is the first refusal of what this read saw.
    Unserved { refusal: String, first: bool },
    /// No file was read: a read of the PKCS #12 file held the gate. The watch is due, and reads at
    /// once when the gate is free.
    Busy,
}

/// The gate of the PKCS #12 file was held, so the watch did not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Busy;

/// What the watch keeps beside `published`, in the certificate that serves.
#[derive(Debug, Default)]
pub(super) struct Watch {
    /// The metadata of the last read, from the descriptors that it opened, so a link that moves
    /// during a read is seen as the file that the read took. The next period compares it with
    /// the paths.
    observed: certificates::Observed,
    /// Whether the files may hold another content than what serves, so the next period reads them
    /// whatever their metadata says. A refused read sets it, so a key and a certificate that
    /// certbot replaces one after the other fail once and serve at the next period.
    pending: bool,
    /// What the read whose refusal was last written saw, so a refusal is written once for each
    /// new `observed` rather than at each period.
    warned: Option<certificates::Observed>,
    /// The number of the read whose result wrote last, the certificate or the health. 0 for a
    /// certificate of ACME, so every read of files is newer.
    attempt: u64,
    /// The generation of the password that that read took, for a PKCS #12 file.
    password_generation: Option<u64>,
}

impl Watch {
    /// The watch state after a commit stored or kept what `read` saw.
    pub(super) fn of(read: FilesRead) -> Self {
        Self {
            observed: read.observed,
            pending: false,
            warned: None,
            attempt: read.attempt,
            password_generation: read.password_generation,
        }
    }

    /// Ask the next period to read the files whatever their metadata says.
    pub(super) fn ask_read(&mut self) {
        self.pending = true;
    }

    /// The generation of the password that the last result took, `None` for the PEM files.
    pub(super) fn password_generation(&self) -> Option<u64> {
        self.password_generation
    }
}

/// What the read of a preflight saw of the files, the digest of what it read, its number and the
/// generation of the password that it took, which its commit checks.
#[derive(Debug, Clone, Copy)]
pub(super) struct FilesRead {
    pub(super) observed: certificates::Observed,
    pub(super) content: [u8; 32],
    pub(super) attempt: u64,
    pub(super) password_generation: Option<u64>,
}

impl FilesRead {
    /// Whether this read began after the read whose result `watch` holds.
    pub(super) fn newer_than(&self, watch: &Watch) -> bool {
        self.attempt > watch.attempt
    }
}

/// Whether a read numbered `attempt` may write over what `current` holds.
fn newer(attempt: u64, current: &Current) -> bool {
    attempt > current.watch.attempt
}

/// What one read of the watch found, with the revision and the source generation it read under,
/// and the file that the health names once it serves.
pub(super) struct Reading {
    revision: u64,
    generation: u64,
    file: std::path::PathBuf,
    seen: certificates::Seen,
}

impl Reading {
    /// What a read of `source` under `revision` and the source generation `generation` saw.
    pub(super) fn of(
        revision: u64,
        generation: u64,
        source: certificates::Source<'_>,
        seen: certificates::Seen,
    ) -> Self {
        Self {
            revision,
            generation,
            file: source.file().to_path_buf(),
            seen,
        }
    }
}

/// A slot that waits for the first read of its PKCS #12 file, because the password moved before
/// the commit of its revision and nothing served before. It keeps the order of its reads and its
/// refusal apart from a certificate, which it does not have yet.
#[derive(Debug)]
pub(super) struct Awaiting {
    pub(super) file: std::path::PathBuf,
    /// The order and the refusal state of the reads of the slot, which a commit compares with the
    /// read of its preflight.
    pub(super) watch: Watch,
    pub(super) problem: Option<String>,
}

impl Awaiting {
    pub(super) fn new(file: std::path::PathBuf) -> Self {
        Self {
            file,
            watch: Watch::default(),
            problem: None,
        }
    }
}

impl Listeners {
    /// One period of the watch: read the files of the running revision where `look` asks, and
    /// serve them where their content changed.
    ///
    /// The files are read outside the publishing lock, because the lock is for a pointer swap
    /// rather than for a disk. The store happens inside it, and only where the revision and the
    /// source that the paths came from still run.
    pub(super) fn watch_certificate(&self, live: &settings::Live, look: Look) -> Watched {
        match self.read_certificate(live, look) {
            Ok(Some(reading)) => self.store_certificate(live, reading),
            Ok(None) => Watched::Quiet,
            Err(Busy) => Watched::Busy,
        }
    }

    /// The first half of [`Listeners::watch_certificate`]: the files the running revision names,
    /// loaded and judged. The generation is read before the files, so a change of source while
    /// they are read makes the result stale. `None` where the revision names no files, or where
    /// `look` reads the metadata alone and it gives no reason to read the files.
    ///
    /// A PKCS #12 file is read with the password of the book of now, and the reading carries its
    /// generation, which the store checks. Its read takes the gate, and a gate that a read holds
    /// answers `Busy`, which leaves the watch due.
    pub(super) fn read_certificate(
        &self,
        live: &settings::Live,
        look: Look,
    ) -> Result<Option<Reading>, Busy> {
        let generation = self.source_generation();
        let snapshot = live.snapshot();
        let Some(source) = certificates::Source::of(&snapshot.node) else {
            return Ok(None);
        };
        if look == Look::Metadata && !self.moved(source) {
            // A watch that does not read is due no more, so no reader waits for it.
            if source.is_pkcs12() {
                self.pkcs12.forget_due();
            }
            return Ok(None);
        }
        let entered = match source.is_pkcs12() {
            true => Some(self.pkcs12.try_enter_watch().ok_or(Busy)?),
            false => None,
        };
        Ok(Some(Reading::of(
            snapshot.revision.value(),
            generation,
            source,
            self.read_source(source, entered),
        )))
    }

    /// Whether the files need a read: a certificate from files serves, and a read is pending or
    /// the metadata of a path is not what the last read saw. Or a first certificate waits for its
    /// read. The metadata is read before the lock.
    fn moved(&self, source: certificates::Source<'_>) -> bool {
        let now = certificates::Observed::of_source(source);
        let slots = self.slots();
        let Some(served) = slots.served.as_ref().filter(|served| served.acme.is_none()) else {
            return false;
        };
        match served.current.as_ref() {
            Some(current) => current.watch.pending || current.watch.observed != now,
            None => served.awaiting.is_some(),
        }
    }

    /// The second half of [`Listeners::watch_certificate`]: store what the files hold, if the
    /// revision and the source they came from still run and the content changed. A read that
    /// failed is stored as the problem of the certificate that keeps serving, and leaves a read
    /// pending.
    ///
    /// A read of a PKCS #12 file stores only where the generation of its password still holds,
    /// and the whole store runs under the read lock of the book of the secrets, after the
    /// publishing lock and the slots. So a read that took the old password
    /// writes nothing after a write of the secret, not even a refusal.
    pub(super) fn store_certificate(&self, live: &settings::Live, reading: Reading) -> Watched {
        let Reading {
            revision,
            generation,
            file,
            seen:
                certificates::Seen {
                    observed,
                    loaded,
                    password_generation,
                    attempt,
                },
        } = reading;
        live.while_current(|current| {
            if current.revision != revision {
                return Watched::Stale;
            }
            let mut guard = self.slots();
            let slots = &mut *guard;
            // A revision changed the source after the read, so what the read holds belongs to a
            // source that no longer serves. It could fill a slot that waits for ACME.
            if slots.generation != generation {
                return Watched::Stale;
            }
            let offer = slots.offer;
            // No certificate is served before the first commit, and that commit reads the files
            // itself. A certificate from ACME is not read from the files of the revision.
            let Some(target) = slots.served.as_mut().filter(|served| served.acme.is_none()) else {
                return Watched::Stale;
            };
            match target.current.as_ref() {
                // A newer read of this source wrote since this one began (`attempt`).
                Some(current) if !newer(attempt, current) => return Watched::Superseded,
                Some(_) => {}
                None => match target.awaiting.as_ref() {
                    Some(awaiting) if attempt <= awaiting.watch.attempt => {
                        return Watched::Superseded;
                    }
                    Some(_) => {}
                    None => return Watched::Stale,
                },
            }
            let read = Read {
                file,
                observed,
                loaded,
                attempt,
                password_generation,
            };
            #[cfg(test)]
            tests::held(tests::Hold::BeforeBook);
            let watched = match password_generation {
                None => self.store_read(target, read, offer),
                Some(password_generation) => self
                    .secrets
                    .while_current(NodeSecret::TlsPkcs12Password, password_generation, |_| {
                        self.store_read(target, read, offer)
                    })
                    .unwrap_or(Watched::Stale),
            };
            super::offer::announce(slots);
            watched
        })
    }

    /// Store what one read found in `target`, and write the health. [`Listeners::store_certificate`]
    /// calls it under its locks, once every check passed. Where a first certificate waits for its
    /// read, a read that serves makes it.
    fn store_read(
        &self,
        target: &mut super::Served,
        read: Read,
        offer: server::tls::ClientOffer,
    ) -> Watched {
        #[cfg(test)]
        tests::held(tests::Hold::InStore);
        let Some(content) = target.current.as_ref().map(|current| current.content) else {
            return first_read(target, read, self, offer);
        };
        let Read {
            file,
            observed,
            loaded,
            attempt,
            password_generation,
        } = read;
        let outcome = match loaded {
            Err(refused) => Err(refused.to_string()),
            Ok(loaded) if loaded.content == content => Ok(Watched::Same),
            Ok(loaded) => {
                let leaf = loaded.leaf();
                certificates::log_notes(&file, &loaded.notes);
                Configurations::of(loaded.key, offer).map(|configurations| {
                    target.store(configurations, offer);
                    if let Some(current) = target.current.as_mut() {
                        current.content = loaded.content;
                        current.validity = loaded.validity;
                        current.leaf = leaf;
                    }
                    Watched::Served
                })
            }
        };
        let mut watched = Watched::Stale;
        if let Some(current) = target.current.as_mut() {
            current.problem = outcome.as_ref().err().cloned();
            let watch = &mut current.watch;
            watch.observed = observed;
            watch.pending = outcome.is_err();
            watch.attempt = attempt;
            watch.password_generation = password_generation;
            watched = match outcome {
                Ok(watched) => {
                    watch.warned = None;
                    // After a switch of source, the file of the new source now serves.
                    current.file = file;
                    watched
                }
                Err(refusal) => {
                    let first = watch.warned != Some(observed);
                    watch.warned = Some(observed);
                    Watched::Refused { refusal, first }
                }
            };
        }
        self.report_on(Some(target));
        watched
    }
}

/// What one read found, which [`Listeners::store_read`] stores.
struct Read {
    file: std::path::PathBuf,
    observed: certificates::Observed,
    loaded: Result<certificates::Loaded, certificates::Refusal>,
    attempt: u64,
    password_generation: Option<u64>,
}

/// The first certificate of a slot that waits for the read of its PKCS #12 file, because the
/// password moved before the commit of its revision. A read that serves makes `current`. A refusal
/// leaves the slot waiting, with its problem in the health and its read number, so an older read
/// that serves after it is superseded. The watch reads again at its next period.
fn first_read(
    target: &mut super::Served,
    read: Read,
    listeners: &Listeners,
    offer: server::tls::ClientOffer,
) -> Watched {
    let Read {
        file,
        observed,
        loaded,
        attempt,
        password_generation,
    } = read;
    let Some(awaiting) = target.awaiting.as_mut() else {
        return Watched::Stale;
    };
    awaiting.watch.attempt = attempt;
    awaiting.watch.observed = observed;
    awaiting.watch.password_generation = password_generation;
    let outcome = loaded
        .map_err(|refused| refused.to_string())
        .and_then(|loaded| {
            let leaf = loaded.leaf();
            Configurations::of(loaded.key, offer).map(|configurations| {
                (
                    loaded.content,
                    loaded.validity,
                    leaf,
                    loaded.notes,
                    configurations,
                )
            })
        });
    let watched = match outcome {
        Ok((content, validity, leaf, notes, configurations)) => {
            certificates::log_notes(&file, &notes);
            target.store(configurations, offer);
            target.awaiting = None;
            target.current = Some(Current {
                content,
                file,
                validity,
                leaf,
                problem: None,
                watch: Watch {
                    observed,
                    pending: false,
                    warned: None,
                    attempt,
                    password_generation,
                },
            });
            Watched::Served
        }
        Err(refusal) => {
            let first = awaiting.watch.warned != Some(observed);
            awaiting.watch.warned = Some(observed);
            awaiting.problem = Some(refusal.clone());
            Watched::Unserved { refusal, first }
        }
    };
    listeners.report_on(Some(target));
    watched
}

/// What the period that ends at `now` reads, and when the content was last read after it, where
/// the content was last read at `content_read`.
fn look_at(now: Instant, content_read: Instant) -> (Look, Instant) {
    if now.duration_since(content_read) >= CONTENT_EVERY {
        (Look::Content, now)
    } else {
        (Look::Metadata, content_read)
    }
}

/// When the loop of the watch reads: the time of the last content read, and a look that waits for
/// the gate of the PKCS #12 file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Schedule {
    content_read: Instant,
    /// A look that the gate turned away, which runs when the gate is free.
    due: Option<Look>,
}

impl Schedule {
    fn new(start: Instant) -> Self {
        Self {
            content_read: start,
            due: None,
        }
    }

    /// The look of the period that ends at `now`, with a look that waits.
    fn period(&self, now: Instant) -> Look {
        wider(look_at(now, self.content_read).0, self.due)
    }

    /// The look of a release of the gate or of a commit that asks for a read: the one that waits,
    /// or the metadata.
    fn asked(&self) -> Look {
        wider(Look::Metadata, self.due)
    }

    /// After `look` ran at `now`. A look that the gate turned away stays due, and the time of the
    /// content read does not move, so an hourly read that did not run still runs.
    fn after(&mut self, look: Look, now: Instant, watched: &Watched) {
        if *watched == Watched::Busy {
            self.due = Some(wider(look, self.due));
            return;
        }
        self.due = None;
        if look == Look::Content {
            self.content_read = now;
        }
    }
}

/// The wider of `look` and `due`: the content where either reads it.
fn wider(look: Look, due: Option<Look>) -> Look {
    match (look, due) {
        (Look::Content, _) | (_, Some(Look::Content)) => Look::Content,
        _ => Look::Metadata,
    }
}

/// Watch the certificate files of the running revision, and serve them where their content
/// changed.
///
/// The first period ends 30 seconds after the start, because the commit that started the
/// listeners read the files a moment ago. Each period runs on the blocking pool, because it can
/// open files. A machine that slept through several periods reads once when it wakes. A look that
/// the gate of the PKCS #12 file turned away runs when the gate is free, and a commit that kept
/// what serves because the password moved asks for a read at once.
pub fn watch_certificates(
    runtime: &tokio::runtime::Handle,
    listeners: Arc<Listeners>,
    live: Arc<settings::Live>,
) -> JoinHandle<()> {
    runtime.spawn(async move {
        let start = Instant::now();
        let mut every = tokio::time::interval_at(start + PERIOD, PERIOD);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut schedule = Schedule::new(start);
        loop {
            let (look, now) = tokio::select! {
                now = every.tick() => (schedule.period(now), now),
                () = listeners.pkcs12.released(), if schedule.due.is_some() => {
                    (schedule.asked(), Instant::now())
                }
                () = listeners.read_now.notified() => (schedule.asked(), Instant::now()),
            };
            let reading = Arc::clone(&listeners);
            let live = Arc::clone(&live);
            let watched = tokio::task::spawn_blocking(move || {
                reading.wait_for_asked(&live);
                reading.watch_certificate(&live, look)
            })
            .await;
            match &watched {
                Ok(Watched::Served) => {
                    tracing::info!(target: TARGET, "the TLS certificate changed, and the next handshake serves it")
                }
                Ok(Watched::Refused {
                    refusal,
                    first: true,
                }) => tracing::warn!(
                    target: TARGET,
                    %refusal,
                    "the TLS certificate did not reload, and the old one keeps serving. The \
                     server reads the files again every 30 seconds"
                ),
                Ok(Watched::Refused {
                    refusal,
                    first: false,
                }) => tracing::debug!(target: TARGET, %refusal, "the TLS certificate files are still refused"),
                Ok(Watched::Unserved {
                    refusal,
                    first: true,
                }) => tracing::warn!(
                    target: TARGET,
                    %refusal,
                    "the PKCS #12 file did not load, so no TLS certificate serves yet. The \
                     server reads it again every 30 seconds"
                ),
                Ok(Watched::Unserved {
                    refusal,
                    first: false,
                }) => tracing::debug!(target: TARGET, %refusal, "the PKCS #12 file is still refused"),
                Ok(
                    Watched::Quiet
                    | Watched::Same
                    | Watched::Stale
                    | Watched::Superseded
                    | Watched::Busy,
                ) => {}
                Err(error) => tracing::error!(target: TARGET, error = %crate::ended(error), "the TLS certificate watch stopped a read"),
            }
            if let Ok(watched) = &watched {
                schedule.after(look, now, watched);
            }
        }
    })
}

#[cfg(test)]
pub(super) mod tests;
