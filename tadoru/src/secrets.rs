//! The secrets of this node, under `secrets/node/` of the state root, and the secret task: the one
//! writer of that directory while the server runs.
//!
//! [`files`] holds the checks, the read, and the order of a write and of a clear. The task takes
//! one change at a time over a channel, runs its file work on a blocking thread, and keeps the
//! [`SecretBook`]: each name with what it holds and its generation, which each committed change of
//! that name moves. A value that a source of the running revision reads is tried on it first,
//! through [`Readers`], and that source reloads after each commit, also where a sync failed.
//!
//! Nothing here keeps a value out of a core dump: a value that is held is in the memory of the
//! process. The drop of [`Secret`] wipes a value that the process lets go.

mod files;
pub(crate) mod routes;

use std::sync::{Arc, PoisonError, RwLock};

use arc_swap::ArcSwap;
use tadoru_core::{
    BadValue, NodeSecret, ProxyKind, Refusal, Reload, Secret, SecretFault, SecretProblem,
};
use tokio::sync::{mpsc, oneshot};

pub(crate) use files::Files;
use files::Opened;

// `tadoru secret` with the server stopped writes through the same files, and words their
// results (`cli/secret.rs`).
#[cfg(test)]
pub(crate) use files::tests::{INJECTED, When};
pub(crate) use files::{Cause, Failed, Held, Outcome, Step};
#[cfg(test)]
pub(crate) use tests::Hooks;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::secrets";

/// How many changes wait for the task at most. A write of the API waits for its answer, so the
/// channel holds little.
const WAITING: usize = 8;

/// One name in the book: what it holds, and its generation.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    /// Moved by each committed change of this name alone, from 0 at each start.
    pub(crate) generation: u64,
    pub(crate) held: Held,
}

/// Each name of [`NodeSecret::ALL`], with its entry.
#[derive(Clone, Debug)]
pub(crate) struct Book {
    entries: [Entry; NodeSecret::ALL.len()],
}

impl Book {
    pub(crate) fn entry(&self, secret: NodeSecret) -> &Entry {
        &self.entries[secret.index()]
    }

    /// Each unreadable secret, for the health.
    fn problems(&self) -> Vec<SecretProblem> {
        NodeSecret::ALL
            .into_iter()
            .filter_map(|name| match self.entry(name).held {
                Held::Unreadable(fault) => Some(SecretProblem { name, fault }),
                _ => None,
            })
            .collect()
    }
}

/// The book behind its lock.
///
/// A reader that publishes something made from a secret, such as the certificate read from a
/// PKCS #12 file with its password, calls [`SecretBook::while_current`] inside its own guards: the
/// lock of the revision first, then the slots of the certificates, then this lock. The task takes
/// the write lock alone, with no other lock and no file work under it, only to put the next book in
/// place. So no change of a secret comes between the check of a generation and the publish that it
/// guards.
pub(crate) struct SecretBook(RwLock<Arc<Book>>);

impl SecretBook {
    /// The book that [`open`] read, behind its lock, for the secret task and for each reader.
    pub(crate) fn new(book: Book) -> Self {
        Self(RwLock::new(Arc::new(book)))
    }

    /// A book where no secret is set, for a test that reads no secret.
    #[cfg(test)]
    pub(crate) fn unset() -> Arc<Self> {
        Arc::new(Self::new(Book {
            entries: NodeSecret::ALL.map(|_| Entry {
                generation: 0,
                held: Held::Unset,
            }),
        }))
    }

    /// Whether a writer could take the lock now. A test of a publish asks it under the read lock.
    #[cfg(test)]
    pub(crate) fn writable(&self) -> bool {
        self.0.try_write().is_ok()
    }

    /// The book of now.
    pub(crate) fn load(&self) -> Arc<Book> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Run `run` on the entry of `secret` under the read lock, where its generation is still
    /// `generation`, and `None` where it moved.
    pub(crate) fn while_current<T>(
        &self,
        secret: NodeSecret,
        generation: u64,
        run: impl FnOnce(&Entry) -> T,
    ) -> Option<T> {
        let book = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let entry = book.entry(secret);
        (entry.generation == generation).then(|| run(entry))
    }

    /// Put `held` in place for `secret`, move its generation alone, and answer the new
    /// generation and the problems of the new book. The secret task is its one caller outside
    /// the tests.
    pub(crate) fn publish(&self, secret: NodeSecret, held: Held) -> (u64, Vec<SecretProblem>) {
        let mut book = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let mut next = Book::clone(&book);
        let entry = &mut next.entries[secret.index()];
        entry.generation += 1;
        entry.held = held;
        let generation = entry.generation;
        let problems = next.problems();
        *book = Arc::new(next);
        (generation, problems)
    }
}

/// What a change answers.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Done {
    /// The change is in place and durable, and `reload` says what its reload did.
    Committed { reload: Reload },
    /// The change is in place and serves, and the sync after it failed, so a crash can still lose
    /// it. Its reload ran.
    Uncertain { reload: Reload, failed: Failed },
}

/// Why a change did not happen, or is not known to have happened. Each holds a word or a step and
/// a code of the system, never a byte of a value.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    BadValue(BadValue),
    /// A source of the running revision did not take the value. Nothing was written.
    Refused(Refusal),
    /// A step before the commit failed, and the value of before stands.
    Unwritten(Failed),
    /// A step failed where a look could not tell whether the change took. The name reads as
    /// unreadable until the next change reads the disk again.
    Unknown(Failed),
    /// The task stopped before it took the change.
    Stopping,
}

pub(crate) type Answer = Result<Done, Failure>;

/// A change that the task takes.
enum Ask {
    Write {
        secret: NodeSecret,
        value: Secret,
        reply: oneshot::Sender<Answer>,
    },
    Clear {
        secret: NodeSecret,
        reply: oneshot::Sender<Answer>,
    },
}

impl Ask {
    fn secret(&self) -> NodeSecret {
        match self {
            Self::Write { secret, .. } | Self::Clear { secret, .. } => *secret,
        }
    }

    fn reply(self) -> oneshot::Sender<Answer> {
        match self {
            Self::Write { reply, .. } | Self::Clear { reply, .. } => reply,
        }
    }
}

/// What in the running revision reads a name, built for each change.
///
/// A try takes the candidate, a value or `None` for the empty password of a clear, and answers
/// before any change on the disk. A reload takes the generation that the commit gave. The
/// certificate of `tls_pkcs12_file` reads `tls_pkcs12_password`: its try opens the file of the
/// running revision with the candidate and keeps what it looked at (`under`), and its reload reads
/// the file again and publishes under every guard, or answers that the revision moved
/// (`Listeners::reload_password`). The proxy of `outbound_proxy` reads `outbound_proxy_password`:
/// its try asks whether the kind of the revision in force at the try carries the value, and tests
/// nothing on the network. Its reload is `next_request` where the revision in force at the reload
/// sets a user, because each request through the proxy reads the password of now,
/// and `none` where it sets none. The two
/// read the revision apart, so a revision that adds or takes away a user between them gives the
/// answer of the revision that the next request meets.
enum Readers {
    /// No source reads the name, or the task has no listeners, as in a test of the files.
    Nothing,
    /// The certificate of the listeners, which reads the password of a PKCS #12 file.
    Certificate {
        certificate: Certificate,
        under: crate::listeners::Under,
    },
    /// The proxy of the revision in force, which reads `outbound_proxy_password`: the proxy that
    /// the try met, `None` where no proxy was set, and the handles that the reload reads again.
    Proxy {
        tried: Option<RunningProxy>,
        ways: crate::outbound_ways::Ways,
    },
    #[cfg(test)]
    Scripted(Arc<tests::Script>),
}

/// The proxy of the revision in force, as its password meets it: the kind of `outbound_proxy`, and
/// whether `outbound_proxy_user` is set. With no user, no request reads the password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RunningProxy {
    pub(crate) kind: ProxyKind,
    pub(crate) user: bool,
}

impl RunningProxy {
    /// The proxy of `routes`, or `None` where they set none.
    pub(crate) fn of(routes: &tadoru_core::Routes) -> Option<Self> {
        routes.proxy().map(|proxy| Self {
            kind: proxy.kind(),
            user: routes.user().is_some(),
        })
    }
}

/// The listeners and the configuration in force, which the try and the reload of the password of
/// a PKCS #12 file read.
#[derive(Clone)]
pub(crate) struct Certificate {
    pub(crate) listeners: Arc<crate::listeners::Listeners>,
    pub(crate) live: Arc<config::Live>,
}

impl Readers {
    fn try_candidate(&mut self, candidate: Option<&Secret>) -> Result<(), Refusal> {
        match self {
            Self::Nothing => {
                let _ = candidate;
                Ok(())
            }
            Self::Certificate { certificate, under } => {
                *under = certificate
                    .listeners
                    .try_password(&certificate.live, candidate)?;
                Ok(())
            }
            // A clear is not refused: HTTP then sends the empty password, and each request
            // through a SOCKS5 proxy with a user fails, as none is set. Neither goes direct.
            Self::Proxy { tried, .. } => match (tried, candidate) {
                (Some(proxy), Some(value)) => {
                    proxy.kind.carries_password(value).map_err(Refusal::Proxy)
                }
                (None, _) | (_, None) => Ok(()),
            },
            #[cfg(test)]
            Self::Scripted(script) => script.tried(candidate),
        }
    }

    fn reload(&self, secret: NodeSecret, generation: u64) -> Reload {
        match self {
            Self::Nothing => {
                let _ = (secret, generation);
                Reload::None
            }
            Self::Certificate { certificate, under } => {
                certificate
                    .listeners
                    .reload_password(&certificate.live, *under, generation)
            }
            Self::Proxy { ways, .. } => match ways.running_proxy() {
                Some(RunningProxy { user: true, .. }) => Reload::NextRequest,
                Some(RunningProxy { user: false, .. }) | None => Reload::None,
            },
            #[cfg(test)]
            Self::Scripted(script) => script.reloaded(secret, generation),
        }
    }
}

/// What the task and its blocking work share.
struct Inner {
    files: Files,
    book: Arc<SecretBook>,
    health: Arc<ArcSwap<Vec<SecretProblem>>>,
    /// The certificate that reads `tls_pkcs12_password`, or `None` for a task with no listeners.
    certificate: Option<Certificate>,
    /// The handles of the run that read `outbound_proxy_password` and the routes of the revision in
    /// force, or `None` for a task with no callers of the proxy, as in a test of the files.
    ways: Option<crate::outbound_ways::Ways>,
    #[cfg(test)]
    script: Option<Arc<tests::Script>>,
    /// What a test runs between a try and the write of the file, and between the commit of the
    /// book and the reload.
    #[cfg(test)]
    hooks: tests::Hooks,
}

impl Inner {
    fn readers(&self, secret: NodeSecret) -> Readers {
        #[cfg(test)]
        if let Some(script) = &self.script {
            return Readers::Scripted(Arc::clone(script));
        }
        match (secret, &self.certificate) {
            (NodeSecret::TlsPkcs12Password, Some(certificate)) => Readers::Certificate {
                under: certificate.listeners.under(&certificate.live),
                certificate: certificate.clone(),
            },
            (NodeSecret::TlsPkcs12Password, None) => Readers::Nothing,
            (NodeSecret::OutboundProxyPassword, _) => match &self.ways {
                Some(ways) => Readers::Proxy {
                    tried: ways.running_proxy(),
                    ways: ways.clone(),
                },
                None => Readers::Nothing,
            },
        }
    }

    /// Put `held` in place, publish the health, hand the password of the proxy to every caller, and
    /// reload. The callers take it before the change answers, with a proxy in force or none, so a
    /// revision that sets a proxy later finds the password of now.
    fn commit(&self, secret: NodeSecret, held: Held, readers: &Readers) -> Reload {
        let handed = match (secret, &self.ways) {
            (NodeSecret::OutboundProxyPassword, Some(ways)) => Some((ways, held.clone())),
            _ => None,
        };
        let (generation, problems) = self.book.publish(secret, held);
        if let Some((ways, held)) = handed {
            ways.set_password(&held);
        }
        self.health.store(Arc::new(problems));
        #[cfg(test)]
        self.hooks.after_commit();
        readers.reload(secret, generation)
    }

    /// Before a change of a name whose last change ended unknown, read the disk again and put what
    /// it holds in place.
    fn settle(&self, secret: NodeSecret) {
        let unsettled = matches!(
            self.book.load().entry(secret).held,
            Held::Unreadable(SecretFault::Unsettled)
        );
        if unsettled {
            let held = self.files.read(secret);
            self.commit(secret, held, &self.readers(secret));
        }
    }

    /// The name is in a state that nothing knows: readers stop trusting it, and the next change
    /// reads the disk again.
    fn unsettle(&self, secret: NodeSecret) {
        self.commit(
            secret,
            Held::Unreadable(SecretFault::Unsettled),
            &self.readers(secret),
        );
    }

    fn write(&self, secret: NodeSecret, value: Secret) -> Answer {
        secret.check(&value).map_err(Failure::BadValue)?;
        self.settle(secret);
        let mut readers = self.readers(secret);
        readers
            .try_candidate(Some(&value))
            .map_err(Failure::Refused)?;
        #[cfg(test)]
        self.hooks.after_try();
        match self.files.write(secret, &value) {
            Outcome::Committed { done, synced } => {
                let held = Held::Set {
                    value,
                    changed_at: done,
                };
                Ok(answer(self.commit(secret, held, &readers), synced))
            }
            Outcome::Uncommitted(failed) => Err(Failure::Unwritten(failed)),
            Outcome::Unknown(failed) => {
                self.unsettle(secret);
                Err(Failure::Unknown(failed))
            }
        }
    }

    fn clear(&self, secret: NodeSecret) -> Answer {
        self.settle(secret);
        let unset = matches!(self.book.load().entry(secret).held, Held::Unset);
        // Nothing to clear: no try, no generation and no reload, and the answer of the sync, so a
        // retry of a clear whose sync failed ends with an answer that a crash cannot undo.
        if unset && self.files.present(secret) == Ok(false) {
            return Ok(answer(Reload::None, self.files.sync_node()));
        }
        let mut readers = self.readers(secret);
        readers.try_candidate(None).map_err(Failure::Refused)?;
        #[cfg(test)]
        self.hooks.after_try();
        match self.files.clear(secret) {
            Outcome::Committed { done, synced } => {
                let reload = match done || !unset {
                    true => self.commit(secret, Held::Unset, &readers),
                    false => Reload::None,
                };
                Ok(answer(reload, synced))
            }
            Outcome::Uncommitted(failed) => Err(Failure::Unwritten(failed)),
            Outcome::Unknown(failed) => {
                self.unsettle(secret);
                Err(Failure::Unknown(failed))
            }
        }
    }
}

fn answer(reload: Reload, synced: Result<(), Failed>) -> Done {
    match synced {
        Ok(()) => Done::Committed { reload },
        Err(failed) => Done::Uncertain { reload, failed },
    }
}

/// Read the secrets at a start, under the owner lock and before the first revision applies: each
/// temporary file of a stopped write removed, and each unreadable secret warned about. Nothing here
/// stops the start.
pub(crate) fn open(files: &Files) -> Book {
    let Opened {
        held,
        removed,
        left,
    } = files.open();
    for secret in removed {
        tracing::info!(target: TARGET, %secret, "removed the temporary file of a write of a secret of the node that stopped");
    }
    for (secret, failed) in left {
        tracing::warn!(target: TARGET, %secret, error = %failed, "the temporary file of a write of a secret of the node that stopped stays; the next write removes it");
    }
    for (secret, held) in NodeSecret::ALL.into_iter().zip(&held) {
        if let Held::Unreadable(fault) = held {
            tracing::warn!(
                target: TARGET,
                %secret,
                file = %format_args!("secrets/node/{secret}"),
                reason = fault.word(),
                "a secret of the node is unreadable, so it counts as unreadable and not as not set: {fault}"
            );
        }
    }
    Book {
        entries: held.map(|held| Entry {
            generation: 0,
            held,
        }),
    }
}

/// The handle of the task that sends it changes and reads the book.
#[derive(Clone)]
pub(crate) struct Secrets {
    asks: mpsc::Sender<Ask>,
    book: Arc<SecretBook>,
}

impl Secrets {
    pub(crate) async fn write(&self, secret: NodeSecret, value: Secret) -> Answer {
        let (reply, answer) = oneshot::channel();
        self.ask(
            Ask::Write {
                secret,
                value,
                reply,
            },
            answer,
        )
        .await
    }

    pub(crate) async fn clear(&self, secret: NodeSecret) -> Answer {
        let (reply, answer) = oneshot::channel();
        self.ask(Ask::Clear { secret, reply }, answer).await
    }

    async fn ask(&self, ask: Ask, answer: oneshot::Receiver<Answer>) -> Answer {
        if self.asks.send(ask).await.is_err() {
            return Err(Failure::Stopping);
        }
        answer.await.unwrap_or(Err(Failure::Stopping))
    }

    /// The book of now, for a list and for a reader of a secret.
    pub(crate) fn book(&self) -> &Arc<SecretBook> {
        &self.book
    }
}

/// The stop of the task, which the start holds.
pub(crate) struct Stopper {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Stopper {
    /// Refuse every change that waits or comes, let the change in progress finish its file work,
    /// and end the task. The start awaits it before the runtime stops and before the owner lock
    /// goes, so no file work of a secret outlives the server.
    pub(crate) async fn stop(self) {
        let _ = self.stop.send(());
        if let Err(error) = self.task.await {
            tracing::error!(target: TARGET, error = %crate::ended(&error), "the secret task did not stop cleanly");
        }
    }
}

/// Start the task over the book that [`open`] read: the handle, the stop, and the problems of the
/// health, which the task keeps current.
pub(crate) fn spawn(
    runtime: &tokio::runtime::Handle,
    files: Files,
    book: Arc<SecretBook>,
    (certificate, ways): (Option<Certificate>, Option<crate::outbound_ways::Ways>),
) -> (Secrets, Stopper, Arc<ArcSwap<Vec<SecretProblem>>>) {
    spawn_with(runtime, files, book, |inner| {
        inner.certificate = certificate;
        inner.ways = ways;
    })
}

/// [`spawn`], with the hooks of a test of the try and the reload.
#[cfg(test)]
pub(crate) fn spawn_hooked(
    runtime: &tokio::runtime::Handle,
    files: Files,
    book: Arc<SecretBook>,
    certificate: Certificate,
    hooks: tests::Hooks,
) -> (Secrets, Stopper, Arc<ArcSwap<Vec<SecretProblem>>>) {
    spawn_with(runtime, files, book, |inner| {
        inner.certificate = Some(certificate);
        inner.hooks = hooks;
    })
}

fn spawn_with(
    runtime: &tokio::runtime::Handle,
    files: Files,
    book: Arc<SecretBook>,
    shape: impl FnOnce(&mut Inner),
) -> (Secrets, Stopper, Arc<ArcSwap<Vec<SecretProblem>>>) {
    let health = Arc::new(ArcSwap::from_pointee(book.load().problems()));
    let mut inner = Inner {
        files,
        book: Arc::clone(&book),
        health: Arc::clone(&health),
        certificate: None,
        ways: None,
        #[cfg(test)]
        script: None,
        #[cfg(test)]
        hooks: tests::Hooks::default(),
    };
    shape(&mut inner);
    let (asks, waiting) = mpsc::channel(WAITING);
    let (stop, stopped) = oneshot::channel();
    let task = runtime.spawn(run(Arc::new(inner), waiting, stopped));
    (Secrets { asks, book }, Stopper { stop, task }, health)
}

/// Take one change at a time until the stop, or until every handle is gone. A change runs to its
/// end on a blocking thread, whether or not its caller still waits, so the stop is seen between two
/// changes alone.
async fn run(inner: Arc<Inner>, mut asks: mpsc::Receiver<Ask>, mut stopped: oneshot::Receiver<()>) {
    loop {
        let ask = tokio::select! {
            biased;
            _ = &mut stopped => break,
            ask = asks.recv() => match ask {
                Some(ask) => ask,
                None => return,
            },
        };
        let secret = ask.secret();
        let working = Arc::clone(&inner);
        let (reply, answer) = match ask {
            Ask::Write {
                secret,
                value,
                reply,
            } => (
                reply,
                tokio::task::spawn_blocking(move || working.write(secret, value)).await,
            ),
            Ask::Clear { secret, reply } => (
                reply,
                tokio::task::spawn_blocking(move || working.clear(secret)).await,
            ),
        };
        let answer = match answer {
            Ok(answer) => answer,
            Err(error) => {
                // No payload: the panic hook writes it, and a value can be in it.
                tracing::error!(target: TARGET, %secret, error = %crate::ended(&error), "a change of a secret of the node ended without its answer");
                let unsettling = Arc::clone(&inner);
                let _ = tokio::task::spawn_blocking(move || unsettling.unsettle(secret)).await;
                // Nothing tells how far the work went, so the result is not known.
                Err(Failure::Unknown(Failed {
                    step: Step::Ended,
                    cause: Cause::System(None),
                }))
            }
        };
        match &answer {
            Err(Failure::Unwritten(failed)) => {
                tracing::warn!(target: TARGET, %secret, error = %failed, "a change of a secret of the node was not written");
            }
            Err(Failure::Unknown(failed)) => {
                tracing::warn!(target: TARGET, %secret, error = %failed, "a change of a secret of the node ended in a state that is not known; the next change reads the disk again");
            }
            Ok(Done::Uncertain { failed, .. }) => {
                tracing::warn!(target: TARGET, %secret, error = %failed, "a change of a secret of the node is in place, and the sync after it failed, so a crash can still lose it");
            }
            _ => {}
        }
        let _ = reply.send(answer);
    }
    asks.close();
    while let Ok(ask) = asks.try_recv() {
        let _ = ask.reply().send(Err(Failure::Stopping));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
