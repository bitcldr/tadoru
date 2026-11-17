//! The secrets of this node, under `secrets/node/` of the state root, and the secret task: the one
//! writer of that directory while the server runs (`11-console-parity/07-web-service.md`, "The
//! secrets of a node", "Who writes it", ADR-343).
//!
//! [`files`] holds the checks, the read, and the order of a write and of a clear. The task takes
//! one change at a time over a channel, runs its file work on a blocking thread, and keeps the
//! [`SecretBook`]: each name with what it holds and its generation, which each committed change of
//! that name moves. A value that a source of the running revision reads is tried on it first,
//! through [`Readers`], and that source reloads after each commit, also where a sync failed.
//!
//! Nothing here keeps a value out of a core dump: a value that is held is in the memory of the
//! process. The drop of [`Secret`] wipes a value that the process lets go.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "task 15 of 07-web-service.md reads the book under its guards"
    )
)]

mod files;
pub(crate) mod routes;

use std::sync::{Arc, PoisonError, RwLock};

use arc_swap::ArcSwap;
use tadoru_core::{BadValue, NodeSecret, Refusal, Reload, Secret, SecretFault, SecretProblem};
use tokio::sync::{mpsc, oneshot};

pub(crate) use files::Files;
use files::Opened;

// `tadoru secret` with the server stopped writes through the same files, and words their
// results (`cli/secret.rs`).
#[cfg(test)]
pub(crate) use files::tests::{INJECTED, When};
pub(crate) use files::{Cause, Failed, Held, Outcome, Step};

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
/// A reader that publishes something made from a secret, such as the certificate of task 15, calls
/// [`SecretBook::while_current`] inside its own guards: the lock of the revision first, then the
/// slots of the certificates, then this lock. The task takes the write lock alone, with no other
/// lock and no file work under it, only to put the next book in place. So no change of a secret
/// comes between the check of a generation and the publish that it guards.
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
/// before any change on the disk. A reload takes the generation that the commit gave. Task 15 adds
/// the certificate of `tls_pkcs12_file`: its try opens the file with the candidate and captures
/// the revision and the source generation that it tried under, and its reload publishes through
/// [`SecretBook::while_current`]. Feature 08 adds the password of the proxy, whose reload is
/// `next_request`.
enum Readers {
    /// No source of the running revision reads the name.
    Nothing,
    #[cfg(test)]
    Scripted(Arc<tests::Script>),
}

impl Readers {
    fn try_candidate(&self, candidate: Option<&Secret>) -> Result<(), Refusal> {
        match self {
            Self::Nothing => {
                let _ = candidate;
                Ok(())
            }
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
    #[cfg(test)]
    script: Option<Arc<tests::Script>>,
}

impl Inner {
    fn readers(&self, secret: NodeSecret) -> Readers {
        #[cfg(test)]
        if let Some(script) = &self.script {
            return Readers::Scripted(Arc::clone(script));
        }
        match secret {
            NodeSecret::TlsPkcs12Password => Readers::Nothing,
        }
    }

    /// Put `held` in place, publish the health, and reload.
    fn commit(&self, secret: NodeSecret, held: Held, readers: &Readers) -> Reload {
        let (generation, problems) = self.book.publish(secret, held);
        self.health.store(Arc::new(problems));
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
        let readers = self.readers(secret);
        readers
            .try_candidate(Some(&value))
            .map_err(Failure::Refused)?;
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
        let readers = self.readers(secret);
        readers.try_candidate(None).map_err(Failure::Refused)?;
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
        tracing::info!(%secret, "removed the temporary file of a write of a secret of the node that stopped");
    }
    for (secret, failed) in left {
        tracing::warn!(%secret, error = %failed, "the temporary file of a write of a secret of the node that stopped stays; the next write removes it");
    }
    for (secret, held) in NodeSecret::ALL.into_iter().zip(&held) {
        if let Held::Unreadable(fault) = held {
            tracing::warn!(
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
            tracing::error!(error = %crate::ended(&error), "the secret task did not stop cleanly");
        }
    }
}

/// Start the task over the book that [`open`] read: the handle, the stop, and the problems of the
/// health, which the task keeps current.
pub(crate) fn spawn(
    runtime: &tokio::runtime::Handle,
    files: Files,
    book: Arc<SecretBook>,
) -> (Secrets, Stopper, Arc<ArcSwap<Vec<SecretProblem>>>) {
    spawn_with(runtime, files, book, |_| {})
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
        #[cfg(test)]
        script: None,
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
                tracing::error!(%secret, error = %crate::ended(&error), "a change of a secret of the node ended without its answer");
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
                tracing::warn!(%secret, error = %failed, "a change of a secret of the node was not written");
            }
            Err(Failure::Unknown(failed)) => {
                tracing::warn!(%secret, error = %failed, "a change of a secret of the node ended in a state that is not known; the next change reads the disk again");
            }
            Ok(Done::Uncertain { failed, .. }) => {
                tracing::warn!(%secret, error = %failed, "a change of a secret of the node is in place, and the sync after it failed, so a crash can still lose it");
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
