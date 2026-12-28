//! The secrets of this node, under `secrets/node/` of the state root, those that all nodes share,
//! under `secrets/shared/`, and the secret task: the one writer of both directories while the server
//! runs.
//!
//! `files` holds the checks, the read, and the order of a write and of a clear. The task takes
//! one change at a time over a channel, runs its file work on a blocking thread, and keeps the
//! [`SecretBook`]: each name with what it holds and its generation, which each committed change of
//! that name moves. A value that a source of the running revision reads is tried on it first,
//! through `Readers`, and that source reloads after each commit, also where a sync failed.
//!
//! The task is also the one writer of `secrets/tsig/`: each change of the keys of TSIG writes the
//! whole key file, then puts the new set in place in [`tsig::TsigServed`].
//!
//! It is also the one maker of the key in `secrets/accounts/` that seals the seeds of the second factors
//! ([`seal_key`]).
//!
//! Nothing here keeps a value out of a core dump: a value that is held is in the memory of the
//! process. The drop of [`Secret`] wipes a value that the process lets go.

mod dnssec;
mod files;
mod hold;
mod holds;
pub mod list;
mod pair;
pub mod routes;
pub mod seal_key;
mod stage;
pub mod tsig;

use std::sync::{Arc, PoisonError, RwLock};

use arc_swap::ArcSwap;
use tadoru_core::{
    BadValue, NodeSecret, ProxyKind, Refusal, Reload, Revision, Secret, SecretBinding, SecretFault,
    SecretProblem, ServerSecret, SharedSecret,
};
use tokio::sync::{mpsc, oneshot};

pub use dnssec::DnssecFiles;
pub use files::Files;
use files::Opened;

// `tadoru secret` with the server stopped writes through the same files, and words their
// results (`cli/secret.rs`).
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use files::hooks::{INJECTED, When};
pub use files::{Cause, Failed, Held, Outcome, PlacedRead, Step, read_placed};
pub(crate) use stage::{Opens, Removed, Settled, Settling, Staging};
pub use stage::{Record, Transaction, is_stage_file, stage_seen};
#[cfg(test)]
pub(crate) use tests::Hooks;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::secrets";

/// How many changes wait for the task at most. A write of the API waits for its answer, so the
/// channel holds little.
const WAITING: usize = 8;

/// One name in the book: what it holds, and its generation.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Moved by each committed change of this name alone, from 0 at each start.
    pub(crate) generation: u64,
    pub held: Held,
    /// The provider that the value of the client secret was set for, where it is set and bound.
    /// The value goes to no other provider. `None` for every other name.
    pub binding: Option<SecretBinding>,
}

impl Entry {
    /// What a start read, of generation 0.
    fn read(held: Held) -> Self {
        Self {
            generation: 0,
            held,
            binding: None,
        }
    }
}

/// Each name of [`NodeSecret::ALL`] and of [`SharedSecret::ALL`], with its entry, and the stage of
/// `tls_pkcs12_password`.
#[derive(Clone, Debug)]
pub struct Book {
    entries: [Entry; NodeSecret::ALL.len()],
    shared: [Entry; SharedSecret::ALL.len()],
    /// A password staged with the command that names a new PKCS #12 file. Each change of it moves
    /// the generation of `tls_pkcs12_password`, as a change of the password does.
    pub(crate) staging: Staging,
}

impl Book {
    pub fn entry(&self, secret: impl Into<ServerSecret>) -> &Entry {
        match secret.into() {
            ServerSecret::Node(secret) => &self.entries[secret.index()],
            ServerSecret::Shared(secret) => &self.shared[secret.index()],
        }
    }

    fn entry_mut(&mut self, secret: ServerSecret) -> &mut Entry {
        match secret {
            ServerSecret::Node(secret) => &mut self.entries[secret.index()],
            ServerSecret::Shared(secret) => &mut self.shared[secret.index()],
        }
    }

    /// Each unreadable secret, for the health: those of the node, then those that all nodes share.
    fn problems(&self) -> Vec<SecretProblem> {
        ServerSecret::all()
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
/// PKCS #12 file with its password, calls `SecretBook::while_current` inside its own guards: the
/// lock of the revision first, then the slots of the certificates, then this lock. The task takes
/// the write lock alone, with no other lock and no file work under it, only to put the next book in
/// place. So no change of a secret comes between the check of a generation and the publish that it
/// guards.
pub struct SecretBook(RwLock<Arc<Book>>);

impl SecretBook {
    /// The book that [`open`] read, behind its lock, for the secret task and for each reader.
    pub fn new(book: Book) -> Self {
        Self(RwLock::new(Arc::new(book)))
    }

    /// A book where no secret is set, for a test that reads no secret.
    #[cfg(any(test, feature = "test-support"))]
    pub fn unset() -> Arc<Self> {
        Arc::new(Self::new(Book {
            entries: NodeSecret::ALL.map(|_| Entry::read(Held::Unset)),
            shared: SharedSecret::ALL.map(|_| Entry::read(Held::Unset)),
            staging: Staging::None,
        }))
    }

    /// Whether a writer could take the lock now. A test of a publish asks it under the read lock.
    #[cfg(test)]
    pub(crate) fn writable(&self) -> bool {
        self.0.try_write().is_ok()
    }

    /// The book of now.
    pub fn load(&self) -> Arc<Book> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Run `run` on the entry of `secret` under the read lock, where its generation is still
    /// `generation`, and `None` where it moved.
    pub(crate) fn while_current<T>(
        &self,
        secret: impl Into<ServerSecret>,
        generation: u64,
        run: impl FnOnce(&Entry) -> T,
    ) -> Option<T> {
        let book = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let entry = book.entry(secret);
        (entry.generation == generation).then(|| run(entry))
    }

    /// Put `held` in place for `secret`, move its generation alone, and answer the new
    /// generation and the problems of the new book, with no provider.
    #[cfg(test)]
    pub(crate) fn publish(
        &self,
        secret: impl Into<ServerSecret>,
        held: Held,
    ) -> (u64, Vec<SecretProblem>) {
        self.publish_bound(secret, held, None)
    }

    /// [`SecretBook::publish`] of a value with the provider that it was set for, both at once.
    pub(crate) fn publish_bound(
        &self,
        secret: impl Into<ServerSecret>,
        held: Held,
        binding: Option<SecretBinding>,
    ) -> (u64, Vec<SecretProblem>) {
        let mut book = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let mut next = Book::clone(&book);
        let entry = next.entry_mut(secret.into());
        entry.generation += 1;
        entry.held = held;
        entry.binding = binding;
        let generation = entry.generation;
        let problems = next.problems();
        *book = Arc::new(next);
        (generation, problems)
    }

    /// Put `staging` in place, with `held` as the password in place where it is given, and move
    /// the generation of `tls_pkcs12_password`, so a read of the book before is installed by no
    /// commit and no watch. The settle of a stage is its one caller outside the tests.
    pub(crate) fn publish_staging(
        &self,
        held: Option<Held>,
        staging: Staging,
    ) -> (u64, Vec<SecretProblem>) {
        let mut book = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let mut next = Book::clone(&book);
        next.staging = staging;
        let entry = &mut next.entries[NodeSecret::TlsPkcs12Password.index()];
        entry.generation += 1;
        if let Some(held) = held {
            entry.held = held;
        }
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
    /// The task took the change and ended before it answered, as in a panic or a cancel of its
    /// own, so whether the change took is not known.
    Lost,
    /// The task stopped before it took the change.
    Stopping,
    /// The deadline of the change came before its commit. Nothing changed.
    Expired,
    /// A stage of a change of the PKCS #12 file waits for its settle. The words say why, and
    /// what the server does about it. Nothing was written.
    Pending(String),
    /// `prune.lock` stayed held for the wait. Nothing was written.
    Busy,
    /// `prune.lock` is missing in a running server. Nothing was written.
    LockMissing,
}

pub(crate) type Answer = Result<Done, Failure>;

/// A change that the task takes.
enum Ask {
    File(FileAsk),
    AddKey {
        key: tsig::NewKey,
        reply: oneshot::Sender<Result<tsig::KeyAdded, tsig::KeyFailure>>,
    },
    RemoveKey {
        name: dns_proto::Name<'static>,
        reply: oneshot::Sender<Result<tsig::KeyRemoved, tsig::KeyFailure>>,
    },
    Pkcs12 {
        ask: Box<pair::PairAsk>,
        reply: oneshot::Sender<api::node_secrets::Pkcs12Answer>,
    },
    /// The key that seals a seed, after its file reached the disk. The first ask makes the file.
    SealingKey {
        reply: oneshot::Sender<Result<state::SealingKey, seal_key::NoSealingKey>>,
    },
}

/// A change of a secret with a file of its own: of the node, or a shared one.
enum FileAsk {
    Write {
        secret: ServerSecret,
        value: Secret,
        deadline: Option<std::time::Instant>,
        reply: oneshot::Sender<Answer>,
    },
    Clear {
        secret: ServerSecret,
        deadline: Option<std::time::Instant>,
        reply: oneshot::Sender<Answer>,
    },
}

impl FileAsk {
    fn secret(&self) -> ServerSecret {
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

impl Ask {
    /// Answer that the task stopped before it took the change.
    fn refuse(self) {
        match self {
            Self::File(ask) => {
                let _ = ask.reply().send(Err(Failure::Stopping));
            }
            Self::AddKey { reply, .. } => {
                let _ = reply.send(Err(tsig::KeyFailure::Stopping));
            }
            Self::RemoveKey { reply, .. } => {
                let _ = reply.send(Err(tsig::KeyFailure::Stopping));
            }
            Self::Pkcs12 { reply, .. } => {
                let _ = reply.send(Err(api::node_secrets::Pkcs12Failed::Stopping));
            }
            Self::SealingKey { reply } => {
                let _ = reply.send(Err(seal_key::NoSealingKey::Stopping));
            }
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
        /// The PKCS #12 file that the try read, and its device and inode.
        judged: Option<(std::path::PathBuf, crate::certificates::FileJudged)>,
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
pub struct RunningProxy {
    pub kind: ProxyKind,
    pub(crate) user: bool,
}

impl RunningProxy {
    /// The proxy of `routes`, or `None` where they set none.
    pub fn of(routes: &tadoru_core::Routes) -> Option<Self> {
        routes.proxy().map(|proxy| Self {
            kind: proxy.kind(),
            user: routes.user().is_some(),
        })
    }
}

/// The listeners and the configuration in force, which the try and the reload of the password of
/// a PKCS #12 file read.
#[derive(Clone)]
pub struct Certificate {
    pub listeners: Arc<crate::listeners::Listeners>,
    pub live: Arc<settings::Live>,
}

impl Readers {
    fn try_candidate(&mut self, candidate: Option<&Secret>) -> Result<(), Refusal> {
        match self {
            Self::Nothing => {
                let _ = candidate;
                Ok(())
            }
            Self::Certificate {
                certificate,
                under,
                judged,
            } => {
                (*under, *judged) = certificate
                    .listeners
                    .try_password_judged(&certificate.live, candidate)?;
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

    /// Right before a write or a clear of the password: the path must still name the PKCS #12 file
    /// that the try read, or the value is refused, as it was tried on another file.
    fn still_judged(&self) -> bool {
        match self {
            Self::Certificate {
                judged: Some((path, judged)),
                ..
            } => crate::certificates::still_judged(path, *judged),
            _ => true,
        }
    }

    fn reload(&self, secret: ServerSecret, generation: u64) -> Reload {
        match self {
            Self::Nothing => {
                let _ = (secret, generation);
                Reload::None
            }
            Self::Certificate {
                certificate, under, ..
            } => certificate
                .listeners
                .reload_password(&certificate.live, *under, generation),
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
    /// The key file of TSIG of the same state root, and what the server serves of it.
    tsig: (tsig::TsigFile, tsig::TsigServed),
    /// The key that seals the seeds of the second factors, and its file.
    seal: seal_key::Seal,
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
    #[cfg(test)]
    pair_hooks: pair::Hooks,
    /// The manager of the applier, which a change of the PKCS #12 file submits to and which every
    /// settle of a stage reads, or `None` for a task with no configuration, as in a test of the
    /// files.
    config: Option<Arc<config::ConfigManager>>,
    /// How often the task settles a stage that the book keeps, such as a promote that did not
    /// finish.
    settle_every: std::time::Duration,
}

/// What a write or a clear of `tls_pkcs12_password` holds to its answer: `prune.lock`, and the
/// stage that a write replaces, where one is kept because neither password opens the file in
/// force.
struct Hold {
    _held: state::prune_lock::PruneLock,
    replaced: Option<stage::Transaction>,
}

impl Inner {
    /// Whether the path of the configuration names another state root than the held one now, such
    /// as after a link above it moved.
    fn root_path_moved(&self, manager: &config::ConfigManager) -> bool {
        self.files.names_another_root(&manager.roots().state.path)
    }

    /// The revision that the pointer of the held root names, read and synced, where it is the one
    /// that the server serves. `None` where it is not, or where it does not read.
    fn held_pointer(&self, manager: &config::ConfigManager) -> Option<Option<Revision>> {
        let held = config::Generations::new(&self.files.state_root());
        let revision = held.current().ok()??;
        held.sync_pointer().ok()?;
        (revision == manager.live()?.revision()).then_some(Some(revision))
    }

    /// The provider of the sign-in settings of `revision`, or `None` where they name none, and
    /// where no revision is active. Where the path of the configuration names another root, the
    /// settings are those that the server serves, so nothing comes from that root.
    fn provider_at(&self, revision: Option<Revision>) -> Result<Option<SecretBinding>, Failure> {
        let (Some(manager), Some(revision)) = (&self.config, revision) else {
            return Ok(None);
        };
        if self.root_path_moved(manager) {
            let serving = manager.live().map(|live| live.snapshot());
            return Ok(serving.and_then(|read| binding_of(read.sign_in.settings())));
        }
        provider_of(manager, revision).map_err(|_| {
            Failure::Unwritten(Failed {
                step: Step::Provider,
                cause: Cause::System(None),
            })
        })
    }

    fn readers(&self, secret: ServerSecret) -> Readers {
        #[cfg(test)]
        if let Some(script) = &self.script {
            return Readers::Scripted(Arc::clone(script));
        }
        match (secret, &self.certificate) {
            (ServerSecret::Node(NodeSecret::TlsPkcs12Password), Some(certificate)) => Readers::Certificate {
                under: certificate.listeners.under(&certificate.live),
                certificate: certificate.clone(),
                judged: None,
            },
            (ServerSecret::Node(NodeSecret::TlsPkcs12Password), None)
            // Nothing of the running revision reads it.
            | (ServerSecret::Shared(SharedSecret::OidcClientSecret), _) => Readers::Nothing,
            (ServerSecret::Node(NodeSecret::OutboundProxyPassword), _) => match &self.ways {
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
    fn commit(
        &self,
        secret: ServerSecret,
        held: Held,
        binding: Option<SecretBinding>,
        readers: &Readers,
    ) -> Reload {
        let handed = match (secret, &self.ways) {
            (ServerSecret::Node(NodeSecret::OutboundProxyPassword), Some(ways)) => {
                Some((ways, held.clone()))
            }
            _ => None,
        };
        let (generation, problems) = self.book.publish_bound(secret, held, binding);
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
    fn settle(&self, secret: ServerSecret) {
        let unsettled = matches!(
            self.book.load().entry(secret).held,
            Held::Unreadable(SecretFault::Unsettled)
        );
        if unsettled {
            let (held, binding) = match secret {
                ServerSecret::Shared(SharedSecret::OidcClientSecret) => {
                    self.files.read_client_secret()
                }
                ServerSecret::Node(_) => (self.files.read(secret), None),
            };
            self.commit(secret, held, binding, &self.readers(secret));
        }
    }

    /// The name is in a state that nothing knows: readers stop trusting it, and the next change
    /// reads the disk again.
    fn unsettle(&self, secret: ServerSecret) {
        self.commit(
            secret,
            Held::Unreadable(SecretFault::Unsettled),
            None,
            &self.readers(secret),
        );
    }

    /// Before a write or a clear of `tls_pkcs12_password`: `prune.lock` exclusive, held to the
    /// answer, then a settle of a stage, which must leave none. A write is let through one kept
    /// stage: a stage whose command is in force with its file where neither password opens that
    /// file. The write then replaces it, where its own value opens the file in force. Nothing for
    /// another name, or for a task with no configuration.
    fn hold_for(
        &self,
        secret: ServerSecret,
        deadline: Option<std::time::Instant>,
        write: bool,
    ) -> Result<Option<Hold>, Failure> {
        let (ServerSecret::Node(NodeSecret::TlsPkcs12Password), Some(manager)) =
            (secret, &self.config)
        else {
            return Ok(None);
        };
        let deadline = deadline
            .unwrap_or_else(|| std::time::Instant::now() + std::time::Duration::from_secs(20));
        let held =
            hold::take_prune_lock(&self.files.state_root(), deadline).map_err(|unlocked| {
                match unlocked {
                    hold::Unlocked::Busy => Failure::Busy,
                    hold::Unlocked::Missing => Failure::LockMissing,
                    hold::Unlocked::Failed(error) => {
                        tracing::warn!(target: TARGET, %error, "prune.lock did not open");
                        Failure::Unwritten(Failed {
                            step: Step::OpenRoot,
                            cause: Cause::System(None),
                        })
                    }
                }
            })?;
        let settled = self.settling().settle(manager, Some(&held));
        self.health.store(Arc::new(self.book.load().problems()));
        let replaced = match (&self.book.load().staging, write) {
            (Staging::Staged(stage), true) => Some(stage.record.transaction),
            _ => None,
        };
        match settled {
            Ok(Settled::Kept(stage::Kept::NeitherOpens)) if replaced.is_some() => Ok(Some(Hold {
                _held: held,
                replaced,
            })),
            Ok(Settled::Kept(kept)) => Err(Failure::Pending(kept.pending())),
            Ok(Settled::Uncertain(failed)) => Err(Failure::Pending(format!(
                "a settle of the staged password of tls_pkcs12_file did not finish: {failed}. The \
                 server tries again every 30 seconds"
            ))),
            Err(error) => Err(not_run(&error)),
            Ok(_) if let Some(words) = self.book.load().staging.pending() => {
                Err(Failure::Pending(words))
            }
            Ok(_) => Ok(Some(Hold {
                _held: held,
                replaced: None,
            })),
        }
    }

    /// Run `change` under the lock of the applier where `locks` says so: a change of the password of
    /// a PKCS #12 file, so no save checks a file with the password of before while the change tries
    /// the new one and puts it in place, and a write of the client secret, so no other provider comes
    /// into force between its read and the file. The pointer must read, be synced and be the revision
    /// that the server serves, or a power cut could bring back a revision whose file the new password
    /// does not open, or the value could be set for a provider that the server does not run: else
    /// nothing is written. Where the path of the configuration names another root than the held one,
    /// the write of the client secret asks the held root for its pointer. `change` gets that
    /// revision, where the lock was taken. A closed applier answers that the task stops, and
    /// nothing changed.
    fn under_applier(
        &self,
        locks: bool,
        client: bool,
        change: impl FnOnce(Option<Revision>) -> Answer,
    ) -> Answer {
        match (locks, &self.config) {
            (true, Some(manager)) => config::command::Transactions::of(manager)
                .settle(None, None, None, |facts| {
                    let durable = matches!(
                        facts.pointer,
                        config::command::Pointer::Synced(_) | config::command::Pointer::None
                    );
                    let judged = match client && self.root_path_moved(manager) {
                        true => self.held_pointer(manager),
                        false => (durable && facts.serving_other.is_none())
                            .then(|| facts.pointer.revision()),
                    };
                    match judged {
                        Some(revision) => change(revision),
                        None => Err(Failure::Unwritten(Failed {
                            step: Step::Pointer,
                            cause: Cause::System(None),
                        })),
                    }
                })
                .unwrap_or_else(|error| Err(not_run(&error))),
            _ => change(None),
        }
    }

    /// After a write of `tls_pkcs12_password` over the stage of `hold`: remove the stage, whose
    /// value does not open the file in force. A removal that fails keeps the stage from every read,
    /// and the next settle removes it, as the password in place now opens the file.
    fn replace_stage(&self, hold: Option<&Hold>) {
        let Some(transaction) = hold.and_then(|hold| hold.replaced) else {
            return;
        };
        match self.files.remove_stage(transaction) {
            Ok(()) => {
                self.book.publish_staging(None, Staging::None);
            }
            Err(failed) => {
                tracing::warn!(target: TARGET, error = %failed, "the staged password of tls_pkcs12_file that the write replaced was not removed; the next settle removes it");
                let words = Arc::from("a removal of the stage did not finish");
                self.book.publish_staging(None, Staging::Unreadable(words));
            }
        }
    }

    fn settling(&self) -> Settling<'_> {
        Settling {
            files: &self.files,
            book: &self.book,
            listeners: self
                .certificate
                .as_ref()
                .map(|certificate| &*certificate.listeners),
        }
    }

    /// The settle of the timer: where the book keeps a stage, such as a promote whose syncs did
    /// not pass, or `secrets/node/` lists a file of one, try `prune.lock` with no wait and settle. A held lock skips this tick, so a backup
    /// never stalls the task.
    fn settle_by_timer(&self) {
        let Some(manager) = &self.config else {
            return;
        };
        // The book alone does not tell: a write of a stage whose removal failed, or a promote whose
        // rename ended unknown, leaves files that the book does not hold.
        if !self.book.load().staging.kept() && !self.files.stage_listed() {
            return;
        }
        let held = match state::prune_lock::PruneLock::try_take_if_made(&self.files.state_root()) {
            Ok(state::prune_lock::Taken::Held(held)) => held,
            Ok(state::prune_lock::Taken::Busy) => return,
            Ok(state::prune_lock::Taken::Missing) => {
                tracing::warn!(target: TARGET, "prune.lock is missing, so the staged password of tls_pkcs12_file is not settled; a restart of the server makes the file again");
                return;
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "prune.lock did not open, so the staged password of tls_pkcs12_file is not settled");
                return;
            }
        };
        let settled = self.settling().settle(manager, Some(&held));
        drop(held);
        self.health.store(Arc::new(self.book.load().problems()));
        match settled {
            Ok(settled) => {
                settled.log();
                if matches!(settled, Settled::Promoted(_))
                    && let Some(certificate) = &self.certificate
                {
                    let generation = self
                        .book
                        .load()
                        .entry(NodeSecret::TlsPkcs12Password)
                        .generation;
                    let listeners = &certificate.listeners;
                    let _ = listeners.reload_password(
                        &certificate.live,
                        listeners.under(&certificate.live),
                        generation,
                    );
                }
            }
            Err(error) => {
                tracing::debug!(target: TARGET, error = %error.logged(), "the settle of the timer did not run");
            }
        }
    }

    fn write(
        &self,
        secret: ServerSecret,
        value: Secret,
        deadline: Option<std::time::Instant>,
    ) -> Answer {
        secret.check(&value).map_err(Failure::BadValue)?;
        let hold = self.hold_for(secret, deadline, true)?;
        let client = secret == ServerSecret::Shared(SharedSecret::OidcClientSecret);
        self.under_applier(hold.is_some() || client, client, |revision| {
            self.settle(secret);
            let mut readers = self.readers(secret);
            readers
                .try_candidate(Some(&value))
                .map_err(Failure::Refused)?;
            #[cfg(test)]
            self.hooks.after_try();
            if !readers.still_judged() {
                return Err(Failure::Unwritten(Failed {
                    step: Step::FileMoved,
                    cause: Cause::System(None),
                }));
            }
            // The client secret is set for the provider of the settings that serve.
            let binding = match client {
                true => self.provider_at(revision)?,
                false => None,
            };
            in_time(deadline)?;
            #[cfg(test)]
            self.hooks.before_rename();
            let written = match secret {
                ServerSecret::Shared(SharedSecret::OidcClientSecret) => self
                    .files
                    .write_client_secret_until(&value, binding.as_ref(), deadline),
                ServerSecret::Node(_) => self.files.write_until(secret, &value, deadline),
            };
            match written {
                Outcome::Committed { done, synced } => {
                    // The stage goes only where the path still names the file that the value
                    // opened; else the next settle decides it.
                    if readers.still_judged() {
                        self.replace_stage(hold.as_ref());
                    }
                    let held = Held::Set {
                        value,
                        changed_at: done,
                    };
                    Ok(answer(self.commit(secret, held, binding, &readers), synced))
                }
                Outcome::Uncommitted(failed) => Err(not_made(failed)),
                Outcome::Unknown(failed) => {
                    self.unsettle(secret);
                    Err(Failure::Unknown(failed))
                }
            }
        })
    }

    fn clear(&self, secret: ServerSecret, deadline: Option<std::time::Instant>) -> Answer {
        let hold = self.hold_for(secret, deadline, false)?;
        self.under_applier(hold.is_some(), false, |_| {
            self.settle(secret);
            let unset = matches!(self.book.load().entry(secret).held, Held::Unset);
            // Nothing to clear: no try, no generation and no reload, and the answer of the sync, so a
            // retry of a clear whose sync failed ends with an answer that a crash cannot undo.
            if unset && self.files.present(secret) == Ok(false) {
                return Ok(answer(Reload::None, self.files.sync_directory(secret)));
            }
            let mut readers = self.readers(secret);
            readers.try_candidate(None).map_err(Failure::Refused)?;
            #[cfg(test)]
            self.hooks.after_try();
            if !readers.still_judged() {
                return Err(Failure::Unwritten(Failed {
                    step: Step::FileMoved,
                    cause: Cause::System(None),
                }));
            }
            in_time(deadline)?;
            match self.files.clear_until(secret, deadline) {
                Outcome::Committed { done, synced } => {
                    let reload = match done || !unset {
                        true => self.commit(secret, Held::Unset, None, &readers),
                        false => Reload::None,
                    };
                    Ok(answer(reload, synced))
                }
                Outcome::Uncommitted(failed) => Err(not_made(failed)),
                Outcome::Unknown(failed) => {
                    self.unsettle(secret);
                    Err(Failure::Unknown(failed))
                }
            }
        })
    }
}

impl Inner {
    fn keys(&self) -> tsig::Changes<'_> {
        tsig::Changes {
            file: &self.tsig.0,
            served: &self.tsig.1,
        }
    }
}

/// The answer of a change that the applier let in for nothing, as `error`: the password waits while
/// a change of signed zones is not at its end, and any other end is a stop. Nothing was written.
fn not_run(error: &config::CommandError) -> Failure {
    match error {
        config::CommandError::NotSettled { .. } => Failure::Pending(error.to_string()),
        _ => Failure::Stopping,
    }
}

/// Refuse a change that came to the task too late, before it writes anything. The files ask again
/// right before the commit.
fn in_time(deadline: Option<std::time::Instant>) -> Result<(), Failure> {
    match files::past(deadline) {
        true => Err(Failure::Expired),
        false => Ok(()),
    }
}

/// Why a change ended before its commit.
fn not_made(failed: Failed) -> Failure {
    match failed.step {
        Step::Expired => Failure::Expired,
        _ => Failure::Unwritten(failed),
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
pub fn open(files: &Files) -> Book {
    let Opened {
        held,
        shared,
        removed,
        left,
        client_binding,
    } = files.open();
    for secret in removed {
        tracing::info!(target: TARGET, %secret, "removed the temporary file of a write of {} that stopped", noun(secret));
    }
    for (secret, failed) in left {
        tracing::warn!(target: TARGET, %secret, error = %failed, "the temporary file of a write of {} that stopped stays; the next write removes it", noun(secret));
    }
    for (secret, held) in ServerSecret::all().zip(held.iter().chain(&shared)) {
        if let Held::Unreadable(fault) = held {
            tracing::warn!(
                target: TARGET,
                %secret,
                file = %format_args!("secrets/{}/{secret}", secret.directory()),
                reason = fault.word(),
                "{} is unreadable, so it counts as unreadable and not as not set: {fault}",
                noun(secret)
            );
        }
    }
    // A stage of a pair that the last run left, offered to the recovery of its own command. The
    // settle after the recovery decides it.
    let looked = files.look_stage();
    match &looked.found {
        stage::OnDisk::None => {}
        stage::OnDisk::Unreadable(words) => {
            tracing::warn!(target: TARGET, "a staged password of tls_pkcs12_file does not read, so it stays and no read takes it: {words}");
        }
        stage::OnDisk::Stage { .. } | stage::OnDisk::Spent { .. } => {
            tracing::info!(target: TARGET, "a staged password of tls_pkcs12_file is there; the start settles it after its recovery");
        }
    }
    let mut shared = shared.map(Entry::read);
    shared[SharedSecret::OidcClientSecret.index()].binding = client_binding;
    Book {
        entries: held.map(Entry::read),
        shared,
        staging: Staging::of(&looked.found),
    }
}

/// The provider that `sign-in.toml` of the configuration `revision` names: the issuer, the client id
/// and the address of the metadata as they stand there, or `None` where the issuer or the client id is
/// not set. An error says why the file does not read.
pub fn provider_of(
    manager: &config::ConfigManager,
    revision: tadoru_core::Revision,
) -> Result<Option<SecretBinding>, String> {
    Ok(sign_in_of(manager, revision)?.and_then(|read| binding_of(read.settings())))
}

/// The sign-in settings of `revision`, or `None` where it holds no file of them.
pub fn sign_in_of(
    manager: &config::ConfigManager,
    revision: tadoru_core::Revision,
) -> Result<Option<settings::sign_in::SignInFile>, String> {
    let file = std::path::Path::new(settings::sign_in::FILE);
    let Some(bytes) = manager
        .file_of(revision, file)
        .map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| "it is not text".to_owned())?;
    let path = manager.generations().directory(revision).join(file);
    settings::sign_in::SignInFile::from_text(text, &path)
        .map(Some)
        .map_err(|error| error.to_string())
}

/// The provider that the settings of a sign-in file name, or `None` where the issuer or the client id
/// is not set.
pub fn binding_of(sign_in: &settings::sign_in::SignIn) -> Option<SecretBinding> {
    let oidc = sign_in.oidc();
    let issuer = oidc.issuer().map_or("", |issuer| issuer.as_str());
    let metadata_url = oidc.metadata_url().map_or("", |url| url.as_str());
    SecretBinding::new(issuer, oidc.client_id(), metadata_url)
}

/// What a log line calls a secret, before its name.
fn noun(secret: ServerSecret) -> &'static str {
    match secret {
        ServerSecret::Node(_) => "a secret of the node",
        ServerSecret::Shared(_) => "a shared secret",
    }
}

/// How long a start waits between two tries of `prune.lock`, which a backup can hold.
const START_TRY: std::time::Duration = std::time::Duration::from_millis(200);

/// Settle a stage that the last run left, at a start, right after the recovery and before the
/// adoption and the reconcile. `Live` holds revision 0 then, so the facts come from the verified
/// pointer. Where there is a stage to settle, it takes `prune.lock` exclusive first, by tries with
/// no wait, and `stopped` between two tries ends the wait: a backup that a stopped server left
/// running holds its share. A lock file that is missing keeps the stage, with a warning: the start
/// made it, so somebody removed it. `Err` holds the signal of a stop.
pub fn settle_at_start<S>(
    files: &Files,
    book: &SecretBook,
    listeners: &crate::listeners::Listeners,
    manager: &config::ConfigManager,
    mut stopped: impl FnMut() -> Option<S>,
) -> Result<(), S> {
    let looked = files.look_stage();
    let nothing = matches!(looked.found, stage::OnDisk::None) && looked.leftovers.is_empty();
    if nothing && !book.load().staging.kept() {
        return Ok(());
    }
    let state_root = files.state_root();
    let mut said = false;
    let held = loop {
        match state::prune_lock::PruneLock::try_take_if_made(&state_root) {
            Ok(state::prune_lock::Taken::Held(held)) => break held,
            Ok(state::prune_lock::Taken::Missing) => {
                tracing::warn!(target: TARGET, "prune.lock is missing, so the staged password of tls_pkcs12_file stays; a restart of the server makes the file again");
                return Ok(());
            }
            Ok(state::prune_lock::Taken::Busy) => {
                if !std::mem::replace(&mut said, true) {
                    tracing::info!(target: TARGET, "the start waits for prune.lock, which a backup holds, to settle the staged password of tls_pkcs12_file");
                }
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "prune.lock did not open, so the staged password of tls_pkcs12_file stays");
                return Ok(());
            }
        }
        if let Some(signal) = stopped() {
            return Err(signal);
        }
        std::thread::sleep(START_TRY);
    };
    let settling = Settling {
        files,
        book,
        listeners: Some(listeners),
    };
    match settling.settle(manager, Some(&held)) {
        Ok(settled) => settled.log(),
        Err(error) => {
            tracing::warn!(target: TARGET, error = %error.logged(), "the staged password of tls_pkcs12_file was not settled");
        }
    }
    Ok(())
}

/// The longest that `tadoru secret` with the server stopped waits for `prune.lock`, the bound of a
/// backup.
const OFFLINE_WAIT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Before `tadoru secret set` or `clear` of `tls_pkcs12_password` with the server stopped: take
/// `prune.lock` exclusive, by tries of 50 ms for 15 minutes at most, and settle a stage with the
/// facts of the verified pointer of `manager`, which has no `Live`. `waiting` runs once, where a
/// backup that a stopped server left running holds the share. A lock file that is missing is held
/// by nobody under the owner claim of the command, so it goes on with no lock. The answer is the
/// hold, which the caller keeps to its write. `Err` holds the words of a refusal: the lock stayed
/// held, or the settle keeps the stage, and nothing changed. A `set` of a value, `value`, is let
/// through one kept stage, as in the server: a stage whose command is in force with its file where
/// neither password opens the file, where `value` opens it. The caller then removes the stage
/// after its write, through [`OfflineHold::replaced`].
pub fn settle_offline(
    files: &Files,
    manager: &config::ConfigManager,
    value: Option<&Secret>,
    mut waiting: impl FnMut(),
) -> Result<OfflineHold, String> {
    let state_root = files.state_root();
    let until = std::time::Instant::now() + OFFLINE_WAIT;
    let mut said = false;
    let held = loop {
        match state::prune_lock::PruneLock::try_take_if_made(&state_root) {
            Ok(state::prune_lock::Taken::Held(held)) => break Some(held),
            Ok(state::prune_lock::Taken::Missing) => break None,
            Ok(state::prune_lock::Taken::Busy) if std::time::Instant::now() < until => {
                if !std::mem::replace(&mut said, true) {
                    waiting();
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Ok(state::prune_lock::Taken::Busy) => {
                return Err(String::from(
                    "prune.lock stayed held for 15 minutes, as by a backup that copies. Nothing \
                     changed",
                ));
            }
            Err(error) => return Err(format!("prune.lock did not open: {error}. Nothing changed")),
        }
    };
    let book = SecretBook::new(open(files));
    let settling = Settling {
        files,
        book: &book,
        listeners: None,
    };
    let settled = settling.settle(manager, held.as_ref());
    let replaced = match (&settled, value, files.look_stage().found) {
        (
            Ok(Settled::Kept(stage::Kept::NeitherOpens)),
            Some(value),
            stage::OnDisk::Stage { record, .. },
        ) => match crate::certificates::pkcs12_opens(
            &record.path,
            value,
            crate::certificates::Password::Unset,
        ) {
            (Opens::Stage, judged) => Some(Replaced {
                transaction: record.transaction,
                path: record.path,
                judged,
            }),
            _ => None,
        },
        _ => None,
    };
    if replaced.is_some() {
        return Ok(OfflineHold {
            _held: held,
            replaced,
        });
    }
    match settled {
        Ok(Settled::Kept(kept)) => Err(offline_kept(&kept)),
        Ok(Settled::Uncertain(failed)) => Err(format!(
            "the staged password of tls_pkcs12_file did not settle: {failed}. Nothing changed. Fix \
             the disk, and run this again"
        )),
        Ok(_) => Ok(OfflineHold {
            _held: held,
            replaced: None,
        }),
        Err(error) => Err(format!("{}. Nothing changed", error.logged())),
    }
}

/// What `tadoru secret set` and `clear` with the server stopped hold to their write: `prune.lock`
/// where it is there, and the stage that a `set` replaces.
pub struct OfflineHold {
    _held: Option<state::prune_lock::PruneLock>,
    replaced: Option<Replaced>,
}

/// The stage that a `set` replaces, and the file that its value was tried on.
struct Replaced {
    transaction: Transaction,
    path: std::path::PathBuf,
    judged: crate::certificates::FileJudged,
}

impl OfflineHold {
    /// Nothing held, for a name that has no stage.
    pub fn nothing() -> Self {
        Self {
            _held: None,
            replaced: None,
        }
    }

    /// Right before the write of a value that replaces a stage: the path must still name the file
    /// that the value was tried on. `Err` holds the words of a refusal, and nothing changed.
    pub fn still_judged(&self) -> Result<(), String> {
        match &self.replaced {
            Some(replaced)
                if !crate::certificates::still_judged(&replaced.path, replaced.judged) =>
            {
                Err(format!(
                    "the PKCS #12 file {} changed at its path after the value was tried on it, so \
                     the staged password stays. Nothing changed. Run this again",
                    replaced.path.display()
                ))
            }
            _ => Ok(()),
        }
    }

    /// After the write of the value over a stage that neither password opened: remove the stage,
    /// where the path still names the file that the value was tried on. `Err` holds words for a
    /// warning: the value is written, the stage stays, and the next settle decides it.
    pub fn replaced(&self, files: &Files) -> Result<(), String> {
        let Some(replaced) = &self.replaced else {
            return Ok(());
        };
        if !crate::certificates::still_judged(&replaced.path, replaced.judged) {
            return Err(format!(
                "the value is written, and the staged password of tls_pkcs12_file stays, because \
                 the PKCS #12 file {} changed at its path after the value was tried on it. The next \
                 start of the server decides the staged password",
                replaced.path.display()
            ));
        }
        files.remove_stage(replaced.transaction).map_err(|failed| {
            format!(
                "the staged password of tls_pkcs12_file that the value replaced was not removed: \
                 {failed}. The next start removes it"
            )
        })
    }
}

/// The words of a stage that the settle with the server stopped keeps, with the way out.
fn offline_kept(kept: &stage::Kept) -> String {
    let out = match kept {
        stage::Kept::Landing => {
            "Start the server once, so its recovery finishes the change, and run this again"
        }
        stage::Kept::Unreadable(_) => "Fix the file that it names, and run this again",
        stage::Kept::Disk(_) => "Fix the disk, and run this again",
        stage::Kept::NeitherOpens => {
            "Run tadoru secret set with the password that opens the PKCS #12 file of the running \
             revision, or put a file there that one of the two passwords opens, and run this again"
        }
        stage::Kept::Serving | stage::Kept::Moved => {
            "Fix the PKCS #12 file of the running revision, and run this again"
        }
    };
    format!(
        "the staged password of tls_pkcs12_file stays, because {}. Nothing changed. {out}",
        kept.words()
    )
}

/// The handle of the task that sends it changes and reads the book.
#[derive(Clone)]
pub struct Secrets {
    asks: mpsc::Sender<Ask>,
    book: Arc<SecretBook>,
    /// For the list, which looks at the files of the keys and changes none.
    files: Files,
    seal: seal_key::Seal,
}

impl Secrets {
    #[cfg(test)]
    pub(crate) async fn write(&self, secret: impl Into<ServerSecret>, value: Secret) -> Answer {
        self.write_until(secret, value, None).await
    }

    /// [`Secrets::write`], which writes nothing once `deadline` passed. A write of
    /// `tls_pkcs12_password` waits for `prune.lock` until a little before it.
    pub(crate) async fn write_until(
        &self,
        secret: impl Into<ServerSecret>,
        value: Secret,
        deadline: Option<std::time::Instant>,
    ) -> Answer {
        let secret = secret.into();
        let (reply, answer) = oneshot::channel();
        self.ask(
            Ask::File(FileAsk::Write {
                secret,
                value,
                deadline,
                reply,
            }),
            answer,
        )
        .await
        .unwrap_or_else(|unanswered| Err(unanswered.of(Failure::Stopping, Failure::Lost)))
    }

    #[cfg(test)]
    pub(crate) async fn clear(&self, secret: impl Into<ServerSecret>) -> Answer {
        self.clear_until(secret, None).await
    }

    /// [`Secrets::clear`], with the deadline of [`Secrets::write_until`].
    pub(crate) async fn clear_until(
        &self,
        secret: impl Into<ServerSecret>,
        deadline: Option<std::time::Instant>,
    ) -> Answer {
        let secret = secret.into();
        let (reply, answer) = oneshot::channel();
        self.ask(
            Ask::File(FileAsk::Clear {
                secret,
                deadline,
                reply,
            }),
            answer,
        )
        .await
        .unwrap_or_else(|unanswered| Err(unanswered.of(Failure::Stopping, Failure::Lost)))
    }

    /// A change of the PKCS #12 file and its password in one revision, to its answer.
    async fn pkcs12(&self, ask: pair::PairAsk) -> api::node_secrets::Pkcs12Answer {
        use api::node_secrets::Pkcs12Failed;
        let (reply, answer) = oneshot::channel();
        let ask = Box::new(ask);
        self.ask(Ask::Pkcs12 { ask, reply }, answer)
            .await
            .unwrap_or_else(|unanswered| {
                Err(unanswered.of(Pkcs12Failed::Stopping, Pkcs12Failed::Lost))
            })
    }

    /// Add a key of TSIG: the whole key file written, then the new set in place, before the
    /// answer.
    pub async fn add_key(&self, key: tsig::NewKey) -> Result<tsig::KeyAdded, tsig::KeyFailure> {
        let (reply, answer) = oneshot::channel();
        self.ask(Ask::AddKey { key, reply }, answer)
            .await
            .unwrap_or_else(|unanswered| {
                Err(unanswered.of(tsig::KeyFailure::Stopping, tsig::KeyFailure::Lost))
            })
    }

    /// Remove the key of TSIG of `name`, in any case, and its entries of the replay book.
    pub async fn remove_key(
        &self,
        name: dns_proto::Name<'static>,
    ) -> Result<tsig::KeyRemoved, tsig::KeyFailure> {
        let (reply, answer) = oneshot::channel();
        self.ask(Ask::RemoveKey { name, reply }, answer)
            .await
            .unwrap_or_else(|unanswered| {
                Err(unanswered.of(tsig::KeyFailure::Stopping, tsig::KeyFailure::Lost))
            })
    }

    /// The key that seals the seed of a second factor. It comes only after the file of the key reached the disk, so
    /// a caller can store what it seals. The first call makes the key.
    ///
    /// # Errors
    ///
    /// Where the key does not read, is not the one that the server holds, or did not reach the disk. Nothing
    /// may be sealed then.
    pub async fn sealing_key(&self) -> Result<state::SealingKey, seal_key::NoSealingKey> {
        use seal_key::NoSealingKey;
        let (reply, answer) = oneshot::channel();
        self.ask(Ask::SealingKey { reply }, answer)
            .await
            .unwrap_or_else(|unanswered| {
                Err(unanswered.of(NoSealingKey::Stopping, NoSealingKey::Lost))
            })
    }

    /// The key that opens the seeds, as this run read or made it. `None` where the server holds none. It asks no
    /// file, so a file that went since the start stops no login.
    pub fn seal_key(&self) -> Option<Arc<state::SealKey>> {
        self.seal.key()
    }

    /// The answer of the task, or why none came: the task refused the ask before it took it, or
    /// it took the ask and its reply went with no answer.
    async fn ask<T>(&self, ask: Ask, answer: oneshot::Receiver<T>) -> Result<T, Unanswered> {
        self.asks
            .send(ask)
            .await
            .map_err(|_| Unanswered::NotTaken)?;
        answer.await.map_err(|_| Unanswered::Lost)
    }

    /// The book of now, for a list and for a reader of a secret.
    pub(crate) fn book(&self) -> &Arc<SecretBook> {
        &self.book
    }
}

/// Why an ask got no answer of the task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unanswered {
    /// The task no longer takes asks, so this one never reached it, and nothing changed.
    NotTaken,
    /// The channel took the ask, and its reply went with no answer: the task may have done the
    /// change, or may still do it.
    Lost,
}

impl Unanswered {
    /// `not_taken` or `lost`, by what became of the ask.
    fn of<F>(self, not_taken: F, lost: F) -> F {
        match self {
            Self::NotTaken => not_taken,
            Self::Lost => lost,
        }
    }
}

/// The stop of the task, which the start holds.
pub struct Stopper {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Stopper {
    /// Refuse every change that waits or comes, let the change in progress finish its file work,
    /// and end the task. The start awaits it before the runtime stops and before the owner lock
    /// goes, so no file work of a secret outlives the server.
    pub async fn stop(self) {
        let _ = self.stop.send(());
        if let Err(error) = self.task.await {
            tracing::error!(target: TARGET, error = %crate::ended(&error), "the secret task did not stop cleanly");
        }
    }
}

/// Start the task over the book that [`open`] read and the keys of TSIG that
/// [`tsig::TsigServed::open`] read: the handle, the stop, and the problems of the health of the
/// secrets, which the task keeps current. The task keeps the handle of the keys current.
pub fn spawn(
    runtime: &tokio::runtime::Handle,
    files: Files,
    book: Arc<SecretBook>,
    readers: (Option<Certificate>, Option<crate::outbound_ways::Ways>),
    tsig: tsig::TsigServed,
) -> (Secrets, Stopper, Arc<ArcSwap<Vec<SecretProblem>>>) {
    spawn_configured(runtime, files, book, readers, (tsig, None, None))
}

/// [`spawn`] with the manager of the applier, which a change of the PKCS #12 file and its password
/// submits to, and which each settle of a staged password reads under its lock.
pub fn spawn_configured(
    runtime: &tokio::runtime::Handle,
    files: Files,
    book: Arc<SecretBook>,
    (certificate, ways): (Option<Certificate>, Option<crate::outbound_ways::Ways>),
    (tsig, seal, config): (
        tsig::TsigServed,
        Option<seal_key::Seal>,
        Option<Arc<config::ConfigManager>>,
    ),
) -> (Secrets, Stopper, Arc<ArcSwap<Vec<SecretProblem>>>) {
    spawn_with(runtime, files, book, |inner| {
        inner.tsig.1 = tsig;
        if let Some(seal) = seal {
            inner.seal = seal;
        }
        inner.certificate = certificate;
        inner.ways = ways;
        inner.config = config;
    })
}

/// How often the task settles a stage that the book keeps.
const SETTLE_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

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
    let listed = files.clone();
    let mut inner = Inner {
        tsig: (files.tsig(), tsig::TsigServed::of(tsig::Held::Unset)),
        seal: seal_key::Seal::unread(files.clone()),
        files,
        book: Arc::clone(&book),
        health: Arc::clone(&health),
        certificate: None,
        ways: None,
        #[cfg(test)]
        script: None,
        #[cfg(test)]
        hooks: tests::Hooks::default(),
        #[cfg(test)]
        pair_hooks: pair::Hooks::default(),
        config: None,
        settle_every: SETTLE_EVERY,
    };
    shape(&mut inner);
    let seal = inner.seal.clone();
    let (asks, waiting) = mpsc::channel(WAITING);
    let (stop, stopped) = oneshot::channel();
    let task = runtime.spawn(run(Arc::new(inner), waiting, stopped));
    let secrets = Secrets {
        asks,
        book,
        files: listed,
        seal,
    };
    (secrets, Stopper { stop, task }, health)
}

/// Take one change at a time until the stop, or until every handle is gone. A change runs to its
/// end on a blocking thread, whether or not its caller still waits, so the stop is seen between two
/// changes alone.
async fn run(inner: Arc<Inner>, mut asks: mpsc::Receiver<Ask>, mut stopped: oneshot::Receiver<()>) {
    let mut timer = tokio::time::interval(inner.settle_every);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let ask = tokio::select! {
            biased;
            _ = &mut stopped => break,
            ask = asks.recv() => match ask {
                Some(ask) => ask,
                None => return,
            },
            _ = timer.tick() => {
                let settling = Arc::clone(&inner);
                if let Err(error) = tokio::task::spawn_blocking(move || settling.settle_by_timer()).await {
                    tracing::error!(target: TARGET, error = %crate::ended(&error), "the settle of the staged password of tls_pkcs12_file ended without its answer");
                }
                continue;
            }
        };
        let working = Arc::clone(&inner);
        match ask {
            Ask::File(ask) => file(&inner, ask).await,
            Ask::AddKey { key, reply } => {
                let joined =
                    tokio::task::spawn_blocking(move || working.keys().add(key, now_seconds()))
                        .await;
                let _ = reply.send(keyed(&inner, joined).await);
            }
            Ask::RemoveKey { name, reply } => {
                let joined =
                    tokio::task::spawn_blocking(move || working.keys().remove(&name)).await;
                let _ = reply.send(keyed(&inner, joined).await);
            }
            Ask::Pkcs12 { ask, reply } => {
                let joined = tokio::task::spawn_blocking(move || working.pair(*ask)).await;
                let answer = joined.unwrap_or_else(|error| {
                    // No payload: the panic hook writes it, and a password can be in it.
                    tracing::error!(target: TARGET, error = %crate::ended(&error), "a change of the PKCS #12 file and its password ended without its answer");
                    Err(api::node_secrets::Pkcs12Failed::Lost)
                });
                let _ = reply.send(answer);
            }
            Ask::SealingKey { reply } => {
                let joined = tokio::task::spawn_blocking(move || working.seal.sealing()).await;
                let answer = joined.unwrap_or_else(|error| {
                    // No payload: the panic hook writes it.
                    tracing::error!(target: TARGET, error = %crate::ended(&error), "an ask for the key that seals the second factors ended without its answer");
                    Err(seal_key::NoSealingKey::Lost)
                });
                let _ = reply.send(answer);
            }
        }
    }
    asks.close();
    while let Ok(ask) = asks.try_recv() {
        ask.refuse();
    }
}

/// One change of a secret of the node or of a shared one, to its answer.
async fn file(inner: &Arc<Inner>, ask: FileAsk) {
    let secret = ask.secret();
    let working = Arc::clone(inner);
    let (reply, answer) = match ask {
        FileAsk::Write {
            secret,
            value,
            deadline,
            reply,
        } => (
            reply,
            tokio::task::spawn_blocking(move || working.write(secret, value, deadline)).await,
        ),
        FileAsk::Clear {
            secret,
            deadline,
            reply,
        } => (
            reply,
            tokio::task::spawn_blocking(move || working.clear(secret, deadline)).await,
        ),
    };
    let answer = match answer {
        Ok(answer) => answer,
        Err(error) => {
            // No payload: the panic hook writes it, and a value can be in it.
            tracing::error!(target: TARGET, %secret, error = %crate::ended(&error), "a change of {} ended without its answer", noun(secret));
            let unsettling = Arc::clone(inner);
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
            tracing::warn!(target: TARGET, %secret, error = %failed, "a change of {} was not written", noun(secret));
        }
        Err(Failure::Unknown(failed)) => {
            tracing::warn!(target: TARGET, %secret, error = %failed, "a change of {} ended in a state that is not known; the next change reads the disk again", noun(secret));
        }
        Ok(Done::Uncertain { failed, .. }) => {
            tracing::warn!(target: TARGET, %secret, error = %failed, "a change of {} is in place, and the sync after it failed, so a crash can still lose it", noun(secret));
        }
        _ => {}
    }
    let _ = reply.send(answer);
}

/// The answer of a change of the keys of TSIG, with its log line where it failed.
async fn keyed<T>(
    inner: &Arc<Inner>,
    joined: Result<Result<T, tsig::KeyFailure>, tokio::task::JoinError>,
) -> Result<T, tsig::KeyFailure> {
    let answer = match joined {
        Ok(answer) => answer,
        Err(error) => {
            // No payload: the panic hook writes it, and a secret can be in it.
            tracing::error!(target: TARGET, error = %crate::ended(&error), "a change of the TSIG keys ended without its answer");
            let unsettling = Arc::clone(inner);
            let _ = tokio::task::spawn_blocking(move || unsettling.keys().ended()).await;
            Err(tsig::KeyFailure::Unknown(Failed {
                step: Step::Ended,
                cause: Cause::System(None),
            }))
        }
    };
    match &answer {
        Err(tsig::KeyFailure::Unwritten(failed)) => {
            tracing::warn!(target: TARGET, error = %failed, "a change of the TSIG keys was not written");
        }
        Err(tsig::KeyFailure::Unknown(failed)) => {
            tracing::warn!(target: TARGET, error = %failed, "a change of the TSIG keys ended in a state that is not known, so no TSIG key serves; the next change reads the disk again");
        }
        _ => {}
    }
    answer
}

/// The wall clock in seconds since the Unix epoch, as the ledger stamps a command.
fn now_seconds_signed() -> i64 {
    i64::try_from(now_seconds()).unwrap_or(i64::MAX)
}

/// The wall clock in seconds since the Unix epoch, 0 before it.
fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
