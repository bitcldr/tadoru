//! A change of the PKCS #12 file and its password in one revision, in the secret task: the try of
//! the new file with the new password, the stage of the password, the submit of the command that
//! names the file, and the end of the transaction, which promotes the stage or removes it.
//!
//! Every write of `tls_pkcs12_password` and of its stage holds `prune.lock` exclusive, which a
//! backup holds shared, so no backup copies the password in the middle of a change. The order of
//! the locks is `prune.lock`, then the lock of the applier, then the gate of the reads of a PKCS
//! #12 file, then the book. Nothing under the lock of the applier waits for this task: a callback
//! of the applier that did would wait for itself.

use std::sync::Arc;
use std::time::Instant;

use api::node_secrets::{Pkcs12Done, Pkcs12Failed};
use config::command::{Facts, Pointer};
use tadoru_core::{NodeSecret, Reload, Secret};

use super::hold::{CUTOFF, Unlocked, take_prune_lock};
use super::stage::{Record, Stage, Staging, Transaction};
use super::{Held, Inner, Settled, Settling};
use crate::certificates::{self, Password};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::secrets::pair";

/// What a change of the PKCS #12 file and its password asks of the task.
pub(super) struct PairAsk {
    pub(super) file: std::path::PathBuf,
    pub(super) password: Secret,
    pub(super) payload: config::Payload,
    pub(super) origin: config::ChangeOrigin,
    pub(super) authority: config::Authority,
    pub(super) acting: config::Acting,
    pub(super) caller: String,
    pub(super) against: Option<config::Against>,
    pub(super) deadline: Instant,
}

impl Unlocked {
    fn failed(self) -> Pkcs12Failed {
        match self {
            Self::Busy => Pkcs12Failed::Busy,
            Self::Missing => Pkcs12Failed::LockMissing,
            Self::Failed(error) => {
                tracing::warn!(target: TARGET, %error, "prune.lock did not open, so the change of the PKCS #12 file was not made");
                Pkcs12Failed::Unwritten
            }
        }
    }
}

/// The parts of the task that a pair needs, with the manager of the applier.
struct Parts<'a> {
    inner: &'a Inner,
    manager: &'a config::ConfigManager,
    listeners: &'a crate::listeners::Listeners,
    live: &'a settings::Live,
}

impl Inner {
    /// Run one pair to its answer, on the blocking thread of the task.
    pub(super) fn pair(&self, ask: PairAsk) -> Result<Pkcs12Done, Pkcs12Failed> {
        let (Some(manager), Some(certificate)) = (&self.config, &self.certificate) else {
            return Err(Pkcs12Failed::Unwritten);
        };
        let parts = Parts {
            inner: self,
            manager,
            listeners: &certificate.listeners,
            live: &certificate.live,
        };
        let answer = parts.run(ask);
        // A promote or a settle can change what the password holds, as where a rename ends
        // unknown, so the health reads the book of now.
        self.health.store(Arc::new(self.book.load().problems()));
        answer
    }
}

impl Parts<'_> {
    fn run(&self, ask: PairAsk) -> Result<Pkcs12Done, Pkcs12Failed> {
        NodeSecret::TlsPkcs12Password
            .check(&ask.password)
            .map_err(|_| Pkcs12Failed::Unwritten)?;
        // An ask that waited in the queue until its route can no longer get the answer in time.
        if ask.deadline.saturating_duration_since(Instant::now()) < CUTOFF {
            return Err(Pkcs12Failed::Busy);
        }
        // Before any lock: a path that is no regular file is refused with no wait, and every read
        // of the change reads this descriptor. The file and the directory of its path are synced,
        // so a power cut after the change keeps the bytes that the try judges.
        let pinned = certificates::pkcs12_kind(&ask.file)
            .map_err(|refused| Pkcs12Failed::Refused(refused.to_string()))?;
        match pinned.make_durable() {
            Ok(skipped) => {
                for (directory, error) in skipped {
                    let directory = directory.to_string_lossy();
                    let directory: &str = &directory;
                    tracing::warn!(target: TARGET, directory, %error, "a directory of the path of the PKCS #12 file of a change did not sync, so its entry is as durable as the operator made it");
                }
            }
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "the PKCS #12 file of a change did not sync, so the change was not made");
                return Err(Pkcs12Failed::Unwritten);
            }
        }
        let state_root = self.inner.files.state_root();
        let held = take_prune_lock(&state_root, ask.deadline).map_err(Unlocked::failed)?;
        let settling = Settling {
            files: &self.inner.files,
            book: &self.inner.book,
            listeners: Some(self.listeners),
        };
        match settling.settle(self.manager, Some(&held)) {
            Ok(Settled::Kept(kept)) => return Err(Pkcs12Failed::Pending(kept.pending())),
            Ok(Settled::Uncertain(_)) => return Err(Pkcs12Failed::Uncertain { command: None }),
            Ok(_) => {}
            Err(error) => return Err(Pkcs12Failed::Command(error)),
        }
        if let Some(words) = self.inner.book.load().staging.pending() {
            return Err(Pkcs12Failed::Pending(words));
        }
        let base = self.same_file(&ask, &pinned)?;
        let base = match base {
            Checked::Landed(done) => return Ok(done),
            Checked::Base(base) => base,
        };
        self.inner_try(&pinned, &ask.password)?;
        if Instant::now() >= ask.deadline {
            return Err(Pkcs12Failed::Busy);
        }
        let transaction = Transaction::new();
        let key = format!("{}:pkcs12:{}", ask.caller, transaction.hex());
        let id = config::command_id_for_key("api", &key, &ask.payload);
        let record = Record {
            transaction,
            command: id.clone(),
            path: ask.file.clone(),
        };
        #[cfg(test)]
        self.inner
            .pair_hooks
            .run(&self.inner.pair_hooks.before_stage);
        // Under the lock, so no stage is written while a change of signed zones waits to end. The
        // wait for the lock can pass the deadline, and the route then gives no more answer.
        let staged = config::command::Transactions::of(self.manager)
            .stage(|| {
                (Instant::now() < ask.deadline)
                    .then(|| self.inner.files.write_stage(&record, &ask.password))
            })
            .map_err(Pkcs12Failed::Command)?
            .ok_or(Pkcs12Failed::Busy)?;
        if let Err(failed) = staged {
            tracing::warn!(target: TARGET, error = %failed, "the staged password of a change of the PKCS #12 file was not written");
            return Err(Pkcs12Failed::Unwritten);
        }
        let stage = Stage {
            value: ask.password.clone(),
            record,
            activated_at: None,
            pinned: Some(Arc::new(pinned)),
        };
        self.inner
            .book
            .publish_staging(None, Staging::Staged(Arc::new(stage)));
        #[cfg(test)]
        self.inner
            .pair_hooks
            .run(&self.inner.pair_hooks.after_stage);
        super::holds::held_for_tests("TADORU_TEST_HOLD_PAIR_STAGED");
        super::holds::crash_before_the_flip_for_tests();
        let command = config::Command {
            id: id.clone(),
            origin: ask.origin,
            authority: ask.authority,
            acting: ask.acting,
            revision: ask.against,
            payload: ask.payload,
        };
        let submitted = self.manager.submit_on(
            command,
            base,
            false,
            tadoru_core::UnixSeconds::new(super::now_seconds_signed()),
        );
        #[cfg(test)]
        self.inner
            .pair_hooks
            .run(&self.inner.pair_hooks.after_submit);
        super::holds::held_for_tests("TADORU_TEST_HOLD_PAIR_SUBMITTED");
        let ended = settling.settle(self.manager, Some(&held));
        let answer = self.answer(&id, submitted, ended);
        drop(held);
        answer
    }

    /// Step 4: under the lock of the applier, pin the revision of the synced pointer, and judge
    /// whether the path is the file in force, by device and inode, with no open.
    fn same_file(
        &self,
        ask: &PairAsk,
        pinned: &certificates::Pinned,
    ) -> Result<Checked, Pkcs12Failed> {
        let book = self.inner.book.load();
        let in_place = &book.entry(NodeSecret::TlsPkcs12Password).held;
        config::command::Transactions::of(self.manager)
            .settle(None, ask.against.as_ref(), None, |facts| {
                self.judge_same(facts, ask, pinned, in_place)
            })
            .map_err(Pkcs12Failed::Command)?
    }

    fn judge_same(
        &self,
        facts: &mut Facts,
        ask: &PairAsk,
        pinned: &certificates::Pinned,
        in_place: &Held,
    ) -> Result<Checked, Pkcs12Failed> {
        let base = match &facts.pointer {
            Pointer::Synced(revision) => *revision,
            // Nothing is written yet, so nothing changed.
            Pointer::None | Pointer::Unsynced { .. } | Pointer::Unread(_) => {
                tracing::warn!(target: TARGET, "the pointer of the configuration did not read or sync, so the change of the PKCS #12 file was not made");
                return Err(Pkcs12Failed::Unwritten);
            }
        };
        let stale = match facts.stale.take() {
            Some(Ok(stale)) => stale,
            Some(Err(error)) => return Err(Pkcs12Failed::Command(error)),
            None => None,
        };
        let in_force = facts
            .pkcs12_file
            .as_deref()
            .and_then(certificates::identity_at);
        if in_force != Some(pinned.identity) {
            return match stale {
                Some(refused) => Err(Pkcs12Failed::Command(refused)),
                None => Ok(Checked::Base(base)),
            };
        }
        let same_password = match in_place {
            Held::Set { value, .. } => constant_eq(value, &ask.password),
            Held::Unset | Held::Unreadable(_) => false,
        };
        let opens = same_password
            && self
                .listeners
                .pkcs12_try_pinned(pinned, Password::Set(&ask.password))
                .is_ok();
        match (opens, stale) {
            (true, None) => Ok(Checked::Landed(Pkcs12Done {
                revision: base,
                command: None,
                reload: Reload::Served,
            })),
            (true, Some(_)) => Err(Pkcs12Failed::InPlace { revision: base }),
            (false, _) => Err(Pkcs12Failed::SameFile),
        }
    }

    /// Step 5: the new file with the new password, through the gate, with every check.
    fn inner_try(
        &self,
        pinned: &certificates::Pinned,
        password: &Secret,
    ) -> Result<(), Pkcs12Failed> {
        self.listeners
            .pkcs12_try_pinned(pinned, Password::Set(password))
            .map_err(|refused| Pkcs12Failed::Refused(refused.to_string()))
    }

    /// Step 9: the answer, from the submit and what the end did.
    fn answer(
        &self,
        id: &config::CommandId,
        submitted: Result<config::Applied, config::CommandError>,
        ended: Result<Settled, config::CommandError>,
    ) -> Result<Pkcs12Done, Pkcs12Failed> {
        let uncertain = || Pkcs12Failed::Uncertain {
            command: Some(id.clone()),
        };
        match (ended, submitted) {
            (Ok(Settled::Promoted(revision)), _) => {
                let listeners = self.listeners;
                let generation = self
                    .inner
                    .book
                    .load()
                    .entry(NodeSecret::TlsPkcs12Password)
                    .generation;
                let reload =
                    listeners.reload_password(self.live, listeners.under(self.live), generation);
                Ok(Pkcs12Done {
                    revision,
                    command: Some(id.clone()),
                    reload,
                })
            }
            (Ok(Settled::Removed(super::Removed::NotLanded)), Err(error)) => {
                Err(Pkcs12Failed::Command(error))
            }
            (Ok(Settled::Removed(super::Removed::Superseded)), _) => {
                Err(Pkcs12Failed::Superseded {
                    file_changed: false,
                })
            }
            (Ok(Settled::Removed(super::Removed::FileChanged)), _) => {
                Err(Pkcs12Failed::Superseded { file_changed: true })
            }
            // The stage is written, so a stop of the applier leaves it for the next start to
            // settle: whether the command lands is not known yet.
            _ => Err(uncertain()),
        }
    }
}

/// What step 4 found.
enum Checked {
    /// The file and the password are in force already, and the tag holds.
    Landed(Pkcs12Done),
    /// Another file: the revision that the submit is pinned to.
    Base(tadoru_core::Revision),
}

/// What a test of a pair runs at two points of it.
#[cfg(test)]
#[derive(Default)]
pub(super) struct Hooks {
    /// After the file of the ask was judged, before the gate and the write of the stage.
    pub(super) before_stage: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Once the book holds the stage, before the submit.
    pub(super) after_stage: Option<Arc<dyn Fn() + Send + Sync>>,
    /// After the submit, before the end.
    pub(super) after_submit: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[cfg(test)]
impl Hooks {
    fn run(&self, hook: &Option<Arc<dyn Fn() + Send + Sync>>) {
        let _ = self;
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Two passwords compared in a time that does not depend on where they differ.
fn constant_eq(left: &Secret, right: &Secret) -> bool {
    let (left, right) = (left.expose().as_bytes(), right.expose().as_bytes());
    let mut differ = left.len() ^ right.len();
    for (index, byte) in left.iter().enumerate() {
        let other = right.get(index).copied().unwrap_or(0);
        differ |= usize::from(byte ^ other);
    }
    differ == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
