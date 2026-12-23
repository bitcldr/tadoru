//! The client identity of zone transfers in the preflight of a revision: the one handle of the
//! process, and its make in the bind half where a secondary names `primary_client_certificate`.
//!
//! The rule of a failure follows the revision in force, which the pointer of the generations names
//! under the lock of the applier:
//!
//! - Where the revision in force names the key too, the need is kept. Nothing is opened or written
//!   under the lock: a store that no need opened yet, or whose open failed, opens, and a missing
//!   identity is made, once beside the revision, on a blocking thread. So a revision such as a
//!   checkpoint or the start never waits for the store or its disk.
//! - Where it does not, the need is new, and the make runs in the bind half, as a new certificate
//!   that the node makes for itself does. The open of the store, a wait for another open and the
//!   make share one deadline, which bounds each wait for the lock of the store. A store that a
//!   backup holds, that does not open, such as one of a wrong mode, or that cannot be written,
//!   refuses the revision.
//!
//! An identity that does not read warns in both cases: only a replace makes a new one, with a new
//! pin, and the revision goes on.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use front::transfer_identity::{IdentityState, MakeError, TransferIdentity};

/// The client identity of the process, and what its make in a revision reads.
pub(crate) struct ClientIdentity {
    /// The one handle of the identity of the process. Its making opens no store: the first need
    /// opens it, within the one bound of that need, so the start opens no store before its first
    /// revision.
    identity: TransferIdentity,
    /// The generations of the state root, whose pointer names the revision in force.
    generations: config::Generations,
    /// Whether a make beside a revision runs, so a second revision starts no second one.
    making: Arc<AtomicBool>,
    runtime: tokio::runtime::Handle,
    /// Where the snapshot in force is published, which tells a kept need from a new one with no
    /// read of the files once the start published its revision.
    live: Option<Arc<settings::Live>>,
    /// The makes beside a revision that started, for a test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) started: Arc<std::sync::atomic::AtomicUsize>,
}

impl ClientIdentity {
    /// The identity under `state_root`, which its first need opens, with `runtime` for a make
    /// beside a revision. It opens no store here.
    pub(crate) fn open(
        state_root: &std::path::Path,
        gate: &tadoru_core::ClockGate,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self::of(
            TransferIdentity::unopened(state_root, gate),
            state_root,
            runtime,
        )
    }

    /// The same identity, reading the snapshot in force from `live`.
    #[must_use]
    pub(crate) fn with_live(self, live: Arc<settings::Live>) -> Self {
        Self {
            live: Some(live),
            ..self
        }
    }

    /// The identity `identity` under `state_root`.
    fn of(
        identity: TransferIdentity,
        state_root: &std::path::Path,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            identity,
            generations: config::Generations::new(state_root),
            making: Arc::new(AtomicBool::new(false)),
            runtime,
            live: None,
            #[cfg(all(test, debug_assertions))]
            started: Arc::default(),
        }
    }

    /// The door of the API over the one handle of this identity, which names the node by the
    /// snapshot in force. So a read of the API, a make of a revision and a make beside one share
    /// the turn and the flock of one store.
    pub(crate) fn door(&self) -> Arc<dyn api::transfer_identity::IdentityDoor> {
        Arc::new(front::transfer_identity::TransferIdentityDoor::new(
            self.identity.clone(),
            self.live.clone(),
        ))
    }

    /// `identity`, a handle that the caller made, under `state_root`, for a test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn with_handle(
        identity: TransferIdentity,
        state_root: &std::path::Path,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self::of(identity, state_root, runtime)
    }

    /// The handle of the identity, for a test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn handle(&self) -> &TransferIdentity {
        &self.identity
    }

    /// The step of the bind half of `snapshot`, after every bind worked: the identity where a zone
    /// of the snapshot shows it. `give_back` gives the sockets of this preflight back before a
    /// refusal.
    pub(crate) fn prepare(
        &self,
        snapshot: &settings::Snapshot,
        give_back: impl FnOnce(),
    ) -> Result<(), config::MachineRefusal> {
        let Some(zone) = snapshot.encrypted_secondaries.showing_client_certificate() else {
            return Ok(());
        };
        let name = snapshot.node.name().map(str::to_owned);
        let published = self.live.as_ref().map(|live| live.snapshot());
        if config::zone_root::in_force_shows_client_identity(
            &self.generations,
            published.as_deref(),
        ) {
            self.kept(zone, name);
            return Ok(());
        }
        match self.identity.ensure(name.as_deref()) {
            Ok(_) => Ok(()),
            Err(MakeError::Unreadable(_)) => {
                unreadable(zone);
                Ok(())
            }
            // A store that a backup holds, that did not open or that cannot be written: no
            // identity of it serves, so the revision is refused.
            Err(error) => {
                give_back();
                Err(config::MachineRefusal::Node(format!(
                    "zones/{zone}/zone.toml: primary_client_certificate is true, and {}",
                    words(&error)
                )))
            }
        }
    }

    /// A need that the revision in force has too: warn where the identity cannot serve, and make
    /// a missing one beside the revision, once. A store that no need opened yet, or whose open
    /// failed, opens beside the revision too, and the make there says what it found. Only an
    /// identity that does not read in a store that opened stays as it is.
    fn kept(&self, zone: &zone::ZoneId, name: Option<String>) {
        let known = self.identity.store_opened();
        if known {
            match self.identity.state() {
                IdentityState::Ready(_) => return,
                IdentityState::Unreadable(_) => return unreadable(zone),
                state @ (IdentityState::Absent
                | IdentityState::Unopened(_)
                | IdentityState::Unasked) => not_made(zone, &state),
            }
        }
        if self.making.swap(true, Ordering::SeqCst) {
            return;
        }
        #[cfg(all(test, debug_assertions))]
        self.started.fetch_add(1, Ordering::SeqCst);
        let (identity, making, zone) = (
            self.identity.clone(),
            Arc::clone(&self.making),
            zone.clone(),
        );
        self.runtime.spawn_blocking(move || {
            let state = identity.open_store();
            let opened = identity.store_opened();
            if !known {
                match &state {
                    IdentityState::Ready(_) => {}
                    IdentityState::Unreadable(_) if opened => unreadable(&zone),
                    state => not_made(&zone, state),
                }
            }
            // An identity that does not read in a store that opened stays: only a replace makes
            // a new one. Each other state makes one, and the make opens again a store that did
            // not open, such as one that a backup held, within a bound of its own.
            let make = match state {
                IdentityState::Ready(_) => false,
                IdentityState::Unreadable(_) => !opened,
                IdentityState::Absent | IdentityState::Unopened(_) | IdentityState::Unasked => {
                    true
                }
            };
            if make && let Err(error) = identity.ensure(name.as_deref()) {
                let error = words(&error);
                tracing::warn!(%error, "the client identity of transfers was not made beside the revision, and the next revision that needs it tries again");
            }
            making.store(false, Ordering::SeqCst);
        });
    }
}

/// The warning of a zone that shows the client identity, which is not made yet: the word of the
/// state, with no reason.
fn not_made(zone: &zone::ZoneId, state: &IdentityState) {
    let state = state.word();
    tracing::warn!(%zone, state, "the client identity of transfers is not made yet, and the server makes it beside this revision");
}

/// The warning of a zone that shows the client identity, which does not read, with no reason.
fn unreadable(zone: &zone::ZoneId) {
    tracing::warn!(%zone, "zone {zone} shows the client identity of transfers, which does not read");
}

/// The words of `error` for the log and for the refusal of a revision. The reason of an identity
/// that does not read, or of a store that did not open, names paths under the state root, and an
/// operator reads the recent lines of the log and the last failure of the health, so they leave it
/// out: the API shows it to an admin, or to the socket of the server's own user, alone.
fn words(error: &MakeError) -> std::borrow::Cow<'static, str> {
    match error {
        MakeError::Unreadable(_) => "the client identity of transfers does not read".into(),
        MakeError::Unopened(_) => {
            "the store of the client identity of transfers did not open".into()
        }
        error => error.to_string().into(),
    }
}
