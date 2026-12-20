//! The DNS listeners that serve now, which the rule of the target of the DNS client reads.
//!
//! The list is not worked out from the set of running listeners. Each task that serves DNS holds
//! a [`Lease`] of its transport at its address, and the list is the set of the leases alive. A
//! lease goes when its task ends, however it ends: at a return, at a panic and at an abort.
//! A [`Hold`] keeps the lease beside strong handles of the sockets of the task, and withdraws the
//! lease before the last of them closes. A listener that a revision drops has its leases withdrawn
//! before its tasks are aborted. A plain listener has one lease for UDP and one for TCP, because
//! the two tasks end on their own.
//!
//! Each change of the set and the publish of the list happen under one lock, so the list that goes
//! out is always the set of that moment. An id is never used twice, so a lease that drops late
//! removes its own descriptor alone, never that of a newer task at the same address. And nothing
//! else writes the list, so no publish brings back a descriptor that the end of its task took out.
//!
//! The set publishes two lists. The list of the DNS client leaves out a listener bound to a
//! device, as [`Listeners::dns_listeners`](super::Listeners::dns_listeners) says. The list of every
//! listener holds it too, with the scope of its address, for the forward of an update, which sends
//! nothing to this server itself.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use tadoru_core::destination::DnsListener;
use tokio::sync::watch;

/// The leases of the DNS listeners that serve, and the list that the DNS client reads.
pub(super) struct DnsLeases {
    held: Mutex<Held>,
    published: watch::Sender<Arc<[DnsListener]>>,
    every: watch::Sender<Arc<[DnsListener]>>,
}

/// The live leases by their id, and the next id.
#[derive(Default)]
struct Held {
    next: u64,
    /// Each live lease: its listener, and whether the list of the DNS client holds it.
    live: BTreeMap<u64, (DnsListener, bool)>,
}

impl DnsLeases {
    /// No lease, and an empty list.
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::default(),
            published: watch::Sender::new(Arc::from([])),
            every: watch::Sender::new(Arc::from([])),
        })
    }

    /// The live leases. Nothing panics while the lock is held, so a poisoned lock still holds a
    /// whole set.
    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A lease of `listener`, in the list of every listener from now until the lease drops or is
    /// withdrawn, and in the list of the DNS client too where `public` says so.
    pub(super) fn lease(self: &Arc<Self>, listener: DnsListener, public: bool) -> Lease {
        let mut held = self.held();
        let id = held.next;
        held.next += 1;
        held.live.insert(id, (listener, public));
        self.publish(&held);
        Lease {
            id,
            leases: Arc::clone(self),
        }
    }

    /// Take the lease `id` out of the list, where it is still there.
    pub(super) fn withdraw(&self, id: u64) {
        let mut held = self.held();
        if held.live.remove(&id).is_some() {
            self.publish(&held);
        }
    }

    /// Send the list of `held`, while its lock is held.
    fn publish(&self, held: &Held) {
        let list: Arc<[DnsListener]> = held
            .live
            .values()
            .filter(|(_, public)| *public)
            .map(|(listener, _)| *listener)
            .collect();
        self.published.send_replace(list);
        let every: Arc<[DnsListener]> = held.live.values().map(|(listener, _)| *listener).collect();
        self.every.send_replace(every);
    }

    /// A reader of the list of the DNS client.
    pub(super) fn subscribe(&self) -> watch::Receiver<Arc<[DnsListener]>> {
        self.published.subscribe()
    }

    /// A reader of the list of every listener, those bound to a device included.
    pub(super) fn subscribe_every(&self) -> watch::Receiver<Arc<[DnsListener]>> {
        self.every.subscribe()
    }
}

/// One task that serves one transport at one address. Its descriptor is in the list while it
/// lives, and its drop withdraws it.
pub(super) struct Lease {
    id: u64,
    leases: Arc<DnsLeases>,
}

impl Lease {
    /// The id of the lease, which [`DnsLeases::withdraw`] takes.
    pub(super) fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.leases.withdraw(self.id);
    }
}

/// The lease of one task that serves DNS, where it has one, and the strong handles of the sockets
/// of the task.
///
/// The handles are other descriptors of each socket, so the port stays bound while they are open.
/// A hold is made once the sockets are bound, before anything that can drop them: the start of a
/// QUIC endpoint drops its socket where it fails, and a future that serves drops its sockets as it
/// returns and as a panic unwinds it. Whenever the hold ends, the lease goes first and the handles
/// after it, so the loopback exception never outlives the bound port.
pub(super) struct Hold<H> {
    lease: Option<Lease>,
    held: Option<H>,
}

impl<H> Hold<H> {
    pub(super) fn new(lease: Option<Lease>, held: H) -> Self {
        Self {
            lease,
            held: Some(held),
        }
    }

    /// Withdraw the lease, then close the handles.
    fn release(&mut self) {
        drop(self.lease.take());
        drop(self.held.take());
    }
}

impl<H> Drop for Hold<H> {
    fn drop(&mut self) {
        self.release();
    }
}

/// The future of a task that serves DNS, with its [`Hold`].
///
/// The hold ends as `serving` ends, before its output is given, and at a drop, before `serving`:
/// a panic, an abort, and an abort before the first poll included. The caller builds this before
/// the spawn, so an abort that comes before the task runs drops it too.
pub(super) struct Leased<F, H> {
    hold: Hold<H>,
    serving: Pin<Box<F>>,
}

impl<F: Future, H> Leased<F, H> {
    pub(super) fn new(hold: Hold<H>, serving: F) -> Self {
        Self {
            hold,
            serving: Box::pin(serving),
        }
    }
}

impl<F: Future, H: Unpin> Future for Leased<F, H> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let this = self.get_mut();
        let polled = this.serving.as_mut().poll(cx);
        if polled.is_ready() {
            this.hold.release();
        }
        polled
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
